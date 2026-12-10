package server

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/dexidp/dex/server/authctx"
	"github.com/dexidp/dex/server/mfa"
	dexoauth2 "github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// Step-up authentication (RFC 9470, mayflower/dex#17): requests state
// max_age and acr_values, Dex establishes a verified authentication context
// and refuses to issue what it cannot vouch for.

const (
	acrPwd   = "urn:example:acr:pwd"
	acrMFA   = "urn:example:acr:mfa"
	acrHwk   = "urn:example:acr:hwk"
	filesAPI = "https://files.example.com/api"
	auditAPI = "https://audit.example.com/api"
	filesApp = "files-app"

	// The reference resource's policy for /reports.
	reportsMaxAge = 300

	upstreamKeyACR = "http://idp.example/acr/key"
	upstreamMFAACR = "http://idp.example/acr/mfa"
)

// stepUpClock is the server's clock, advanced by the tests.
type stepUpClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *stepUpClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *stepUpClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func stepUpPolicy() *authctx.Config {
	return &authctx.Config{
		ACRValues: []string{acrPwd, acrMFA, acrHwk},
		Connectors: []authctx.ConnectorPolicy{
			{ConnectorID: "local", Evidence: authctx.EvidenceCredentials, ACR: acrPwd, AMR: []string{"pwd"}},
			{ConnectorID: "corp", Evidence: authctx.EvidenceUpstream, UpstreamACR: []authctx.ACRMapping{
				{Upstream: upstreamKeyACR, ACR: acrHwk},
				{Upstream: upstreamMFAACR, ACR: acrMFA},
			}, AMR: []string{"pwd", "otp", "hwk"}},
		},
		MFA: &authctx.MFAPolicy{ACR: acrMFA, Chain: []string{"totp"}},
	}
}

type stepUpEnv struct {
	*interopEnv
	clock    *stepUpClock
	upstream *fakeOP
	reports  *httptest.Server
	conf     *oauth2.Config
	// skipApproval is the server's skipApprovalScreen: its user agents then
	// approve the approval page a resource request still shows.
	skipApproval bool
}

func newStepUpEnv(t *testing.T, update func(*Config)) *stepUpEnv {
	setSessionsEnabled(t, true)
	clock := &stepUpClock{now: time.Now().Truncate(time.Second)}
	var skipApproval bool
	op := newFakeOP(t)
	op.now = clock.Now
	e := newInteropEnv(t, func(c *Config) {
		c.Now = clock.Now
		c.SkipApprovalScreen = true
		c.MFAProviders = map[string]mfa.Provider{"totp": mfa.NewTOTPProvider("dex", nil)}
		c.AuthenticationContext = stepUpPolicy()
		ctx := t.Context()
		require.NoError(t, c.Storage.CreateConnector(ctx, storage.Connector{
			ID: "local", Type: "mockPassword", Name: "Local", ResourceVersion: "1",
			Config: []byte(`{"username": "foo", "password": "password"}`),
		}))
		cfg, err := json.Marshal(map[string]any{
			"issuer": op.URL, "clientID": "dex", "clientSecret": "dex-secret",
			"redirectURI": c.Issuer + "/callback", "scopes": []string{"openid", "email"},
		})
		require.NoError(t, err)
		require.NoError(t, c.Storage.CreateConnector(ctx, storage.Connector{ID: "corp", Type: "oidc", Name: "Corp", ResourceVersion: "1", Config: cfg}))
		if update != nil {
			update(c)
		}
		skipApproval = c.SkipApprovalScreen
	})
	ctx := t.Context()
	for _, cl := range []storage.Client{
		{ID: filesApp, Name: "Files", Secret: "files-secret", RedirectURIs: []string{interopRedirect}},
		{ID: "files-gateway", Secret: "gateway-secret"},
		{ID: "files-svc", Secret: "svc-secret"},
		{ID: "rs-files", Secret: "rs-secret", Authorization: &storage.ClientAuthorization{
			Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{filesAPI, auditAPI}, RefreshTokenClients: []string{filesApp}},
		}},
	} {
		require.NoError(t, e.server.storage.CreateClient(ctx, cl))
	}
	for _, r := range []storage.Resource{{
		ID: filesAPI, Scopes: []string{"files.read"},
		Grants: []storage.ResourceGrant{
			{ClientID: filesApp, GrantTypes: []string{"authorization_code"}, Scopes: []string{"files.read"}},
			{ClientID: "files-svc", GrantTypes: []string{"client_credentials"}, Scopes: []string{"files.read"}},
		},
	}, {
		ID: auditAPI, Scopes: []string{"audit.read"},
		Grants: []storage.ResourceGrant{{ClientID: "files-gateway", GrantTypes: []string{storage.TokenExchangeGrantType}, Scopes: []string{"audit.read"}, TokenExchange: []storage.TokenExchangeSource{
			{Resource: filesAPI, ScopeMappings: []storage.TokenExchangeScopeMapping{{Source: "files.read", Target: []string{"audit.read"}}}},
		}}},
	}} {
		require.NoError(t, r.Validate())
		require.NoError(t, e.server.storage.CreateResource(ctx, r))
	}
	env := &stepUpEnv{interopEnv: e, clock: clock, upstream: op, conf: e.oauth2Config(filesApp, "files-secret", oauth2.AuthStyleInHeader), skipApproval: skipApproval}
	env.reports = newReportsServer(t, env)
	return env
}

// introspect introspects as the reference resource.
func (e *stepUpEnv) introspect(t *testing.T, token string) map[string]any {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.issuer+"/token/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("rs-files", "rs-secret")
	resp, err := e.client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	return body
}

// newReportsServer is the reference resource server: reports need a
// multi-factor authentication at most reportsMaxAge seconds old, and it
// says so in an RFC 9470 challenge.
func newReportsServer(t *testing.T, e *stepUpEnv) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		in := map[string]any{}
		if ok {
			in = e.introspect(t, token)
		}
		if in["active"] != true || !slices.Contains(audienceOf(in), filesAPI) {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		authTime, _ := in["auth_time"].(float64)
		fresh := authTime > 0 && e.clock.Now().Sub(time.Unix(int64(authTime), 0)) <= reportsMaxAge*time.Second
		if in["acr"] != acrMFA || !fresh {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer error="insufficient_user_authentication", error_description="A recent multi-factor authentication is required", acr_values="%s", max_age=%d`, acrMFA, reportsMaxAge))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, "report")
	}))
	t.Cleanup(srv.Close)
	return srv
}

var challengeParam = regexp.MustCompile(`(\w+)=(?:"([^"]*)"|(\d+))`)

// readReport calls the reference resource and returns its status and the
// parameters of its challenge.
func (e *stepUpEnv) readReport(t *testing.T, token string) (int, map[string]string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, e.reports.URL+"/reports/q4", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	params := map[string]string{}
	for _, m := range challengeParam.FindAllStringSubmatch(resp.Header.Get("WWW-Authenticate"), -1) {
		params[m[1]] = m[2] + m[3]
	}
	return resp.StatusCode, params
}

// userAgent is a browser with cookies that stops at the client.
func (e *stepUpEnv) userAgent(t *testing.T) *http.Client {
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	b := &http.Client{Transport: e.client.Transport, Jar: jar, CheckRedirect: func(req *http.Request, _ []*http.Request) error {
		if req.URL.Host == "client.example" {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	if e.skipApproval {
		autoApprove.Store(b, true)
		t.Cleanup(func() { autoApprove.Delete(b) })
	}
	return b
}

// autoApprove holds the user agents that approve the approval page, which a
// resource request shows even with skipApprovalScreen.
var autoApprove sync.Map

// authURL is an authorization request of the files app for the files API.
func (e *stepUpEnv) authURL(connector string, extra ...oauth2.AuthCodeOption) (string, string) {
	verifier := oauth2.GenerateVerifier()
	cfg := *e.conf
	cfg.Scopes = []string{"openid", "offline_access", "files.read"}
	opts := append([]oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("resource", filesAPI)}, extra...)
	if connector != "" {
		opts = append(opts, oauth2.SetAuthURLParam("connector_id", connector))
	}
	return cfg.AuthCodeURL("st", opts...), verifier
}

// step is where a front-channel run stopped: a page of Dex, or the
// authorization response.
type step struct {
	page     *http.Response
	response url.Values
}

func (s step) at(path string) bool {
	return s.page != nil && s.page.StatusCode == http.StatusOK && s.page.Request.URL.Path == path
}

func run(t *testing.T, b *http.Client, req func() (*http.Response, error)) step {
	t.Helper()
	resp, err := req()
	require.NoError(t, err)
	t.Cleanup(func() { resp.Body.Close() })
	if loc := resp.Header.Get("Location"); resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusFound {
		u, err := url.Parse(loc)
		require.NoError(t, err)
		require.Equal(t, "client.example", u.Host, "stopped at %s", loc)
		return step{response: u.Query()}
	}
	// A request for an API resource shows the approval page even with
	// skipApprovalScreen: approve it, as the user would.
	if _, ok := autoApprove.Load(b); ok && resp.StatusCode == http.StatusOK && strings.HasSuffix(resp.Request.URL.Path, "/approval") {
		return run(t, b, func() (*http.Response, error) {
			return b.PostForm(resp.Request.URL.String(), url.Values{"req": {resp.Request.URL.Query().Get("req")}, "approval": {"approve"}})
		})
	}
	return step{page: resp}
}

func (e *stepUpEnv) get(t *testing.T, b *http.Client, u string) step {
	return run(t, b, func() (*http.Response, error) { return b.Get(u) })
}

// password submits the local connector's login page.
func (e *stepUpEnv) password(t *testing.T, b *http.Client, s step) step {
	t.Helper()
	require.True(t, s.at("/auth/local/login"), "the password page")
	return run(t, b, func() (*http.Response, error) {
		return b.PostForm(s.page.Request.URL.String(), url.Values{"login": {"foo"}, "password": {"password"}})
	})
}

// totp submits a TOTP code on the TOTP page.
func (e *stepUpEnv) totp(t *testing.T, b *http.Client, s step, code string) step {
	t.Helper()
	require.True(t, s.at("/mfa/totp"), "the TOTP page")
	return run(t, b, func() (*http.Response, error) {
		return b.PostForm(s.page.Request.URL.String(), url.Values{"totp": {code}})
	})
}

func (e *stepUpEnv) redeem(t *testing.T, s step, verifier string) map[string]any {
	t.Helper()
	require.NotNil(t, s.response, "an authorization response")
	require.NotEmpty(t, s.response.Get("code"), s.response.Get("error")+": "+s.response.Get("error_description"))
	return e.token(t, filesApp, "files-secret", url.Values{
		"grant_type": {"authorization_code"}, "code": {s.response.Get("code")}, "code_verifier": {verifier}, "redirect_uri": {interopRedirect},
	})
}

func (e *stepUpEnv) token(t *testing.T, id, secret string, form url.Values) map[string]any {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.issuer+"/token", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(id, secret)
	resp, err := e.client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	require.Equal(t, http.StatusOK, resp.StatusCode, body)
	return body
}

func (e *stepUpEnv) refresh(t *testing.T, rt string) map[string]any {
	return e.token(t, filesApp, "files-secret", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}})
}

// enrollTOTP gives the local user a confirmed TOTP credential and returns
// its key. The identity exists after the user's first login.
func (e *stepUpEnv) enrollTOTP(t *testing.T, userID, connID string) *otp.Key {
	t.Helper()
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "dex", AccountName: "kilgore"})
	require.NoError(t, err)
	require.NoError(t, e.server.storage.UpdateUserIdentity(t.Context(), userID, connID, func(old storage.UserIdentity) (storage.UserIdentity, error) {
		old.MFASecrets = map[string]*storage.MFASecret{"totp": {AuthenticatorID: "totp", Type: "TOTP", Secret: key.String(), Confirmed: true, CreatedAt: e.clock.Now()}}
		return old, nil
	}))
	return key
}

func totpCode(t *testing.T, key *otp.Key, now time.Time) string {
	code, err := totp.GenerateCode(key.Secret(), now)
	require.NoError(t, err)
	return code
}

func unixClaim(v any) time.Time {
	f, _ := v.(float64)
	return time.Unix(int64(f), 0)
}

// TestStepUpResourceChallenge: the reference resource refuses a password
// login's token with an insufficient_user_authentication challenge; the
// client re-authorizes with its acr_values and max_age, Dex steps up with
// TOTP and the new token passes. Refreshes and exchanges keep the
// authentication context and never make it fresher; client credentials
// carry none.
func TestStepUpResourceChallenge(t *testing.T) {
	e := newStepUpEnv(t, nil)
	b := e.userAgent(t)

	authURL, verifier := e.authURL("local")
	tok := e.redeem(t, e.password(t, b, e.get(t, b, authURL)), verifier)
	loginTime := e.clock.Now()
	claims := decodeJWTClaims(t, tok["access_token"].(string))
	require.Equal(t, acrPwd, claims["acr"])
	require.Equal(t, []any{"pwd"}, claims["amr"])
	require.Equal(t, loginTime, unixClaim(claims["auth_time"]))
	require.Equal(t, acrPwd, decodeJWTClaims(t, tok["id_token"].(string))["acr"])

	status, challenge := e.readReport(t, tok["access_token"].(string))
	require.Equal(t, http.StatusUnauthorized, status)
	require.Equal(t, map[string]string{"error": "insufficient_user_authentication", "error_description": "A recent multi-factor authentication is required", "acr_values": acrMFA, "max_age": "300"}, challenge)

	// The client re-authorizes with the challenge's requirements. The
	// password session is recent enough; Dex steps up with TOTP.
	key := e.enrollTOTP(t, mockUserID, "local")
	e.clock.advance(2 * time.Minute)
	authURL, verifier = e.authURL("local", oauth2.SetAuthURLParam("acr_values", challenge["acr_values"]), oauth2.SetAuthURLParam("max_age", challenge["max_age"]))
	page := e.get(t, b, authURL)
	require.True(t, page.at("/mfa/totp"), "no password prompt, straight to the second factor")
	tok = e.redeem(t, e.totp(t, b, page, totpCode(t, key, e.clock.Now())), verifier)
	stepUpTime := e.clock.Now()
	claims = decodeJWTClaims(t, tok["access_token"].(string))
	require.Equal(t, acrMFA, claims["acr"])
	require.Equal(t, []any{"pwd", "otp", "mfa"}, claims["amr"])
	require.Equal(t, stepUpTime, unixClaim(claims["auth_time"]))
	idClaims := decodeJWTClaims(t, tok["id_token"].(string))
	require.Equal(t, acrMFA, idClaims["acr"])
	require.Equal(t, stepUpTime, unixClaim(idClaims["auth_time"]))
	status, _ = e.readReport(t, tok["access_token"].(string))
	require.Equal(t, http.StatusOK, status)
	in := e.introspect(t, tok["access_token"].(string))
	require.Equal(t, acrMFA, in["acr"])
	require.Equal(t, []any{"pwd", "otp", "mfa"}, in["amr"])
	in = e.introspect(t, tok["refresh_token"].(string))
	require.Equal(t, acrMFA, in["acr"], "the refresh token keeps the context")
	require.Equal(t, stepUpTime, unixClaim(in["auth_time"]))

	// A refresh is not an authentication: same context, same auth_time.
	e.clock.advance(time.Minute)
	refreshed := e.refresh(t, tok["refresh_token"].(string))
	claims = decodeJWTClaims(t, refreshed["access_token"].(string))
	require.Equal(t, acrMFA, claims["acr"])
	require.Equal(t, stepUpTime, unixClaim(claims["auth_time"]))
	require.Equal(t, stepUpTime, unixClaim(decodeJWTClaims(t, refreshed["id_token"].(string))["auth_time"]))

	// An exchange keeps the subject token's context.
	exchanged := e.token(t, "files-gateway", "gateway-secret", url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "resource": {auditAPI}, "scope": {"audit.read"},
		"subject_token": {refreshed["access_token"].(string)}, "subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
	})
	claims = decodeJWTClaims(t, exchanged["access_token"].(string))
	require.Equal(t, acrMFA, claims["acr"])
	require.Equal(t, []any{"pwd", "otp", "mfa"}, claims["amr"])
	require.Equal(t, stepUpTime, unixClaim(claims["auth_time"]))

	// Once max_age has passed, refreshing does not help: the resource
	// challenges again.
	e.clock.advance(10 * time.Minute)
	refreshed = e.refresh(t, refreshed["refresh_token"].(string))
	require.Equal(t, stepUpTime, unixClaim(decodeJWTClaims(t, refreshed["access_token"].(string))["auth_time"]))
	status, challenge = e.readReport(t, refreshed["access_token"].(string))
	require.Equal(t, http.StatusUnauthorized, status)
	require.Equal(t, "insufficient_user_authentication", challenge["error"])

	// No user, no authentication context.
	svc := e.token(t, "files-svc", "svc-secret", url.Values{"grant_type": {"client_credentials"}, "resource": {filesAPI}, "scope": {"files.read"}})
	claims = decodeJWTClaims(t, svc["access_token"].(string))
	require.NotContains(t, claims, "acr")
	require.NotContains(t, claims, "amr")
	require.NotContains(t, claims, "auth_time")
	status, challenge = e.readReport(t, svc["access_token"].(string))
	require.Equal(t, http.StatusUnauthorized, status)
	require.Equal(t, "insufficient_user_authentication", challenge["error"])
}

// TestStepUpFreshness: max_age is checked against the time the browser
// session authenticated. A stale session is not reused, prompt=none then
// fails with login_required, and an active login is fresh.
func TestStepUpFreshness(t *testing.T) {
	e := newStepUpEnv(t, nil)
	b := e.userAgent(t)
	authURL, verifier := e.authURL("local")
	e.redeem(t, e.password(t, b, e.get(t, b, authURL)), verifier)
	sessionTime := e.clock.Now()

	e.clock.advance(10 * time.Minute)
	authURL, _ = e.authURL("local", oauth2.SetAuthURLParam("max_age", "60"), oauth2.SetAuthURLParam("prompt", "none"))
	s := e.get(t, b, authURL)
	require.Equal(t, "login_required", s.response.Get("error"))

	// Within max_age the session is reused: no prompt, the session's time.
	authURL, verifier = e.authURL("local", oauth2.SetAuthURLParam("max_age", "900"))
	tok := e.redeem(t, e.get(t, b, authURL), verifier)
	require.Equal(t, sessionTime, unixClaim(decodeJWTClaims(t, tok["access_token"].(string))["auth_time"]))

	// Beyond it the user logs in again, which is fresh.
	authURL, verifier = e.authURL("local", oauth2.SetAuthURLParam("max_age", "60"))
	s = e.get(t, b, authURL)
	require.True(t, s.at("/auth/local/login"), "a stale session is not reused")
	tok = e.redeem(t, e.password(t, b, s), verifier)
	claims := decodeJWTClaims(t, tok["access_token"].(string))
	require.Equal(t, e.clock.Now(), unixClaim(claims["auth_time"]))
	require.Equal(t, acrPwd, claims["acr"])
}

// TestStepUpRejections: requirements nothing can meet fail with
// unmet_authentication_requirements before anyone logs in; a step-up that
// would need interaction fails under prompt=none; enrolling a factor is no
// second factor; and nobody else completes a step-up for a user.
func TestStepUpRejections(t *testing.T) {
	e := newStepUpEnv(t, nil)
	b := e.userAgent(t)
	unmet := func(t *testing.T, s step) {
		t.Helper()
		require.NotNil(t, s.response, "an error response")
		require.Equal(t, "unmet_authentication_requirements", s.response.Get("error"), "%v", s.response)
	}

	t.Run("unknown acr value", func(t *testing.T) {
		authURL, _ := e.authURL("local", oauth2.SetAuthURLParam("acr_values", acrMFA+" urn:example:acr:unknown"))
		unmet(t, e.get(t, b, authURL))
	})
	t.Run("connector without evidence", func(t *testing.T) {
		authURL, _ := e.authURL("mock", oauth2.SetAuthURLParam("max_age", "60"))
		unmet(t, e.get(t, b, authURL))
	})
	t.Run("acr neither the connector nor MFA establishes", func(t *testing.T) {
		authURL, _ := e.authURL("local", oauth2.SetAuthURLParam("acr_values", acrHwk))
		unmet(t, e.get(t, b, authURL))
		authURL, _ = e.authURL("mock", oauth2.SetAuthURLParam("acr_values", acrHwk))
		unmet(t, e.get(t, b, authURL))
	})

	// The first step-up enrolls TOTP: that proves the password only.
	authURL, _ := e.authURL("local", oauth2.SetAuthURLParam("acr_values", acrMFA))
	page := e.password(t, b, e.get(t, b, authURL))
	require.True(t, page.at("/mfa/totp"))
	ui, err := e.server.storage.GetUserIdentity(t.Context(), mockUserID, "local")
	require.NoError(t, err)
	enrolled, err := otp.NewKeyFromURL(ui.MFASecrets["totp"].Secret)
	require.NoError(t, err)
	// Next to the QR code, the enrollment page shows the key for
	// authenticators that cannot scan one.
	body, err := io.ReadAll(page.page.Body)
	require.NoError(t, err)
	require.Contains(t, string(body), `<code id="totp-setup-key">`+enrolled.Secret()+`</code>`)
	unmet(t, e.totp(t, b, page, totpCode(t, enrolled, e.clock.Now())))

	// prompt=none cannot run the second factor.
	authURL, _ = e.authURL("local", oauth2.SetAuthURLParam("acr_values", acrMFA), oauth2.SetAuthURLParam("prompt", "none"))
	require.Equal(t, "login_required", e.get(t, b, authURL).response.Get("error"))

	// With the enrolled factor the step-up succeeds.
	e.clock.advance(time.Minute)
	authURL, verifier := e.authURL("local", oauth2.SetAuthURLParam("acr_values", acrMFA))
	page = e.get(t, b, authURL)
	body, err = io.ReadAll(page.page.Body)
	require.NoError(t, err)
	require.NotContains(t, string(body), "totp-setup-key", "a confirmed factor's key is never shown again")
	tok := e.redeem(t, e.totp(t, b, page, totpCode(t, enrolled, e.clock.Now())), verifier)
	require.Equal(t, acrMFA, decodeJWTClaims(t, tok["access_token"].(string))["acr"])

	// A step-up for the mock user, completed by the local user, is refused.
	other := e.userAgent(t)
	authURL, verifier = e.authURL("mock")
	hint := e.redeem(t, e.get(t, other, authURL), verifier)["id_token"].(string)
	authURL, _ = e.authURL("local", oauth2.SetAuthURLParam("max_age", "600"), oauth2.SetAuthURLParam("id_token_hint", hint))
	s := e.password(t, b, e.get(t, b, authURL))
	require.Equal(t, "login_required", s.response.Get("error"), "another user completed the login")
}

// TestStepUpUpstream: an upstream connector forwards max_age and the mapped
// acr_values, and its verified ID token's auth_time, acr and amr establish
// the context through the configured mapping and allowlist. A stale or
// missing auth_time or an unmapped acr is refused.
func TestStepUpUpstream(t *testing.T) {
	e := newStepUpEnv(t, nil)
	for name, tc := range map[string]struct {
		claims  map[string]any
		wantErr bool
		acr     string
		amr     []any
	}{
		"mapped":         {claims: map[string]any{"auth_time": -10, "acr": upstreamKeyACR, "amr": []string{"hwk", "sms"}}, acr: acrHwk, amr: []any{"hwk"}},
		"stale":          {claims: map[string]any{"auth_time": -3600, "acr": upstreamKeyACR}, wantErr: true},
		"no auth_time":   {claims: map[string]any{"acr": upstreamKeyACR}, wantErr: true},
		"unmapped acr":   {claims: map[string]any{"auth_time": -10, "acr": "http://idp.example/acr/other"}, wantErr: true},
		"malformed acr":  {claims: map[string]any{"auth_time": -10, "acr": 3}, wantErr: true},
		"no acr at all":  {claims: map[string]any{"auth_time": -10}, wantErr: true},
		"future auth_at": {claims: map[string]any{"auth_time": 3600, "acr": upstreamKeyACR}, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			e.upstream.claims = tc.claims
			b := e.userAgent(t)
			authURL, verifier := e.authURL("corp", oauth2.SetAuthURLParam("acr_values", acrHwk+" "+acrPwd), oauth2.SetAuthURLParam("max_age", "300"))
			s := e.get(t, b, authURL)
			require.Equal(t, "300", e.upstream.lastAuthorize.Get("max_age"))
			require.Equal(t, upstreamKeyACR, e.upstream.lastAuthorize.Get("acr_values"), "only mapped values go upstream")
			if tc.wantErr {
				if s.response != nil {
					require.Equal(t, "unmet_authentication_requirements", s.response.Get("error"))
				} else {
					require.GreaterOrEqual(t, s.page.StatusCode, 400, "a malformed ID token fails the login")
				}
				return
			}
			claims := decodeJWTClaims(t, e.redeem(t, s, verifier)["access_token"].(string))
			require.Equal(t, tc.acr, claims["acr"])
			require.Equal(t, tc.amr, claims["amr"])
			require.Equal(t, e.clock.Now().Add(-10*time.Second), unixClaim(claims["auth_time"]))
		})
	}
}

// TestStepUpDiscoveryAndAudit: discovery advertises the configured acr
// values and claims; login and authorization events record the requested
// and the established acr, and a refusal its reason.
func TestStepUpDiscoveryAndAudit(t *testing.T) {
	var log auditLog
	e := newStepUpEnv(t, func(c *Config) {
		now := c.Now
		auditConfig(&log, nil)(c)
		c.Now = now
	})
	resp, err := e.client.Get(e.issuer + "/.well-known/openid-configuration")
	require.NoError(t, err)
	defer resp.Body.Close()
	var meta map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&meta))
	require.Equal(t, []any{acrPwd, acrMFA, acrHwk}, meta["acr_values_supported"])
	require.Subset(t, meta["claims_supported"], []any{"auth_time", "acr", "amr"})

	b := e.userAgent(t)
	authURL, verifier := e.authURL("local", oauth2.SetAuthURLParam("acr_values", acrPwd))
	e.redeem(t, e.password(t, b, e.get(t, b, authURL)), verifier)
	login := log.only(t, "login")
	require.Len(t, login, 1)
	require.Equal(t, []any{acrPwd}, login[0]["requested_acr_values"])
	require.Equal(t, acrPwd, login[0]["acr"])
	authorize := log.only(t, "authorize")
	require.Len(t, authorize, 1)
	require.Equal(t, acrPwd, authorize[0]["acr"])

	authURL, _ = e.authURL("mock", oauth2.SetAuthURLParam("max_age", "60"))
	e.get(t, b, authURL)
	login = log.only(t, "login")
	require.Len(t, login, 2)
	require.Equal(t, "failure", login[1]["outcome"])
	require.Equal(t, "unmet_authentication_requirements", login[1]["reason"])
}

// TestStepUpUnconfigured: without authenticationContext, requests without a
// resource keep OIDC's legacy behavior; resource requests are strict and
// no connector has evidence, so their requirements are unmet.
func TestStepUpUnconfigured(t *testing.T) {
	e := newStepUpEnv(t, func(c *Config) { c.AuthenticationContext = nil })
	b := e.userAgent(t)
	verifier := oauth2.GenerateVerifier()
	cfg := *e.conf
	cfg.Scopes = []string{"openid"}
	s := e.get(t, b, cfg.AuthCodeURL("st", oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("connector_id", "mock"),
		oauth2.SetAuthURLParam("acr_values", "urn:anything"), oauth2.SetAuthURLParam("max_age", "60")))
	claims := decodeJWTClaims(t, e.redeem(t, s, verifier)["id_token"].(string))
	require.NotContains(t, claims, "acr", "acr_values are voluntary and nothing is established")

	authURL, _ := e.authURL("mock", oauth2.SetAuthURLParam("max_age", "60"))
	require.Equal(t, "unmet_authentication_requirements", e.get(t, b, authURL).response.Get("error"))
	authURL, _ = e.authURL("mock", oauth2.SetAuthURLParam("acr_values", acrMFA))
	require.Equal(t, "unmet_authentication_requirements", e.get(t, b, authURL).response.Get("error"))
}

// TestInteropStepUpAcrossReplicas logs in on one replica and runs the MFA
// step-up and the token requests on the other, on every shared backend: the
// requested and established context survive the storage round trips.
func TestInteropStepUpAcrossReplicas(t *testing.T) {
	logClientVersions(t)
	setSessionsEnabled(t, true)
	for name, open := range replicaBackends(t) {
		t.Run(name, func(t *testing.T) {
			r := newReplicaPair(t, open, func(c *Config) {
				c.MFAProviders = map[string]mfa.Provider{"totp": mfa.NewTOTPProvider("dex", nil)}
				c.AuthenticationContext = &authctx.Config{ACRValues: []string{acrMFA}, MFA: &authctx.MFAPolicy{ACR: acrMFA, Chain: []string{"totp"}}}
			})
			key, err := totp.Generate(totp.GenerateOpts{Issuer: "dex", AccountName: "kilgore"})
			require.NoError(t, err)
			now := time.Now()
			require.NoError(t, r.storage.CreateUserIdentity(t.Context(), storage.UserIdentity{
				UserID: mockUserID, ConnectorID: r.connID, CreatedAt: now, LastLogin: now, Consents: map[string][]string{},
				MFASecrets: map[string]*storage.MFASecret{"totp": {AuthenticatorID: "totp", Type: "TOTP", Secret: key.String(), Confirmed: true, CreatedAt: now}},
			}))

			jar, err := cookiejar.New(nil)
			require.NoError(t, err)
			b := &http.Client{Transport: r.balancer, Jar: jar, CheckRedirect: func(req *http.Request, _ []*http.Request) error {
				if req.URL.Host == "client.example" {
					return http.ErrUseLastResponse
				}
				return nil
			}}
			autoApprove.Store(b, true) // the resource's approval page
			t.Cleanup(func() { autoApprove.Delete(b) })
			conf := r.conf("openid", "offline_access", "crm.read")
			verifier := oauth2.GenerateVerifier()
			page := run(t, b, func() (*http.Response, error) {
				return b.Get(conf.AuthCodeURL("st", oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("connector_id", r.connID),
					oauth2.SetAuthURLParam("resource", r.resource), oauth2.SetAuthURLParam("acr_values", acrMFA)))
			})
			require.True(t, page.at("/mfa/totp"))
			code, err := totp.GenerateCode(key.Secret(), time.Now())
			require.NoError(t, err)
			s := run(t, b, func() (*http.Response, error) {
				return b.PostForm(page.page.Request.URL.String(), url.Values{"totp": {code}})
			})
			require.NotEmpty(t, s.response.Get("code"), s.response.Get("error_description"))
			tok, err := conf.Exchange(r.ctx, s.response.Get("code"), oauth2.VerifierOption(verifier))
			require.NoError(t, err)
			claims, err := r.validator.Validate(t.Context(), tok.AccessToken, r.resource)
			require.NoError(t, err)
			require.Equal(t, acrMFA, claims.ACR)
			require.Equal(t, []string{"otp", "mfa"}, claims.AMR)
			authTime := claims.AuthTime

			for range 2 {
				src := conf.TokenSource(r.ctx, &oauth2.Token{RefreshToken: tok.RefreshToken, Expiry: time.Now().Add(-time.Second)})
				tok, err = src.Token()
				require.NoError(t, err)
				claims, err = r.validator.Validate(t.Context(), tok.AccessToken, r.resource)
				require.NoError(t, err)
				require.Equal(t, acrMFA, claims.ACR, "refresh on either replica")
				require.Equal(t, authTime, claims.AuthTime)
			}
		})
	}
}

// TestStepUpIDJAG: an ID-JAG carries the subject's verified acr and amr and
// its auth_time, from an ID token or from the context a refresh token
// stored, never the user's later logins. A Dex that redeems an ID-JAG drops
// the other IdP's acr and amr: they are that IdP's values, not its own.
func TestStepUpIDJAG(t *testing.T) {
	e := newIDJAGPolicyEnv(t)
	authTime := time.Now().Add(-time.Hour).Truncate(time.Second)
	idToken, _, err := e.server.issuer.SignIDToken(e.Context(), tokens.Authorization{
		Client: storage.Client{ID: "agent"}, Claims: storage.Claims{UserID: mockUserID, Email: "kilgore@kilgore.trout", EmailVerified: true},
		Scopes: []string{"openid", "email"}, ConnectorID: "mock", AuthTime: authTime, ACR: acrMFA, AMR: []string{"pwd", "otp"},
	}, "", "")
	require.NoError(t, err)
	refresh := e.refreshToken("agent", func(rt *storage.RefreshToken) {
		rt.AuthContext = storage.AuthContext{ACR: acrMFA, AMR: []string{"pwd", "otp"}, AuthTime: authTime, Evidenced: true}
	})
	for subjectType, subject := range map[string]string{dexoauth2.TokenTypeID: idToken, dexoauth2.TokenTypeRefresh: refresh} {
		code, body := e.post(idJAGForm("agent", "agent-secret", subject, subjectType, chatAS, []string{chatAPI}, "chat.read"))
		require.Equal(t, http.StatusOK, code, body)
		c := e.claims(body)
		require.Equal(t, acrMFA, c["acr"], subjectType)
		require.Equal(t, []any{"pwd", "otp"}, c["amr"], subjectType)
		require.Equal(t, authTime, unixClaim(c["auth_time"]), "%s: not the user's last login", subjectType)
	}

	a := newIDJAGAcceptEnv(t)
	code, body := a.redeem("agent", "agent-secret", a.signed(a.jag(func(c map[string]any) {
		c["acr"], c["amr"] = acrMFA, []string{"pwd", "otp"}
	})), nil, nil)
	require.Equal(t, http.StatusOK, code, body)
	claims := decodeJWTClaims(t, body["access_token"].(string))
	require.NotContains(t, claims, "acr")
	require.NotContains(t, claims, "amr")
	require.Contains(t, claims, "auth_time")
}

// fakeOP is an upstream OpenID provider whose ID tokens carry the claims a
// test sets, and which records the last authorization request.
type fakeOP struct {
	*httptest.Server
	key           *rsa.PrivateKey
	claims        map[string]any
	lastAuthorize url.Values
	now           func() time.Time
}

func newFakeOP(t *testing.T) *fakeOP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	op := &fakeOP{key: key, now: time.Now}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": op.URL, "authorization_endpoint": op.URL + "/authorize", "token_endpoint": op.URL + "/token",
			"jwks_uri": op.URL + "/keys", "response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "op", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		op.lastAuthorize = r.URL.Query()
		redirect := r.URL.Query().Get("redirect_uri") + "?code=upstream-code&state=" + url.QueryEscape(r.URL.Query().Get("state"))
		http.Redirect(w, r, redirect, http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		now := op.now()
		claims := map[string]any{"iss": op.URL, "sub": "upstream-user", "aud": "dex", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "email": "user@example.com", "email_verified": true, "name": "Upstream User"}
		for k, v := range op.claims {
			if k == "auth_time" {
				// Relative to the test's clock, which the token endpoint
				// does not share: the caller sets op.now.
				v = now.Add(time.Duration(v.(int)) * time.Second).Unix()
			}
			claims[k] = v
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "op"}}, nil)
		require.NoError(t, err)
		payload, err := json.Marshal(claims)
		require.NoError(t, err)
		jws, err := signer.Sign(payload)
		require.NoError(t, err)
		idToken, err := jws.CompactSerialize()
		require.NoError(t, err)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "upstream-at", "token_type": "Bearer", "expires_in": 3600, "id_token": idToken})
	})
	op.Server = httptest.NewServer(mux)
	t.Cleanup(op.Close)
	return op
}
