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
	"github.com/dexidp/dex/storage"
)

// Step-up authentication (RFC 9470): requests state max_age and acr_values,
// Dex establishes a verified authentication context and refuses to issue
// what it cannot vouch for.

const (
	acrPwd = "urn:example:acr:pwd"
	acrMFA = "urn:example:acr:mfa"
	acrHwk = "urn:example:acr:hwk"

	stepUpClient   = "reports-app"
	stepUpSecret   = "reports-secret"
	stepUpRedirect = "https://client.example/callback"
	stepUpUserID   = "0-385-28089-0"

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
	issuer   string
	server   *Server
	client   *http.Client
	clock    *stepUpClock
	upstream *fakeOP
	reports  *httptest.Server
	conf     *oauth2.Config
}

// newStepUpEnv serves three connectors: "mock" (a callback connector without
// evidence), "local" (a password connector with credentials evidence) and
// "corp" (an OIDC connector with upstream evidence, backed by a fake OP).
func newStepUpEnv(t *testing.T, update func(*Config)) *stepUpEnv {
	setSessionsEnabled(t, true)
	clock := &stepUpClock{now: time.Now().Truncate(time.Second)}
	op := newFakeOP(t)
	op.now = clock.Now
	httpServer, s := newTestServer(t, func(c *Config) {
		c.Now = clock.Now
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
	})
	t.Cleanup(httpServer.Close)
	require.NoError(t, s.storage.CreateClient(t.Context(), storage.Client{ID: stepUpClient, Name: "Reports", Secret: stepUpSecret, RedirectURIs: []string{stepUpRedirect}}))
	env := &stepUpEnv{
		issuer: httpServer.URL, server: s, client: httpServer.Client(), clock: clock, upstream: op,
		conf: &oauth2.Config{
			ClientID: stepUpClient, ClientSecret: stepUpSecret, RedirectURL: stepUpRedirect,
			Endpoint: oauth2.Endpoint{AuthURL: httpServer.URL + "/auth", TokenURL: httpServer.URL + "/token", AuthStyle: oauth2.AuthStyleInHeader},
		},
	}
	env.reports = newReportsServer(t, env)
	return env
}

// introspect introspects a token as the reference resource.
func (e *stepUpEnv) introspect(t *testing.T, token string) map[string]any {
	t.Helper()
	resp, err := e.client.PostForm(e.issuer+"/token/introspect", url.Values{"token": {token}})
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
		if in["active"] != true {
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
	return &http.Client{Transport: e.client.Transport, Jar: jar, CheckRedirect: func(req *http.Request, _ []*http.Request) error {
		if req.URL.Host == "client.example" {
			return http.ErrUseLastResponse
		}
		return nil
	}}
}

// authURL is an authorization request of the reports app.
func (e *stepUpEnv) authURL(connector string, extra ...oauth2.AuthCodeOption) (string, string) {
	verifier := oauth2.GenerateVerifier()
	cfg := *e.conf
	cfg.Scopes = []string{"openid", "offline_access"}
	opts := append([]oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier)}, extra...)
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

func run(t *testing.T, req func() (*http.Response, error)) step {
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
	return step{page: resp}
}

func (e *stepUpEnv) get(t *testing.T, b *http.Client, u string) step {
	return run(t, func() (*http.Response, error) { return b.Get(u) })
}

// password submits the local connector's login page.
func (e *stepUpEnv) password(t *testing.T, b *http.Client, s step) step {
	t.Helper()
	require.True(t, s.at("/auth/local/login"), "the password page")
	return run(t, func() (*http.Response, error) {
		return b.PostForm(s.page.Request.URL.String(), url.Values{"login": {"foo"}, "password": {"password"}})
	})
}

// totp submits a TOTP code on the TOTP page.
func (e *stepUpEnv) totp(t *testing.T, b *http.Client, s step, code string) step {
	t.Helper()
	require.True(t, s.at("/mfa/totp"), "the TOTP page")
	return run(t, func() (*http.Response, error) {
		return b.PostForm(s.page.Request.URL.String(), url.Values{"totp": {code}})
	})
}

func (e *stepUpEnv) redeem(t *testing.T, s step, verifier string) map[string]any {
	t.Helper()
	require.NotNil(t, s.response, "an authorization response")
	require.NotEmpty(t, s.response.Get("code"), s.response.Get("error")+": "+s.response.Get("error_description"))
	return e.token(t, url.Values{
		"grant_type": {"authorization_code"}, "code": {s.response.Get("code")}, "code_verifier": {verifier}, "redirect_uri": {stepUpRedirect},
	})
}

func (e *stepUpEnv) token(t *testing.T, form url.Values) map[string]any {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.issuer+"/token", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(stepUpClient, stepUpSecret)
	resp, err := e.client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	require.Equal(t, http.StatusOK, resp.StatusCode, body)
	return body
}

func (e *stepUpEnv) refresh(t *testing.T, rt string) map[string]any {
	return e.token(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}})
}

// enrollTOTP gives the user a confirmed TOTP credential and returns its key.
// The identity exists after the user's first login.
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
// TOTP and the new token passes. Refreshes keep the authentication context
// and never make it fresher.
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
	key := e.enrollTOTP(t, stepUpUserID, "local")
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

	// Once max_age has passed, refreshing does not help: the resource
	// challenges again.
	e.clock.advance(10 * time.Minute)
	refreshed = e.refresh(t, refreshed["refresh_token"].(string))
	require.Equal(t, stepUpTime, unixClaim(decodeJWTClaims(t, refreshed["access_token"].(string))["auth_time"]))
	status, challenge = e.readReport(t, refreshed["access_token"].(string))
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
// second factor.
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
	ui, err := e.server.storage.GetUserIdentity(t.Context(), stepUpUserID, "local")
	require.NoError(t, err)
	enrolled, err := otp.NewKeyFromURL(ui.MFASecrets["totp"].Secret)
	require.NoError(t, err)
	unmet(t, e.totp(t, b, page, totpCode(t, enrolled, e.clock.Now())))

	// prompt=none cannot run the second factor.
	authURL, _ = e.authURL("local", oauth2.SetAuthURLParam("acr_values", acrMFA), oauth2.SetAuthURLParam("prompt", "none"))
	require.Equal(t, "login_required", e.get(t, b, authURL).response.Get("error"))

	// With the enrolled factor the step-up succeeds.
	e.clock.advance(time.Minute)
	authURL, verifier := e.authURL("local", oauth2.SetAuthURLParam("acr_values", acrMFA))
	page = e.get(t, b, authURL)
	tok := e.redeem(t, e.totp(t, b, page, totpCode(t, enrolled, e.clock.Now())), verifier)
	require.Equal(t, acrMFA, decodeJWTClaims(t, tok["access_token"].(string))["acr"])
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

// TestStepUpDiscovery: discovery advertises the configured acr values and
// the claims that state the authentication context.
func TestStepUpDiscovery(t *testing.T) {
	e := newStepUpEnv(t, nil)
	resp, err := e.client.Get(e.issuer + "/.well-known/openid-configuration")
	require.NoError(t, err)
	defer resp.Body.Close()
	var meta map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&meta))
	require.Equal(t, []any{acrPwd, acrMFA, acrHwk}, meta["acr_values_supported"])
	require.Subset(t, meta["claims_supported"], []any{"auth_time", "acr", "amr"})
}

// TestStepUpUnconfigured: without authenticationContext Dex behaves as
// before. acr_values are voluntary, max_age is compared with the last
// login, every token of a login states its time as auth_time, nothing
// states acr or amr, introspection states none of them, nothing is
// forwarded to an upstream provider, and discovery advertises no acr
// values.
func TestStepUpUnconfigured(t *testing.T) {
	e := newAuthEndpointEnv(t, true, nil)
	b := e.userAgent(t)

	// A callback login, with acr_values and max_age.
	authURL, verifier := e.authURL("mock", oauth2.SetAuthURLParam("acr_values", "urn:anything"), oauth2.SetAuthURLParam("max_age", "60"))
	tok := e.redeem(t, e.get(t, b, authURL), verifier)
	loginTime := e.clock.Now()
	for name, raw := range map[string]string{"access token": tok["access_token"].(string), "id token": tok["id_token"].(string)} {
		claims := decodeJWTClaims(t, raw)
		require.Equal(t, loginTime, unixClaim(claims["auth_time"]), name)
		require.NotContains(t, claims, "acr", name)
		require.NotContains(t, claims, "amr", name)
	}
	for _, token := range []string{tok["access_token"].(string), tok["refresh_token"].(string)} {
		resp := e.introspect(t, token)
		require.Equal(t, true, resp["active"])
		require.NotContains(t, resp, "auth_time")
		require.NotContains(t, resp, "acr")
		require.NotContains(t, resp, "amr")
	}

	// A refresh states the user's last login.
	e.clock.advance(time.Minute)
	refreshed := e.refresh(t, tok["refresh_token"].(string))
	require.Equal(t, loginTime, unixClaim(decodeJWTClaims(t, refreshed["id_token"].(string))["auth_time"]))

	// The session's login is older than max_age: the user logs in again.
	authURL, _ = e.authURL("mock", oauth2.SetAuthURLParam("max_age", "30"), oauth2.SetAuthURLParam("prompt", "none"))
	require.Equal(t, "login_required", e.get(t, b, authURL).response.Get("error"))

	// A password login, with a session login after it.
	authURL, verifier = e.authURL("local")
	tok = e.redeem(t, e.password(t, b, e.get(t, b, authURL)), verifier)
	require.Equal(t, e.clock.Now(), unixClaim(decodeJWTClaims(t, tok["access_token"].(string))["auth_time"]))

	// An upstream provider gets neither prompt=login nor max_age.
	u, v := e.oidcURL("corp", oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "120"))
	e.redeem(t, e.get(t, e.userAgent(t), u), v)
	require.False(t, e.upstream.lastAuthorize.Has("prompt"))
	require.False(t, e.upstream.lastAuthorize.Has("max_age"))

	resp, err := e.client.Get(e.issuer + "/.well-known/openid-configuration")
	require.NoError(t, err)
	defer resp.Body.Close()
	var meta map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&meta))
	require.NotContains(t, meta, "acr_values_supported")
	require.NotContains(t, meta["claims_supported"], "acr")
}

// newAuthEndpointEnv is the step-up environment (connectors mock, local and
// corp) without authenticationContext, that is Dex's legacy behavior, with
// sessions on or off.
func newAuthEndpointEnv(t *testing.T, sessions bool, update func(*Config)) *stepUpEnv {
	return newStepUpEnv(t, func(c *Config) {
		c.AuthenticationContext = nil
		if !sessions {
			setSessionsEnabled(t, false)
			c.SessionConfig = nil
		}
		if update != nil {
			update(c)
		}
	})
}

// oidcURL is a plain OpenID Connect authorization request of the reports
// app with the openid scope only.
func (e *stepUpEnv) oidcURL(connector string, extra ...oauth2.AuthCodeOption) (string, string) {
	verifier := oauth2.GenerateVerifier()
	cfg := *e.conf
	cfg.Scopes = []string{"openid"}
	opts := append([]oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier)}, extra...)
	if connector != "" {
		opts = append(opts, oauth2.SetAuthURLParam("connector_id", connector))
	}
	return cfg.AuthCodeURL("st", opts...), verifier
}

// TestAuthorizePromptLoginUpstream: with authenticationContext configured,
// prompt=login and max_age reach an upstream OpenID provider, so it
// authenticates the user again instead of answering from its own session
// (OIDC Core 1.0 §3.1.2.1).
func TestAuthorizePromptLoginUpstream(t *testing.T) {
	e := newStepUpEnv(t, nil)
	e.upstream.claims = map[string]any{"auth_time": -10, "acr": upstreamKeyACR}
	u, v := e.oidcURL("corp", oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "120"))
	tok := e.redeem(t, e.get(t, e.userAgent(t), u), v)
	require.Equal(t, "login", e.upstream.lastAuthorize.Get("prompt"))
	require.Equal(t, "120", e.upstream.lastAuthorize.Get("max_age"))
	require.Equal(t, e.clock.Now().Add(-10*time.Second), unixClaim(decodeJWTClaims(t, tok["id_token"].(string))["auth_time"]))

	u, _ = e.oidcURL("corp")
	e.get(t, e.userAgent(t), u)
	require.False(t, e.upstream.lastAuthorize.Has("prompt"))
	require.False(t, e.upstream.lastAuthorize.Has("max_age"))
}

// TestAuthorizeAuthTimeEvidence: with authenticationContext configured,
// tokens state an auth_time only where Dex can vouch for it (RFC 9470): a
// credential check Dex made, a verified upstream auth_time, or its MFA. A
// login nothing evidences, such as a callback connector without an entry,
// has no auth_time in its tokens, at introspection or in the refresh
// token's stored context. Refreshes reissue the original one.
func TestAuthorizeAuthTimeEvidence(t *testing.T) {
	e := newStepUpEnv(t, nil)
	authURL, verifier := e.authURL("mock")
	tok := e.redeem(t, e.get(t, e.userAgent(t), authURL), verifier)
	for name, raw := range map[string]string{"access token": tok["access_token"].(string), "id token": tok["id_token"].(string)} {
		require.NotContains(t, decodeJWTClaims(t, raw), "auth_time", name)
	}
	require.NotContains(t, e.introspect(t, tok["access_token"].(string)), "auth_time")
	require.NotContains(t, e.introspect(t, tok["refresh_token"].(string)), "auth_time")
	refreshed := e.refresh(t, tok["refresh_token"].(string))
	require.NotContains(t, decodeJWTClaims(t, refreshed["access_token"].(string)), "auth_time")
	require.NotContains(t, decodeJWTClaims(t, refreshed["id_token"].(string)), "auth_time")

	// A credential check is evidence of the time: Dex authenticated the
	// user now. A refresh keeps that time; a later login does not move it.
	b := e.userAgent(t)
	authURL, verifier = e.authURL("local")
	tok = e.redeem(t, e.password(t, b, e.get(t, b, authURL)), verifier)
	loginTime := e.clock.Now()
	require.Equal(t, loginTime, unixClaim(decodeJWTClaims(t, tok["access_token"].(string))["auth_time"]))
	require.Equal(t, loginTime, unixClaim(e.introspect(t, tok["refresh_token"].(string))["auth_time"]))
	e.clock.advance(time.Minute)
	authURL, verifier = e.oidcURL("local", oauth2.SetAuthURLParam("prompt", "login"))
	e.redeem(t, e.password(t, b, e.get(t, b, authURL)), verifier)
	refreshed = e.refresh(t, tok["refresh_token"].(string))
	require.Equal(t, loginTime, unixClaim(decodeJWTClaims(t, refreshed["access_token"].(string))["auth_time"]))
	require.Equal(t, loginTime, unixClaim(decodeJWTClaims(t, refreshed["id_token"].(string))["auth_time"]))
}

// TestAuthorizeMaxAge: a max_age too large for a duration asks for nothing
// more than the largest one; a session still meets it.
func TestAuthorizeMaxAge(t *testing.T) {
	e := newStepUpEnv(t, nil)
	b := e.userAgent(t)
	authURL, verifier := e.authURL("local")
	e.redeem(t, e.password(t, b, e.get(t, b, authURL)), verifier)

	authURL, verifier = e.authURL("local", oauth2.SetAuthURLParam("max_age", "9300000000"), oauth2.SetAuthURLParam("prompt", "none"))
	e.redeem(t, e.get(t, b, authURL), verifier)
}

// TestAuthorizeSessionConnectorCannotMeetRequirements: a session does not
// pin its connector when a login through that connector cannot meet the
// request's requirements. The user picks a connector that can, instead of
// the request failing with unmet_authentication_requirements.
func TestAuthorizeSessionConnectorCannotMeetRequirements(t *testing.T) {
	e := newStepUpEnv(t, nil)
	b := e.userAgent(t)
	authURL, verifier := e.authURL("mock")
	e.redeem(t, e.get(t, b, authURL), verifier)

	authURL, _ = e.authURL("", oauth2.SetAuthURLParam("acr_values", acrPwd))
	s := e.get(t, b, authURL)
	require.True(t, s.at("/auth"), "the connector selection, not the session's connector")
	authURL, verifier = e.authURL("local", oauth2.SetAuthURLParam("acr_values", acrPwd))
	tok := e.redeem(t, e.password(t, b, e.get(t, b, authURL)), verifier)
	require.Equal(t, acrPwd, decodeJWTClaims(t, tok["access_token"].(string))["acr"])

	// Without requirements the session's connector is still used.
	authURL, verifier = e.authURL("")
	e.redeem(t, e.get(t, b, authURL), verifier)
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
