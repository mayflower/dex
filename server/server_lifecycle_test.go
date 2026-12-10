package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/server/apiserver"
	"github.com/dexidp/dex/server/device"
	"github.com/dexidp/dex/server/grants"
	"github.com/dexidp/dex/server/lifecycle"
	dexoauth2 "github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
)

// controlAPI changes authorization controls through the gRPC API, the
// operator's administration path.
func controlAPI(t *testing.T, s *Server, target *api.AuthorizationTarget, action api.AuthorizationAction) *api.AuthorizationControl {
	t.Helper()
	resp, err := apiserver.NewAPI(s.storage, s.logger, "test", nil, nil, nil).UpdateAuthorizationControl(t.Context(), &api.UpdateAuthorizationControlReq{Target: target, Action: action, Reason: "test"})
	require.NoError(t, err)
	return resp.Control
}

var (
	disable = api.AuthorizationAction_AUTHORIZATION_ACTION_DISABLE
	enable  = api.AuthorizationAction_AUTHORIZATION_ACTION_ENABLE
	revoke  = api.AuthorizationAction_AUTHORIZATION_ACTION_REVOKE
)

func principalTarget(conn, sub string) *api.AuthorizationTarget {
	return &api.AuthorizationTarget{Scope: storage.ControlPrincipal, ConnectorId: conn, Subject: sub}
}

// pastSecond waits until tokens issued now carry an iat after the control
// change at changed: JWT iat has second resolution, and a token issued in
// the same second as a change counts as issued before it.
func pastSecond(changed int64) {
	time.Sleep(time.Until(time.Unix(changed+1, 0)))
}

func tokenError(t *testing.T, err error) string {
	t.Helper()
	require.Error(t, err)
	return retrieveErrorCode(t, err)
}

// TestInteropAuthorizationLifecycle disables a user and re-enables them: new
// authority stops at once, existing tokens become inactive at introspection
// and refresh, an offline validator keeps accepting the access token until
// it expires, and re-enabling revives nothing.
func TestInteropAuthorizationLifecycle(t *testing.T) {
	e := newResourceCodeEnv(t)
	ctx := t.Context()
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "rs-refresh", Secret: "rs-refresh-secret", Authorization: &storage.ClientAuthorization{
		Introspection: &storage.IntrospectionPolicy{Enabled: true, RefreshTokenClients: []string{"crm-app"}},
	}}))
	c := browser(e.client.Transport)
	validator := e.apiValidator(t)
	login := func(t *testing.T) *oauth2.Token {
		params, verifier := authorizeResource(t, c, e.conf, crmResource, []string{"offline_access", "crm.read"})
		require.NotEmpty(t, params.Get("code"), params.Get("error_description"))
		tok, err := e.conf.Exchange(e.ctx, params.Get("code"), oauth2.VerifierOption(verifier))
		require.NoError(t, err)
		require.NotEmpty(t, tok.RefreshToken)
		return tok
	}
	active := func(t *testing.T, tok *oauth2.Token) (bool, bool) {
		access := e.introspect(t, tok.AccessToken)["active"] == true
		refresh := introspectAs(t, e.interopEnv, "rs-refresh", "rs-refresh-secret", tok.RefreshToken)["active"] == true
		return access, refresh
	}

	tok := login(t)
	access, refresh := active(t, tok)
	require.True(t, access)
	require.True(t, refresh)
	claims, err := validator.Validate(ctx, tok.AccessToken, crmResource)
	require.NoError(t, err)

	// A code issued before the disablement and redeemed after it.
	pending, pendingVerifier := authorizeResource(t, c, e.conf, crmResource, []string{"crm.read"})
	require.NotEmpty(t, pending.Get("code"))

	ctl := controlAPI(t, e.server, principalTarget("mock", mockUserID), disable)
	require.True(t, ctl.Disabled)

	// Online: inactive immediately.
	access, refresh = active(t, tok)
	require.False(t, access, "the access token is inactive at introspection")
	require.False(t, refresh, "the refresh token is inactive at introspection")
	require.Equal(t, "invalid_grant", tokenError(t, func() error {
		_, err := e.conf.TokenSource(e.ctx, &oauth2.Token{RefreshToken: tok.RefreshToken}).Token()
		return err
	}()))
	_, err = e.conf.Exchange(e.ctx, pending.Get("code"), oauth2.VerifierOption(pendingVerifier))
	require.Equal(t, "invalid_grant", tokenError(t, err), "a code issued before is not redeemed")

	// No new authorization.
	scoped := *e.conf
	scoped.Scopes = []string{"crm.read"}
	authURL := scoped.AuthCodeURL("st", oauth2.S256ChallengeOption(oauth2.GenerateVerifier()),
		oauth2.SetAuthURLParam("connector_id", "mock"), oauth2.SetAuthURLParam("resource", crmResource))
	resp, err := c.Get(authURL)
	require.NoError(t, err)
	if resp.StatusCode == http.StatusOK && strings.HasSuffix(resp.Request.URL.Path, "/approval") {
		// The resource's approval page; the refusal follows the approval.
		resp.Body.Close()
		resp, err = c.PostForm(resp.Request.URL.String(), url.Values{"req": {resp.Request.URL.Query().Get("req")}, "approval": {"approve"}})
		require.NoError(t, err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	requireAccessDenied(t, resp, string(page))

	// Offline: a resource server that validates the JWT locally accepts it
	// until it expires; that is the documented residual lifetime.
	_, err = validator.Validate(ctx, tok.AccessToken, crmResource)
	require.NoError(t, err, "offline validation does not see the disablement")
	expired := *validator
	expired.Now = func() time.Time { return time.Unix(claims.Expiry, 0).Add(31 * time.Second) }
	_, err = expired.Validate(ctx, tok.AccessToken, crmResource)
	require.Error(t, err, "the residual ends with the token's lifetime")

	// Re-enabling allows new sign-ins and revives nothing.
	ctl = controlAPI(t, e.server, principalTarget("mock", mockUserID), enable)
	require.False(t, ctl.Disabled)
	access, refresh = active(t, tok)
	require.False(t, access)
	require.False(t, refresh)
	_, err = e.conf.TokenSource(e.ctx, &oauth2.Token{RefreshToken: tok.RefreshToken}).Token()
	require.Equal(t, "invalid_grant", tokenError(t, err))
	_, err = e.conf.Exchange(e.ctx, pending.Get("code"), oauth2.VerifierOption(pendingVerifier))
	require.Equal(t, "invalid_grant", tokenError(t, err), "the old code stays retired")

	pastSecond(ctl.UpdatedAt)
	fresh := login(t)
	access, refresh = active(t, fresh)
	require.True(t, access)
	require.True(t, refresh)
	refreshed, err := e.conf.TokenSource(e.ctx, &oauth2.Token{RefreshToken: fresh.RefreshToken}).Token()
	require.NoError(t, err)
	require.NotEmpty(t, refreshed.AccessToken)
}

// TestAuthorizationControlScopes disables one user-client relationship, one
// client, and one client_credentials principal; nothing else is affected.
func TestAuthorizationControlScopes(t *testing.T) {
	e := newResourceCodeEnv(t)
	ctx := t.Context()
	c := browser(e.client.Transport)
	other := e.oauth2Config("other-app", "other-secret", oauth2.AuthStyleInHeader)
	canAuthorize := func(conf *oauth2.Config) bool {
		cfg := *conf
		cfg.Scopes = []string{"openid"}
		resp, err := c.Get(cfg.AuthCodeURL("st", oauth2.S256ChallengeOption(oauth2.GenerateVerifier()), oauth2.SetAuthURLParam("connector_id", "mock")))
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusSeeOther, resp.StatusCode)
		loc, err := url.Parse(resp.Header.Get("Location"))
		require.NoError(t, err)
		if loc.Query().Get("error") != "" {
			requireAccessDenied(t, resp, "")
			return false
		}
		require.NotEmpty(t, loc.Query().Get("code"), loc.String())
		return true
	}
	require.True(t, canAuthorize(e.conf))
	require.True(t, canAuthorize(other))

	controlAPI(t, e.server, &api.AuthorizationTarget{Scope: storage.ControlUserClient, ConnectorId: "mock", Subject: mockUserID, ClientId: "crm-app"}, disable)
	require.False(t, canAuthorize(e.conf), "the user may no longer use crm-app")
	require.True(t, canAuthorize(other), "the user's other clients are unaffected")

	// client_credentials: the client is its own principal.
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "svc", Secret: "svc-secret"}))
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "svc2", Secret: "svc2-secret"}))
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "rs", Secret: "rs-secret", Authorization: &storage.ClientAuthorization{
		Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenClients: []string{"svc", "svc2"}},
	}}))
	cc := func(id string) clientcredentials.Config {
		return clientcredentials.Config{ClientID: id, ClientSecret: id + "-secret", TokenURL: e.provider.Endpoint().TokenURL, Scopes: []string{"openid"}}
	}
	svc, svc2 := cc("svc"), cc("svc2")
	tok, err := svc.Token(e.ctx)
	require.NoError(t, err)
	require.Equal(t, true, introspectAs(t, e.interopEnv, "rs", "rs-secret", tok.AccessToken)["active"])

	controlAPI(t, e.server, principalTarget(lifecycle.ClientConnector, "svc"), disable)
	_, err = svc.Token(e.ctx)
	require.Equal(t, "invalid_grant", tokenError(t, err))
	require.Equal(t, false, introspectAs(t, e.interopEnv, "rs", "rs-secret", tok.AccessToken)["active"], "a workload token without a user")
	_, err = svc2.Token(e.ctx)
	require.NoError(t, err)

	// Disabling a client stops every grant of that client.
	controlAPI(t, e.server, &api.AuthorizationTarget{Scope: storage.ControlClient, ClientId: "svc2"}, disable)
	_, err = svc2.Token(e.ctx)
	require.Equal(t, "unauthorized_client", tokenError(t, err))
	controlAPI(t, e.server, &api.AuthorizationTarget{Scope: storage.ControlClient, ClientId: "other-app"}, disable)
	require.False(t, canAuthorize(other))
}

// TestAuthorizationControlRevoke: a revocation retires what was
// issued without disabling anything, which is how consent withdrawal and
// "sign out everywhere" end existing tokens.
func TestAuthorizationControlRevoke(t *testing.T) {
	e := newResourceCodeEnv(t)
	c := browser(e.client.Transport)
	params, verifier := authorizeResource(t, c, e.conf, "", []string{"openid", "offline_access"})
	tok, err := e.conf.Exchange(e.ctx, params.Get("code"), oauth2.VerifierOption(verifier))
	require.NoError(t, err)

	userinfo := func(tok *oauth2.Token) error {
		_, err := e.provider.UserInfo(e.ctx, oauth2.StaticTokenSource(tok))
		return err
	}
	require.NoError(t, userinfo(tok))

	ctl := controlAPI(t, e.server, &api.AuthorizationTarget{Scope: storage.ControlUserClient, ConnectorId: "mock", Subject: mockUserID, ClientId: "crm-app"}, revoke)
	require.False(t, ctl.Disabled)
	_, err = e.conf.TokenSource(e.ctx, &oauth2.Token{RefreshToken: tok.RefreshToken}).Token()
	require.Equal(t, "invalid_grant", tokenError(t, err))
	require.Error(t, userinfo(tok), "userinfo is an online check too")

	pastSecond(ctl.UpdatedAt)
	params, verifier = authorizeResource(t, c, e.conf, "", []string{"openid", "offline_access"})
	fresh, err := e.conf.Exchange(e.ctx, params.Get("code"), oauth2.VerifierOption(verifier))
	require.NoError(t, err, "signing in again works")
	require.NoError(t, userinfo(fresh))
	_, err = e.conf.TokenSource(e.ctx, &oauth2.Token{RefreshToken: fresh.RefreshToken}).Token()
	require.NoError(t, err)
}

// TestDeletedClientDoesNotResurrect: a client recreated under a deleted
// client's ID does not inherit its refresh tokens.
func TestDeletedClientDoesNotResurrect(t *testing.T) {
	e := newResourceCodeEnv(t)
	ctx := t.Context()
	c := browser(e.client.Transport)
	params, verifier := authorizeResource(t, c, e.conf, "", []string{"openid", "offline_access"})
	tok, err := e.conf.Exchange(e.ctx, params.Get("code"), oauth2.VerifierOption(verifier))
	require.NoError(t, err)

	a := apiserver.NewAPI(e.server.storage, e.server.logger, "test", nil, nil, nil)
	resp, err := a.DeleteClient(ctx, &api.DeleteClientReq{Id: "crm-app"})
	require.NoError(t, err)
	require.False(t, resp.NotFound)
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "crm-app", Secret: "crm-secret", RedirectURIs: []string{interopRedirect}}))

	_, err = e.conf.TokenSource(e.ctx, &oauth2.Token{RefreshToken: tok.RefreshToken}).Token()
	require.Equal(t, "invalid_grant", tokenError(t, err))
	controls, err := a.ListAuthorizationControls(ctx, &api.ListAuthorizationControlsReq{})
	require.NoError(t, err)
	require.Len(t, controls.Controls, 1)
	require.Equal(t, "crm-app", controls.Controls[0].Target.ClientId)
	require.False(t, controls.Controls[0].Disabled, "the recreated client may be used")

	pastSecond(controls.Controls[0].UpdatedAt)
	params, verifier = authorizeResource(t, c, e.conf, "", []string{"openid", "offline_access"})
	_, err = e.conf.Exchange(e.ctx, params.Get("code"), oauth2.VerifierOption(verifier))
	require.NoError(t, err)
}

// TestAuthorizationControlDeviceRelease: a device approval is not released to
// a poll after the user was disabled, nor after re-enabling: the approval's
// code was issued before the change.
func TestAuthorizationControlDeviceRelease(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) { c.Now = time.Now })
	defer httpServer.Close()
	ctx := t.Context()
	issuer := s.issuerURL.String()
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "tv", Secret: "tv-secret", RedirectURIs: []string{s.issuerURL.AbsPath(dexoauth2.DeviceCallbackURI)}}))

	start := func(t *testing.T) (device.DeviceCodeResponse, *http.Response) {
		status, body := postForm(t, httpServer.Client(), issuer+"/device/code", url.Values{"client_id": {"tv"}, "client_secret": {"tv-secret"}, "scope": {"openid"}})
		require.Equal(t, http.StatusOK, status, body)
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		var code device.DeviceCodeResponse
		require.NoError(t, json.Unmarshal(raw, &code))
		c, page, _ := approveDevice(t, httpServer.Client().Transport, issuer, code.UserCode, "mock")
		return code, approveConsent(t, c, page)
	}
	approve := func(t *testing.T) string {
		code, resp := start(t)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		return code.DeviceCode
	}
	poll := func(deviceCode string) (int, map[string]any) {
		return postForm(t, httpServer.Client(), issuer+"/token", url.Values{
			"grant_type": {dexoauth2.GrantTypeDeviceCode}, "device_code": {deviceCode}, "client_id": {"tv"}, "client_secret": {"tv-secret"},
		})
	}

	deviceCode := approve(t)
	controlAPI(t, s, principalTarget("mock", mockUserID), disable)
	status, body := poll(deviceCode)
	require.Equal(t, http.StatusBadRequest, status, body)
	require.Equal(t, "invalid_grant", body["error"])
	ctl := controlAPI(t, s, principalTarget("mock", mockUserID), enable)
	status, body = poll(deviceCode)
	require.Equal(t, http.StatusBadRequest, status, body)
	require.Equal(t, "invalid_grant", body["error"], "tokens minted before the disablement stay retired")

	pastSecond(ctl.UpdatedAt)
	status, body = poll(approve(t))
	require.Equal(t, http.StatusOK, status, body)

	// Disabled before approval: the authorization response refuses, and
	// polling ends with access_denied instead of authorization_pending.
	ctl = controlAPI(t, s, &api.AuthorizationTarget{Scope: storage.ControlUserClient, ConnectorId: "mock", Subject: mockUserID, ClientId: "tv"}, disable)
	require.True(t, ctl.Disabled)
	code, resp := start(t)
	// The refusal goes to the device flow's client: Dex's own device
	// callback, with access_denied and the user code as state.
	require.True(t, strings.HasSuffix(resp.Request.URL.Path, "/device/callback"), resp.Request.URL.String())
	require.Equal(t, "access_denied", resp.Request.URL.Query().Get("error"))
	require.Equal(t, code.UserCode, resp.Request.URL.Query().Get("state"))
	status, body = poll(code.DeviceCode)
	require.Equal(t, http.StatusBadRequest, status, body)
	require.Equal(t, "access_denied", body["error"])
}

// TestAuthorizationControlPasswordAndExchange covers the password grant,
// ordinary token exchange and ID-JAG.
func TestAuthorizationControlPasswordAndExchange(t *testing.T) {
	httpServer, s := newIDJAGTestServer(t, map[string]grants.IDJAGPolicy{
		"client_1": {AllowedAudiences: []string{idJAGAudience}, AllowedScopes: []string{"chat.read"}},
	}, func(c *Config) {
		c.PasswordConnector = "test"
		c.Now = time.Now
	})
	defer httpServer.Close()
	mockConnectorDataTestStorage(t, s.storage)
	password := url.Values{"grant_type": {"password"}, "username": {"test"}, "password": {"test"}, "scope": {"openid"}, "client_id": {"client_1"}, "client_secret": {"secret_1"}}
	exchange := url.Values{
		"grant_type": {dexoauth2.GrantTypeTokenExchange}, "connector_id": {"mock"}, "subject_token_type": {dexoauth2.TokenTypeAccess},
		"subject_token": {"upstream-token"}, "client_id": {"client_1"}, "client_secret": {"secret_1"},
	}
	subjectToken := signSubjectToken(t, s, "client_1", "mock", true)
	idjag := idJAGRequest(subjectToken)
	idjag.Set("scope", "chat.read")

	for name, form := range map[string]url.Values{"password": password, "exchange": exchange, "id-jag": idjag} {
		rr := postToken(t, s, httpServer, form)
		require.Equal(t, http.StatusOK, rr.Code, "%s: %s", name, rr.Body.String())
	}

	controlAPI(t, s, principalTarget("test", mockUserID), disable)
	rr := postToken(t, s, httpServer, password)
	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	require.Contains(t, rr.Body.String(), `"invalid_grant"`)

	controlAPI(t, s, &api.AuthorizationTarget{Scope: storage.ControlUserClient, ConnectorId: "mock", Subject: mockUserID, ClientId: "client_1"}, disable)
	for name, form := range map[string]url.Values{"exchange": exchange, "id-jag": idjag} {
		rr := postToken(t, s, httpServer, form)
		require.Equal(t, http.StatusBadRequest, rr.Code, "%s: %s", name, rr.Body.String())
		require.Contains(t, rr.Body.String(), `"invalid_grant"`, name)
	}

	// The ID token presented for an ID-JAG was issued before the change:
	// after re-enabling it stays retired, a new one works.
	ctl := controlAPI(t, s, &api.AuthorizationTarget{Scope: storage.ControlUserClient, ConnectorId: "mock", Subject: mockUserID, ClientId: "client_1"}, enable)
	rr = postToken(t, s, httpServer, idjag)
	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	rr = postToken(t, s, httpServer, exchange)
	require.Equal(t, http.StatusOK, rr.Code, "an upstream token is new evidence: %s", rr.Body.String())
	pastSecond(ctl.UpdatedAt)
	idjag.Set("subject_token", signSubjectToken(t, s, "client_1", "mock", true))
	rr = postToken(t, s, httpServer, idjag)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
}

// failingControls fails reads of authorization controls only.
type failingControls struct{ storage.Storage }

func (failingControls) GetAuthorizationControl(context.Context, string) (storage.AuthorizationControl, error) {
	return storage.AuthorizationControl{}, io.ErrUnexpectedEOF
}

// TestAuthorizationControlStorageOutage: unreadable controls fail closed.
func TestAuthorizationControlStorageOutage(t *testing.T) {
	e := newInteropEnv(t, func(c *Config) { c.Storage = failingControls{c.Storage} })
	s := e.server
	require.NoError(t, s.storage.CreateClient(t.Context(), storage.Client{ID: "svc", Secret: "svc-secret"}))
	_, err := (&clientcredentials.Config{ClientID: "svc", ClientSecret: "svc-secret", TokenURL: e.provider.Endpoint().TokenURL}).Token(e.ctx)
	require.Equal(t, "server_error", tokenError(t, err))
}

// TestAuditAuthorizationControl: the admin change and the refused requests
// are audited without tokens or secrets.
func TestAuditAuthorizationControl(t *testing.T) {
	log := &auditLog{}
	e2 := newInteropEnv(t, auditConfig(log, nil))
	ctx := t.Context()
	require.NoError(t, e2.server.storage.CreateClient(ctx, storage.Client{ID: "crm-app", Secret: "crm-secret", RedirectURIs: []string{interopRedirect}}))
	conf := e2.oauth2Config("crm-app", "crm-secret", oauth2.AuthStyleInHeader)
	c := browser(e2.client.Transport)
	params, verifier := authorizeResource(t, c, conf, "", []string{"openid", "offline_access"})
	tok, err := conf.Exchange(e2.ctx, params.Get("code"), oauth2.VerifierOption(verifier))
	require.NoError(t, err)

	controlAPI(t, e2.server, principalTarget("mock", mockUserID), disable)
	_, err = conf.TokenSource(e2.ctx, &oauth2.Token{RefreshToken: tok.RefreshToken}).Token()
	require.Equal(t, "invalid_grant", tokenError(t, err))
	conf.Scopes = []string{"openid"}
	resp, err := c.Get(conf.AuthCodeURL("st", oauth2.S256ChallengeOption(oauth2.GenerateVerifier()), oauth2.SetAuthURLParam("connector_id", "mock")))
	require.NoError(t, err)
	resp.Body.Close()
	requireAccessDenied(t, resp, "")

	token := log.only(t, "token")
	last := token[len(token)-1]
	require.Equal(t, "failure", last["outcome"])
	require.Equal(t, "invalid_grant", last["reason"])
	authz := log.only(t, "authorize")
	last = authz[len(authz)-1]
	require.Equal(t, "failure", last["outcome"])
	require.Equal(t, "access_denied", last["reason"])
	require.NotContains(t, log.raw(), tok.RefreshToken)
	require.NotContains(t, log.raw(), tok.AccessToken)
	require.NotContains(t, log.raw(), "crm-secret")
}

// TestInteropAuthorizationControlAcrossReplicas races issuance on two
// replicas against a disablement through shared storage. Ordering: a request
// whose check runs after the control is committed is refused on every
// replica; a request that checked before may still succeed, but what it
// issued is inactive while disabled and stays retired after re-enabling.
func TestInteropAuthorizationControlAcrossReplicas(t *testing.T) {
	logClientVersions(t)
	for name, open := range replicaBackends(t) {
		t.Run(name, func(t *testing.T) {
			r := newReplicaPair(t, open)
			ctx := t.Context()
			suffix := uuid.NewString()[:8]
			svcID, rsID := "svc-"+suffix, "rs-"+suffix
			require.NoError(t, r.storage.CreateClient(ctx, storage.Client{ID: svcID, Secret: "svc-secret"}))
			require.NoError(t, r.storage.CreateClient(ctx, storage.Client{ID: rsID, Secret: "rs-secret", Authorization: &storage.ClientAuthorization{
				Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenClients: []string{svcID}, RefreshTokenClients: []string{r.clientID}},
			}}))
			t.Cleanup(func() {
				_ = r.storage.DeleteClient(context.Background(), svcID)
				_ = r.storage.DeleteClient(context.Background(), rsID)
			})
			hc := &http.Client{Transport: r.balancer}
			introspect := func(token string) bool {
				req, err := http.NewRequest(http.MethodPost, r.issuer+"/token/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
				require.NoError(t, err)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.SetBasicAuth(rsID, "rs-secret")
				resp, err := hc.Do(req)
				require.NoError(t, err)
				defer resp.Body.Close()
				require.Equal(t, http.StatusOK, resp.StatusCode)
				var body map[string]any
				require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
				return body["active"] == true
			}

			// A user's refresh chain and a workload's tokens.
			conf := r.conf("offline_access", "crm.read")
			verifier := oauth2.GenerateVerifier()
			params := authorize(t, browser(r.balancer), conf.AuthCodeURL("st", oauth2.S256ChallengeOption(verifier),
				oauth2.SetAuthURLParam("connector_id", r.connID), oauth2.SetAuthURLParam("resource", r.resource)))
			tok, err := conf.Exchange(r.ctx, params.Get("code"), oauth2.VerifierOption(verifier))
			require.NoError(t, err)

			type issued struct {
				started time.Time
				token   string
			}
			var (
				mu        sync.Mutex
				committed time.Time // zero until the disablement is committed
				ccTokens  []issued
				refreshes []issued
				late      []string // successes that started after the commit
			)
			commitTime := func() time.Time { mu.Lock(); defer mu.Unlock(); return committed }
			stop := make(chan struct{})
			var wg sync.WaitGroup
			for i := range 4 {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					h := r.replicas[i%2]
					for {
						select {
						case <-stop:
							return
						default:
						}
						started := time.Now()
						res := postFormTo(h, r.issuer, url.Values{"grant_type": {"client_credentials"}, "client_id": {svcID}, "client_secret": {"svc-secret"}})
						mu.Lock()
						if res.status == http.StatusOK {
							ccTokens = append(ccTokens, issued{started, res.str("access_token")})
							if !committed.IsZero() && started.After(committed) {
								late = append(late, "client_credentials")
							}
						}
						mu.Unlock()
					}
				}(i)
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				current := tok.RefreshToken
				for i := 0; ; i++ {
					select {
					case <-stop:
						return
					default:
					}
					started := time.Now()
					res := postRefreshTo(t, r.replicas[i%2], r.issuer, r.clientID, "s", current)
					if res.status != http.StatusOK {
						continue
					}
					mu.Lock()
					refreshes = append(refreshes, issued{started, res.str("refresh_token")})
					if !committed.IsZero() && started.After(committed) {
						late = append(late, "refresh")
					}
					mu.Unlock()
					current = res.str("refresh_token")
				}
			}()

			// Disable only once both kinds of issuance are under way: a fixed
			// pause is too short on a loaded machine.
			require.Eventually(t, func() bool {
				mu.Lock()
				defer mu.Unlock()
				return len(ccTokens) > 0 && len(refreshes) > 0
			}, 30*time.Second, 10*time.Millisecond, "issuance runs before the disablement")
			lc := &lifecycle.Checker{Storage: r.storage}
			_, err = lc.Apply(ctx, storage.AuthorizationTarget{Scope: storage.ControlPrincipal, ConnectorID: lifecycle.ClientConnector, Subject: svcID}, lifecycle.Disable, "")
			require.NoError(t, err)
			_, err = lc.Apply(ctx, storage.AuthorizationTarget{Scope: storage.ControlPrincipal, ConnectorID: r.connID, Subject: mockUserID}, lifecycle.Disable, "")
			require.NoError(t, err)
			mu.Lock()
			committed = time.Now()
			mu.Unlock()
			time.Sleep(100 * time.Millisecond)
			close(stop)
			wg.Wait()
			require.False(t, commitTime().IsZero())
			require.Empty(t, late, "nothing is issued after the commit, on either replica")
			require.NotEmpty(t, ccTokens, "issuance ran before the disablement")
			require.NotEmpty(t, refreshes)

			for _, it := range ccTokens {
				require.False(t, introspect(it.token), "a workload token issued before or during the race is inactive")
			}
			for _, it := range refreshes {
				require.False(t, introspect(it.token))
			}

			// Re-enabling revives none of them.
			_, err = lc.Apply(ctx, storage.AuthorizationTarget{Scope: storage.ControlPrincipal, ConnectorID: lifecycle.ClientConnector, Subject: svcID}, lifecycle.Enable, "")
			require.NoError(t, err)
			_, err = lc.Apply(ctx, storage.AuthorizationTarget{Scope: storage.ControlPrincipal, ConnectorID: r.connID, Subject: mockUserID}, lifecycle.Enable, "")
			require.NoError(t, err)
			for _, it := range ccTokens {
				require.False(t, introspect(it.token))
			}
			last := refreshes[len(refreshes)-1].token
			require.False(t, introspect(last))
			res := postRefresh(t, hc, r.issuer, r.clientID, "s", last, nil)
			require.Equal(t, http.StatusBadRequest, res.status, res.body)
			require.Equal(t, "invalid_grant", res.str("error"))
		})
	}
}

// postFormTo posts a token request straight to one replica's handler.
func postFormTo(h http.Handler, issuer string, form url.Values) refreshResult {
	req, _ := http.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var body map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &body)
	return refreshResult{status: rr.Code, body: body}
}

// requireAccessDenied checks that an authorization request was refused with
// an access_denied error response to the client (RFC 6749 §4.1.2.1), with
// its state and the issuer (RFC 9207), instead of an error page.
func requireAccessDenied(t *testing.T, resp *http.Response, msg string) {
	t.Helper()
	require.Equal(t, http.StatusSeeOther, resp.StatusCode, msg)
	loc, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	require.Equal(t, "client.example", loc.Host)
	require.Equal(t, "access_denied", loc.Query().Get("error"))
	require.Equal(t, "st", loc.Query().Get("state"))
	require.NotEmpty(t, loc.Query().Get("iss"))
	require.Empty(t, loc.Query().Get("code"))
}
