package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/server/apiserver"
	"github.com/dexidp/dex/server/grants"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
)

// The mock connector signs every user in as this user.
const lifecycleUserID = "0-385-28089-0"

// lifecycleRedirect is the clients' redirect URI. Nothing serves it: the
// browser stops at the redirect and reads the authorization response from
// its URL.
const lifecycleRedirect = "https://client.example/callback"

var (
	disable = api.AuthorizationAction_AUTHORIZATION_ACTION_DISABLE
	enable  = api.AuthorizationAction_AUTHORIZATION_ACTION_ENABLE
	revoke  = api.AuthorizationAction_AUTHORIZATION_ACTION_REVOKE
)

type lifecycleEnv struct {
	t      *testing.T
	http   *httptest.Server
	server *Server
}

// newLifecycleEnv serves the mock connector with the clients "app" and
// "other-app", both redirecting to lifecycleRedirect.
func newLifecycleEnv(t *testing.T, updateConfig func(c *Config)) *lifecycleEnv {
	t.Helper()
	httpServer, s := newTestServer(t, func(c *Config) {
		c.Now = time.Now
		for _, id := range []string{"app", "other-app"} {
			require.NoError(t, c.Storage.CreateClient(t.Context(), storage.Client{ID: id, Secret: id + "-secret", RedirectURIs: []string{lifecycleRedirect}}))
		}
		if updateConfig != nil {
			updateConfig(c)
		}
	})
	t.Cleanup(httpServer.Close)
	return &lifecycleEnv{t: t, http: httpServer, server: s}
}

// control changes an authorization control through the gRPC API, the
// operator's administration path.
func (e *lifecycleEnv) control(target *api.AuthorizationTarget, action api.AuthorizationAction) *api.AuthorizationControl {
	e.t.Helper()
	resp, err := apiserver.NewAPI(e.server.storage, e.server.logger, "test", nil, nil, nil).UpdateAuthorizationControl(e.t.Context(), &api.UpdateAuthorizationControlReq{Target: target, Action: action, Reason: "test"})
	require.NoError(e.t, err)
	return resp.Control
}

func principalTarget(conn, sub string) *api.AuthorizationTarget {
	return &api.AuthorizationTarget{Scope: storage.ControlPrincipal, ConnectorId: conn, Subject: sub}
}

// authorize runs the authorization code flow through the mock connector and
// returns the parameters of the authorization response.
func (e *lifecycleEnv) authorize(clientID string, scopes ...string) url.Values {
	e.t.Helper()
	jar, err := cookiejar.New(nil)
	require.NoError(e.t, err)
	issuer, err := url.Parse(e.http.URL)
	require.NoError(e.t, err)
	browser := &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Host != issuer.Host {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	q := url.Values{
		"client_id": {clientID}, "redirect_uri": {lifecycleRedirect}, "response_type": {"code"},
		"scope": {strings.Join(append([]string{"openid"}, scopes...), " ")}, "state": {"st"}, "connector_id": {"mock"},
	}
	resp, err := browser.Get(e.http.URL + "/auth?" + q.Encode())
	require.NoError(e.t, err)
	defer resp.Body.Close()
	require.Equal(e.t, http.StatusSeeOther, resp.StatusCode)
	loc, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(e.t, err)
	require.Equal(e.t, "client.example", loc.Host, loc.String())
	require.Equal(e.t, "st", loc.Query().Get("state"))
	return loc.Query()
}

// login signs in at clientID and redeems the code.
func (e *lifecycleEnv) login(clientID string) map[string]any {
	e.t.Helper()
	params := e.authorize(clientID, "offline_access")
	require.NotEmpty(e.t, params.Get("code"), params.Get("error"))
	status, body := e.exchange(clientID, params.Get("code"))
	require.Equal(e.t, http.StatusOK, status, body)
	require.NotEmpty(e.t, body["refresh_token"])
	return body
}

func (e *lifecycleEnv) token(clientID string, form url.Values) (int, map[string]any) {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodPost, e.http.URL+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, clientID+"-secret")
	rr := httptest.NewRecorder()
	e.server.ServeHTTP(rr, req)
	var body map[string]any
	require.NoError(e.t, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
	return rr.Code, body
}

func (e *lifecycleEnv) exchange(clientID, code string) (int, map[string]any) {
	e.t.Helper()
	return e.token(clientID, url.Values{"grant_type": {oauth2.GrantTypeAuthorizationCode}, "code": {code}, "redirect_uri": {lifecycleRedirect}})
}

func (e *lifecycleEnv) refresh(clientID string, refreshToken any) (int, map[string]any) {
	e.t.Helper()
	return e.token(clientID, url.Values{"grant_type": {oauth2.GrantTypeRefreshToken}, "refresh_token": {refreshToken.(string)}})
}

func (e *lifecycleEnv) clientCredentials(clientID string) (int, map[string]any) {
	e.t.Helper()
	return e.token(clientID, url.Values{"grant_type": {oauth2.GrantTypeClientCredentials}, "scope": {"openid"}})
}

// active introspects a token.
func (e *lifecycleEnv) active(token any) bool {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodPost, e.http.URL+"/token/introspect", strings.NewReader(url.Values{"token": {token.(string)}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	e.server.ServeHTTP(rr, req)
	require.Equal(e.t, http.StatusOK, rr.Code, rr.Body.String())
	var body map[string]any
	require.NoError(e.t, json.Unmarshal(rr.Body.Bytes(), &body))
	return body["active"] == true
}

func (e *lifecycleEnv) userinfo(accessToken any) int {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodGet, e.http.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken.(string))
	rr := httptest.NewRecorder()
	e.server.ServeHTTP(rr, req)
	return rr.Code
}

// pastSecond waits until tokens issued now carry an iat after the control
// change at changed: JWT iat has second resolution, and a token issued in
// the same second as a change counts as issued before it.
func pastSecond(changed int64) {
	time.Sleep(time.Until(time.Unix(changed+1, 0)))
}

func requireTokenError(t *testing.T, want string, status int, body map[string]any) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, status, body)
	require.Equal(t, want, body["error"], body)
}

// TestAuthorizationControlLifecycle disables a user and re-enables them: new
// authority stops at once, existing tokens become inactive at introspection,
// userinfo and refresh, and re-enabling revives nothing.
func TestAuthorizationControlLifecycle(t *testing.T) {
	e := newLifecycleEnv(t, nil)
	tok := e.login("app")
	require.True(t, e.active(tok["access_token"]))
	require.True(t, e.active(tok["refresh_token"]))
	require.Equal(t, http.StatusOK, e.userinfo(tok["access_token"]))

	// A code issued before the disablement and redeemed after it.
	pending := e.authorize("app").Get("code")
	require.NotEmpty(t, pending)

	ctl := e.control(principalTarget("mock", lifecycleUserID), disable)
	require.True(t, ctl.Disabled)

	require.False(t, e.active(tok["access_token"]), "the access token is inactive at introspection")
	require.False(t, e.active(tok["refresh_token"]), "the refresh token is inactive at introspection")
	require.Equal(t, http.StatusUnauthorized, e.userinfo(tok["access_token"]))
	status, body := e.refresh("app", tok["refresh_token"])
	requireTokenError(t, "invalid_grant", status, body)
	status, body = e.exchange("app", pending)
	requireTokenError(t, "invalid_grant", status, body)

	// No new authorization: the refusal goes to the client.
	params := e.authorize("app")
	require.Equal(t, "access_denied", params.Get("error"))
	require.Empty(t, params.Get("code"))

	// Re-enabling allows new sign-ins and revives nothing.
	ctl = e.control(principalTarget("mock", lifecycleUserID), enable)
	require.False(t, ctl.Disabled)
	require.False(t, e.active(tok["access_token"]))
	require.False(t, e.active(tok["refresh_token"]))
	status, body = e.refresh("app", tok["refresh_token"])
	requireTokenError(t, "invalid_grant", status, body)
	status, body = e.exchange("app", pending)
	requireTokenError(t, "invalid_grant", status, body)

	pastSecond(ctl.UpdatedAt)
	fresh := e.login("app")
	require.True(t, e.active(fresh["access_token"]))
	require.True(t, e.active(fresh["refresh_token"]))
	status, body = e.refresh("app", fresh["refresh_token"])
	require.Equal(t, http.StatusOK, status, body)
}

// TestAuthorizationControlScopes disables one user-client relationship, one
// client_credentials principal and one client; nothing else is affected.
func TestAuthorizationControlScopes(t *testing.T) {
	e := newLifecycleEnv(t, nil)
	ctx := t.Context()
	canAuthorize := func(clientID string) bool {
		params := e.authorize(clientID)
		if params.Get("error") != "" {
			require.Equal(t, "access_denied", params.Get("error"))
			return false
		}
		require.NotEmpty(t, params.Get("code"))
		return true
	}
	require.True(t, canAuthorize("app"))
	require.True(t, canAuthorize("other-app"))

	e.control(&api.AuthorizationTarget{Scope: storage.ControlUserClient, ConnectorId: "mock", Subject: lifecycleUserID, ClientId: "app"}, disable)
	require.False(t, canAuthorize("app"), "the user may no longer use app")
	require.True(t, canAuthorize("other-app"), "the user's other clients are unaffected")

	// client_credentials: the client is its own principal.
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "svc", Secret: "svc-secret"}))
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "svc2", Secret: "svc2-secret"}))
	status, tok := e.clientCredentials("svc")
	require.Equal(t, http.StatusOK, status, tok)
	require.True(t, e.active(tok["access_token"]))

	e.control(principalTarget("", "svc"), disable)
	status, body := e.clientCredentials("svc")
	requireTokenError(t, "invalid_grant", status, body)
	require.False(t, e.active(tok["access_token"]), "a client_credentials token is inactive")
	status, body = e.clientCredentials("svc2")
	require.Equal(t, http.StatusOK, status, body)

	// Disabling a client stops every grant of that client.
	e.control(&api.AuthorizationTarget{Scope: storage.ControlClient, ClientId: "svc2"}, disable)
	status, body = e.clientCredentials("svc2")
	requireTokenError(t, "unauthorized_client", status, body)
	e.control(&api.AuthorizationTarget{Scope: storage.ControlClient, ClientId: "other-app"}, disable)
	require.False(t, canAuthorize("other-app"))
}

// TestAuthorizationControlRevoke: a revocation retires what was issued
// without disabling anything, which is how consent withdrawal and "sign out
// everywhere" end existing tokens.
func TestAuthorizationControlRevoke(t *testing.T) {
	e := newLifecycleEnv(t, nil)
	tok := e.login("app")
	other := e.login("other-app")

	ctl := e.control(&api.AuthorizationTarget{Scope: storage.ControlUserClient, ConnectorId: "mock", Subject: lifecycleUserID, ClientId: "app"}, revoke)
	require.False(t, ctl.Disabled)
	status, body := e.refresh("app", tok["refresh_token"])
	requireTokenError(t, "invalid_grant", status, body)
	require.Equal(t, http.StatusUnauthorized, e.userinfo(tok["access_token"]), "userinfo is an online check too")
	require.True(t, e.active(other["refresh_token"]), "only that client relationship")

	pastSecond(ctl.UpdatedAt)
	fresh := e.login("app")
	require.Equal(t, http.StatusOK, e.userinfo(fresh["access_token"]), "signing in again works")
	status, body = e.refresh("app", fresh["refresh_token"])
	require.Equal(t, http.StatusOK, status, body)
}

// TestDeletedClientDoesNotResurrect: a client recreated under a deleted
// client's ID does not inherit its refresh tokens.
func TestDeletedClientDoesNotResurrect(t *testing.T) {
	e := newLifecycleEnv(t, nil)
	ctx := t.Context()
	tok := e.login("app")

	a := apiserver.NewAPI(e.server.storage, e.server.logger, "test", nil, nil, nil)
	resp, err := a.DeleteClient(ctx, &api.DeleteClientReq{Id: "app"})
	require.NoError(t, err)
	require.False(t, resp.NotFound)
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "app", Secret: "app-secret", RedirectURIs: []string{lifecycleRedirect}}))

	status, body := e.refresh("app", tok["refresh_token"])
	requireTokenError(t, "invalid_grant", status, body)
	require.False(t, e.active(tok["access_token"]))
	controls, err := a.ListAuthorizationControls(ctx, &api.ListAuthorizationControlsReq{})
	require.NoError(t, err)
	require.Len(t, controls.Controls, 1)
	require.Equal(t, "app", controls.Controls[0].Target.ClientId)
	require.False(t, controls.Controls[0].Disabled, "the recreated client may be used")

	pastSecond(controls.Controls[0].UpdatedAt)
	e.login("app")
}

// TestAuthorizationControlPasswordAndExchange covers the password grant,
// ordinary token exchange and ID-JAG issuance.
func TestAuthorizationControlPasswordAndExchange(t *testing.T) {
	httpServer, s := newIDJAGTestServer(t, map[string]grants.IDJAGPolicy{
		"client_1": {AllowedAudiences: []string{idJAGAudience}, AllowedScopes: []string{"chat.read"}},
	}, func(c *Config) {
		c.PasswordConnector = "test"
		c.Now = time.Now
	})
	defer httpServer.Close()
	e := &lifecycleEnv{t: t, http: httpServer, server: s}
	mockConnectorDataTestStorage(t, s.storage)
	password := url.Values{"grant_type": {"password"}, "username": {"test"}, "password": {"test"}, "scope": {"openid"}, "client_id": {"client_1"}, "client_secret": {"secret_1"}}
	exchange := url.Values{
		"grant_type": {oauth2.GrantTypeTokenExchange}, "connector_id": {"mock"}, "subject_token_type": {oauth2.TokenTypeAccess},
		"subject_token": {"upstream-token"}, "client_id": {"client_1"}, "client_secret": {"secret_1"},
	}
	idjag := idJAGRequest(signSubjectToken(t, s, "client_1", "mock", true))
	idjag.Set("scope", "chat.read")

	for name, form := range map[string]url.Values{"password": password, "exchange": exchange, "id-jag": idjag} {
		rr := postToken(t, s, httpServer, form)
		require.Equal(t, http.StatusOK, rr.Code, "%s: %s", name, rr.Body.String())
	}

	e.control(principalTarget("test", lifecycleUserID), disable)
	rr := postToken(t, s, httpServer, password)
	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	require.Contains(t, rr.Body.String(), `"invalid_grant"`)

	e.control(&api.AuthorizationTarget{Scope: storage.ControlUserClient, ConnectorId: "mock", Subject: lifecycleUserID, ClientId: "client_1"}, disable)
	for name, form := range map[string]url.Values{"exchange": exchange, "id-jag": idjag} {
		rr := postToken(t, s, httpServer, form)
		require.Equal(t, http.StatusBadRequest, rr.Code, "%s: %s", name, rr.Body.String())
		require.Contains(t, rr.Body.String(), `"invalid_grant"`, name)
	}

	// The ID token presented for an ID-JAG was issued before the change:
	// after re-enabling it stays retired, a new one works.
	ctl := e.control(&api.AuthorizationTarget{Scope: storage.ControlUserClient, ConnectorId: "mock", Subject: lifecycleUserID, ClientId: "client_1"}, enable)
	rr = postToken(t, s, httpServer, idjag)
	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	rr = postToken(t, s, httpServer, exchange)
	require.Equal(t, http.StatusOK, rr.Code, "an upstream token is new evidence: %s", rr.Body.String())
	pastSecond(ctl.UpdatedAt)
	idjag.Set("subject_token", signSubjectToken(t, s, "client_1", "mock", true))
	rr = postToken(t, s, httpServer, idjag)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
}

// TestAuthorizationControlDeviceCallback: the device flow redeems the code of
// the user's approval at its callback; a code issued before a disablement is
// refused there and left unconsumed.
func TestAuthorizationControlDeviceCallback(t *testing.T) {
	e := newLifecycleEnv(t, nil)
	ctx := t.Context()
	s := e.server
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "tv", RedirectURIs: []string{oauth2.DeviceCallbackURI}}))
	expiry := time.Now().Add(5 * time.Minute)
	require.NoError(t, s.storage.CreateAuthCode(ctx, storage.AuthCode{
		ID: "approval", ClientID: "tv", RedirectURI: oauth2.DeviceCallbackURI, Scopes: []string{"openid"},
		ConnectorID: "mock", Claims: storage.Claims{UserID: lifecycleUserID}, Expiry: expiry,
	}))
	require.NoError(t, s.storage.CreateDeviceRequest(ctx, storage.DeviceRequest{UserCode: "ABCD-EFGH", DeviceCode: "device", ClientID: "tv", Scopes: []string{"openid"}, Expiry: expiry}))
	require.NoError(t, s.storage.CreateDeviceToken(ctx, storage.DeviceToken{DeviceCode: "device", Status: oauth2.DeviceTokenPending, Expiry: expiry}))

	e.control(principalTarget("mock", lifecycleUserID), disable)
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, e.http.URL+"/device/callback?"+url.Values{"state": {"ABCD-EFGH"}, "code": {"approval"}}.Encode(), nil))
	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())

	_, err := s.storage.GetAuthCode(ctx, "approval")
	require.NoError(t, err, "the refused code is not consumed")
	tok, err := s.storage.GetDeviceToken(ctx, "device")
	require.NoError(t, err)
	require.Equal(t, oauth2.DeviceTokenPending, tok.Status, "no token is released to the device")
}

// failingControls fails reads of authorization controls only.
type failingControls struct{ storage.Storage }

func (failingControls) GetAuthorizationControl(context.Context, string) (storage.AuthorizationControl, error) {
	return storage.AuthorizationControl{}, io.ErrUnexpectedEOF
}

// TestAuthorizationControlStorageOutage: unreadable controls fail closed.
func TestAuthorizationControlStorageOutage(t *testing.T) {
	e := newLifecycleEnv(t, func(c *Config) { c.Storage = failingControls{c.Storage} })
	require.NoError(t, e.server.storage.CreateClient(t.Context(), storage.Client{ID: "svc", Secret: "svc-secret"}))
	status, body := e.clientCredentials("svc")
	require.Equal(t, http.StatusInternalServerError, status, body)
	require.Equal(t, "server_error", body["error"])
}

// slowRefreshConnector holds a refresh until it is released, like an
// upstream identity provider that answers late.
type slowRefreshConnector struct {
	connector.CallbackConnector
	refresher connector.RefreshConnector
	entered   chan struct{}
	release   chan struct{}
}

func (c *slowRefreshConnector) Refresh(ctx context.Context, s connector.Scopes, ident connector.Identity) (connector.Identity, error) {
	close(c.entered)
	<-c.release
	return c.refresher.Refresh(ctx, s, ident)
}

// TestRefreshRevokedDuringUpstreamRefresh: a revocation committed while a
// refresh waits for the upstream connector, longer than the revocation's
// settle window, is not answered with an active access token.
func TestRefreshRevokedDuringUpstreamRefresh(t *testing.T) {
	setSessionsEnabled(t, false)
	e := newLifecycleEnv(t, nil)
	ctx := t.Context()
	tok := e.login("app")

	cached, err := e.server.connectors.Get(ctx, "mock")
	require.NoError(t, err)
	slow := &slowRefreshConnector{
		CallbackConnector: cached.Connector.(connector.CallbackConnector),
		refresher:         cached.Connector.(connector.RefreshConnector),
		entered:           make(chan struct{}),
		release:           make(chan struct{}),
	}
	original := cached
	cached.Connector = slow
	e.server.connectors.Set("mock", cached)
	t.Cleanup(func() { e.server.connectors.Set("mock", original) })

	type result struct {
		status int
		body   map[string]any
	}
	done := make(chan result, 1)
	go func() {
		status, body := e.refresh("app", tok["refresh_token"])
		done <- result{status, body}
	}()
	select {
	case <-slow.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the refresh did not reach the upstream connector")
	}
	// Revoke, including its settle window, while the refresh waits.
	e.control(principalTarget("mock", lifecycleUserID), revoke)
	close(slow.release)
	r := <-done
	requireTokenError(t, "invalid_grant", r.status, r.body)
	require.Empty(t, r.body["access_token"])
}

// TestAuthorizationControlAcrossReplicas: a control written through one
// replica applies on another replica sharing the storage.
func TestAuthorizationControlAcrossReplicas(t *testing.T) {
	a := newLifecycleEnv(t, nil)
	// The second replica finds the connector and clients in the shared
	// storage.
	httpServer, replica := newTestServerWith(t, nil, func(c *Config) {
		c.Storage = a.server.storage
		c.Now = time.Now
		c.AllowedGrantTypes = []string{oauth2.GrantTypeAuthorizationCode, oauth2.GrantTypeRefreshToken, oauth2.GrantTypeClientCredentials}
	})
	t.Cleanup(httpServer.Close)
	b := &lifecycleEnv{t: t, http: httpServer, server: replica}
	ctx := t.Context()
	require.NoError(t, a.server.storage.CreateClient(ctx, storage.Client{ID: "svc", Secret: "svc-secret"}))

	tok := b.login("app")
	status, cc := b.clientCredentials("svc")
	require.Equal(t, http.StatusOK, status, cc)

	a.control(principalTarget("mock", lifecycleUserID), disable)
	a.control(principalTarget("", "svc"), disable)

	status, body := b.refresh("app", tok["refresh_token"])
	requireTokenError(t, "invalid_grant", status, body)
	require.Equal(t, "access_denied", b.authorize("app").Get("error"))
	status, body = b.clientCredentials("svc")
	requireTokenError(t, "invalid_grant", status, body)
	require.False(t, b.active(tok["access_token"]))
	require.False(t, b.active(cc["access_token"]))
}
