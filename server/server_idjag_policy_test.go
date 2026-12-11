package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/server/apiserver"
	"github.com/dexidp/dex/server/grants"
	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

const (
	chatAS     = "https://chat.example/"
	calendarAS = "https://calendar.example/"
	wikiAS     = "https://wiki.example/"
	chatAPI    = "https://chat.example/api"
	chatFiles  = "https://chat.example/files"
)

func agentPolicy() *storage.IDJAGPolicy {
	return &storage.IDJAGPolicy{
		RefreshTokenSubjects: true,
		Targets: []storage.IDJAGTarget{
			{
				Audience: chatAS, ClientID: "chat-agent", AudienceTenant: "acme",
				Resources: []string{chatAPI, chatFiles}, Scopes: []string{"chat.read", "chat.write"},
				Claims: []string{"name", "groups"},
			},
			{Audience: calendarAS, Scopes: []string{"cal.read"}},
		},
	}
}

type idJAGPolicyEnv struct {
	*testing.T
	server *Server
	url    string
	keys   *keyClient
	signer signer.Signer
}

func newIDJAGPolicyEnv(t *testing.T) *idJAGPolicyEnv {
	return newIDJAGPolicyEnvSessions(t, true)
}

func newIDJAGPolicyEnvSessions(t *testing.T, sessions bool, opts ...func(*Config)) *idJAGPolicyEnv {
	t.Helper()
	ctx := t.Context()
	setSessionsEnabled(t, sessions)
	keys := newKeyClient(t, "jwt-agent")
	var sig signer.Signer
	httpServer, s := newIDJAGTestServer(t, map[string]grants.IDJAGPolicy{}, func(c *Config) {
		sig = c.Signer
		jwtAgent := keys.storageClient(t)
		jwtAgent.Authorization = &storage.ClientAuthorization{IDJAG: agentPolicy()}
		for _, cl := range []storage.Client{
			{ID: "agent", Secret: "agent-secret", Authorization: &storage.ClientAuthorization{IDJAG: agentPolicy()}},
			{ID: "other", Secret: "other-secret", Authorization: &storage.ClientAuthorization{IDJAG: &storage.IDJAGPolicy{Targets: []storage.IDJAGTarget{{Audience: wikiAS, Scopes: []string{"wiki.read"}}}}}},
			{ID: "no-refresh", Secret: "no-refresh-secret", Authorization: &storage.ClientAuthorization{IDJAG: &storage.IDJAGPolicy{Targets: []storage.IDJAGTarget{{Audience: calendarAS, Scopes: []string{"cal.read"}}}}}},
			{ID: "restricted", Secret: "restricted-secret", AllowedConnectors: []string{"other"}, Authorization: &storage.ClientAuthorization{IDJAG: agentPolicy()}},
			jwtAgent,
		} {
			require.NoError(t, cl.Authorization.Validate())
			require.NoError(t, c.Storage.CreateClient(ctx, cl))
		}
		c.IDJAG.KnownAudiences = []string{wikiAS}
		// The stored identity of the last login, which refresh token
		// subjects take their attributes from.
		require.NoError(t, c.Storage.CreateUserIdentity(ctx, storage.UserIdentity{
			UserID: mockUserID, ConnectorID: "mock", LastLogin: time.Now().Add(-time.Minute).Truncate(time.Second),
			Claims: storage.Claims{
				UserID: mockUserID, Username: "Kilgore Trout", PreferredUsername: "kilgore",
				Email: "kilgore@kilgore.trout", EmailVerified: true, Groups: []string{"authors"},
			},
		}))
		// A connector that allows token exchange but not refresh.
		noRefresh := mockConnector("no-refresh-conn")
		noRefresh.GrantTypes = []string{oauth2.GrantTypeTokenExchange}
		require.NoError(t, c.Storage.CreateConnector(ctx, noRefresh))
		// A connector that allows no token exchange.
		noExchange := mockConnector("no-exchange-conn")
		noExchange.GrantTypes = []string{oauth2.GrantTypeAuthorizationCode}
		require.NoError(t, c.Storage.CreateConnector(ctx, noExchange))
		c.RefreshTokenPolicy = tokens.NewRefreshStrategy(true, 24*time.Hour, 0, 0, nil)
		for _, o := range opts {
			o(c)
		}
	})
	t.Cleanup(httpServer.Close)
	return &idJAGPolicyEnv{T: t, server: s, url: httpServer.URL, keys: keys, signer: sig}
}

// idToken signs an ID token for clientID the way Dex does after a login
// through the mock connector, with profile, email and groups.
func (e *idJAGPolicyEnv) idToken(clientID string) string {
	tok, _, err := e.server.issuer.SignIDToken(e.Context(), tokens.Authorization{
		Client: storage.Client{ID: clientID},
		Claims: storage.Claims{
			UserID: mockUserID, Username: "Kilgore Trout", PreferredUsername: "kilgore",
			Email: "kilgore@kilgore.trout", EmailVerified: true, Groups: []string{"authors"},
		},
		Scopes:      []string{"openid", "email", "profile", "groups"},
		ConnectorID: "mock",
	}, "", "")
	require.NoError(e, err)
	return tok
}

// refreshToken stores a refresh token of clientID and returns its wire form.
func (e *idJAGPolicyEnv) refreshToken(clientID string, mutate func(*storage.RefreshToken)) string {
	id := storage.NewID()
	rt := storage.RefreshToken{
		ID: id, Token: "current", ClientID: clientID, ConnectorID: "mock",
		Claims: storage.Claims{
			UserID: mockUserID, Username: "Kilgore Trout", PreferredUsername: "kilgore",
			Email: "kilgore@kilgore.trout", EmailVerified: true, Groups: []string{"authors"},
		},
		Scopes:    []string{"openid", "email", "profile", "offline_access"},
		CreatedAt: time.Now(), LastUsed: time.Now(),
	}
	if mutate != nil {
		mutate(&rt)
	}
	require.NoError(e, e.server.storage.CreateRefresh(e.Context(), rt))
	raw, err := internal.Marshal(&internal.RefreshToken{RefreshId: id, Token: "current"})
	require.NoError(e, err)
	return raw
}

func idJAGForm(clientID, secret, subject, subjectType, audience string, resources []string, scope string) url.Values {
	v := url.Values{
		"grant_type":           {oauth2.GrantTypeTokenExchange},
		"requested_token_type": {oauth2.TokenTypeIDJAG},
		"subject_token":        {subject},
		"subject_token_type":   {subjectType},
		"audience":             {audience},
		"client_id":            {clientID},
	}
	if subjectType == oauth2.TokenTypeID {
		v.Set("connector_id", "mock")
	}
	if secret != "" {
		v.Set("client_secret", secret)
	}
	if scope != "" {
		v.Set("scope", scope)
	}
	v["resource"] = resources
	return v
}

func (e *idJAGPolicyEnv) post(form url.Values) (int, map[string]any) {
	e.Helper()
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, e.url+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	e.server.ServeHTTP(rr, req)
	var body map[string]any
	require.NoError(e, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
	return rr.Code, body
}

func (e *idJAGPolicyEnv) claims(body map[string]any) map[string]any {
	e.Helper()
	raw, ok := body["access_token"].(string)
	require.True(e, ok, body)
	parts := strings.Split(raw, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(e, err)
	var c map[string]any
	require.NoError(e, json.Unmarshal(payload, &c))
	return c
}

// TestIDJAGTargetPolicy: a target scopes everything the client may obtain
// for one authorization server: client ID, tenant, resources, scopes and
// identity claims.
func TestIDJAGTargetPolicy(t *testing.T) {
	e := newIDJAGPolicyEnv(t)
	sub := jwtSubject(t, e.idToken("agent"))

	code, body := e.post(idJAGForm("agent", "agent-secret", e.idToken("agent"), oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read chat.admin"))
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, oauth2.TokenTypeIDJAG, body["issued_token_type"])
	require.Equal(t, "N_A", body["token_type"])
	require.Equal(t, "chat.read", body["scope"], "narrowed scope is returned")
	c := e.claims(body)
	require.Equal(t, chatAS, c["aud"])
	require.Equal(t, sub, c["sub"], "the subject used for SSO")
	require.Equal(t, "chat-agent", c["client_id"])
	require.Equal(t, "acme", c["aud_tenant"])
	require.Equal(t, chatAPI, c["resource"])
	require.Equal(t, "chat.read", c["scope"])
	require.Equal(t, "kilgore@kilgore.trout", c["email"])
	require.Equal(t, "Kilgore Trout", c["name"])
	require.Equal(t, []any{"authors"}, c["groups"])
	require.NotContains(t, c, "preferred_username", "only mapped claims")
	require.NotContains(t, c, "tenant", "Dex is a single-tenant issuer")

	// Several resources: the claim is an array.
	code, body = e.post(idJAGForm("agent", "agent-secret", e.idToken("agent"), oauth2.TokenTypeID, chatAS, []string{chatAPI, chatFiles, chatAPI}, "chat.write"))
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, []any{chatAPI, chatFiles}, e.claims(body)["resource"])

	// A target without resources issues none and lists no identity claims.
	code, body = e.post(idJAGForm("agent", "agent-secret", e.idToken("agent"), oauth2.TokenTypeID, calendarAS, nil, "cal.read"))
	require.Equal(t, http.StatusOK, code, body)
	c = e.claims(body)
	require.NotContains(t, c, "resource")
	require.NotContains(t, c, "name")
	require.Equal(t, "agent", c["client_id"], "the Dex client ID without a mapping")
}

func TestIDJAGTargetBoundaries(t *testing.T) {
	var registry *prometheus.Registry
	e := newIDJAGPolicyEnvSessions(t, true, func(c *Config) { registry = c.PrometheusRegistry })
	id := e.idToken("agent")
	for _, tc := range []struct {
		name      string
		audience  string
		resources []string
		scope     string
		status    int
		errCode   string
	}{
		{"scope of another target", calendarAS, nil, "chat.read", 400, "invalid_scope"},
		{"scope of another target to a target with resources", chatAS, []string{chatAPI}, "cal.read", 400, "invalid_scope"},
		{"no scope for a target with scopes", calendarAS, nil, "", 400, "invalid_scope"},
		{"resource of another server", chatAS, []string{"https://calendar.example/api"}, "chat.read", 400, "invalid_target"},
		{"one resource not permitted", chatAS, []string{chatAPI, "https://chat.example/admin"}, "chat.read", 400, "invalid_target"},
		{"resource required by the target", chatAS, nil, "chat.read", 400, "invalid_target"},
		{"resource for a target without resources", calendarAS, []string{"https://calendar.example/api"}, "cal.read", 400, "invalid_target"},
		{"malformed resource", chatAS, []string{"/api"}, "chat.read", 400, "invalid_target"},
		{"unknown audience", "https://unknown.example/", nil, "x", 400, "invalid_target"},
		{"known audience of another client", wikiAS, nil, "wiki.read", 400, "access_denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body := e.post(idJAGForm("agent", "agent-secret", id, oauth2.TokenTypeID, tc.audience, tc.resources, tc.scope))
			require.Equal(t, tc.status, code, body)
			require.Equal(t, tc.errCode, body["error"], body)
			t.Logf("%v", body)
		})
	}

	require.NoError(t, testutil.GatherAndCompare(registry, strings.NewReader(`
# HELP dex_id_jag_policy_rejections_total Total number of ID-JAG policy rejections by reason.
# TYPE dex_id_jag_policy_rejections_total counter
dex_id_jag_policy_rejections_total{reason="audience_not_allowed"} 1
dex_id_jag_policy_rejections_total{reason="no_scope_allowed"} 3
dex_id_jag_policy_rejections_total{reason="resource_not_allowed"} 3
dex_id_jag_policy_rejections_total{reason="resource_required"} 1
dex_id_jag_policy_rejections_total{reason="unknown_audience"} 1
`), "dex_id_jag_policy_rejections_total"))
}

// TestIDJAGClientBindingAndSubjects: the subject token must be the
// authenticated client's own, current and of the right type.
func TestIDJAGClientBindingAndSubjects(t *testing.T) {
	e := newIDJAGPolicyEnv(t)
	ctx := t.Context()

	t.Run("asymmetric client authentication", func(t *testing.T) {
		form := idJAGForm("jwt-agent", "", e.idToken("jwt-agent"), oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read")
		for k, v := range assertionParams(e.keys.assertion(t, e.url)) {
			form[k] = v
		}
		code, body := e.post(form)
		require.Equal(t, http.StatusOK, code, body)
		require.Equal(t, "chat-agent", e.claims(body)["client_id"])
	})

	t.Run("refresh token subject", func(t *testing.T) {
		rt := e.refreshToken("agent", nil)
		code, body := e.post(idJAGForm("agent", "agent-secret", rt, oauth2.TokenTypeRefresh, chatAS, []string{chatAPI}, "chat.read"))
		require.Equal(t, http.StatusOK, code, body)
		c := e.claims(body)
		want, err := tokens.GenSubject(mockUserID, "mock")
		require.NoError(t, err)
		require.Equal(t, want, c["sub"])
		require.Equal(t, "kilgore@kilgore.trout", c["email"])
		require.Equal(t, "Kilgore Trout", c["name"])
		require.NotContains(t, c, "groups", "the refresh token was not approved for groups")
		require.NotContains(t, c, "auth_time", "the last login is no auth_time")
		require.NotContains(t, body, "refresh_token")

		// Neither consumed nor rotated: the same token works again.
		code, body = e.post(idJAGForm("agent", "agent-secret", rt, oauth2.TokenTypeRefresh, calendarAS, nil, "cal.read"))
		require.Equal(t, http.StatusOK, code, body)
	})

	cases := []struct {
		name    string
		form    func() url.Values
		status  int
		errCode string
	}{
		{"another client's ID token", func() url.Values {
			return idJAGForm("agent", "agent-secret", e.idToken("other"), oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read")
		}, 400, "invalid_request"},
		{"another client's refresh token", func() url.Values {
			return idJAGForm("agent", "agent-secret", e.refreshToken("other", nil), oauth2.TokenTypeRefresh, chatAS, []string{chatAPI}, "chat.read")
		}, 400, "invalid_request"},
		{"refresh subjects not enabled", func() url.Values {
			return idJAGForm("no-refresh", "no-refresh-secret", e.refreshToken("no-refresh", nil), oauth2.TokenTypeRefresh, calendarAS, nil, "cal.read")
		}, 400, "invalid_request"},
		{"rotated-away refresh token", func() url.Values {
			raw := e.refreshToken("agent", func(rt *storage.RefreshToken) { rt.Token, rt.ObsoleteToken = "newer", "current" })
			return idJAGForm("agent", "agent-secret", raw, oauth2.TokenTypeRefresh, chatAS, []string{chatAPI}, "chat.read")
		}, 400, "invalid_request"},
		{"expired refresh token", func() url.Values {
			raw := e.refreshToken("agent", func(rt *storage.RefreshToken) { rt.CreatedAt = time.Now().Add(-25 * time.Hour) })
			return idJAGForm("agent", "agent-secret", raw, oauth2.TokenTypeRefresh, chatAS, []string{chatAPI}, "chat.read")
		}, 400, "invalid_request"},
		{"resource-bound refresh token", func() url.Values {
			raw := e.refreshToken("agent", func(rt *storage.RefreshToken) { rt.Resource = "https://orders.example.com/api" })
			return idJAGForm("agent", "agent-secret", raw, oauth2.TokenTypeRefresh, chatAS, []string{chatAPI}, "chat.read")
		}, 400, "invalid_request"},
		{"DPoP-bound refresh token without a proof", func() url.Values {
			raw := e.refreshToken("agent", func(rt *storage.RefreshToken) { rt.DPoPJKT = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" })
			return idJAGForm("agent", "agent-secret", raw, oauth2.TokenTypeRefresh, chatAS, []string{chatAPI}, "chat.read")
		}, 400, "invalid_dpop_proof"},
		{"DPoP-bound ID token without a proof", func() url.Values {
			tok, _, err := e.server.issuer.SignIDToken(ctx, tokens.Authorization{
				Client: storage.Client{ID: "agent"}, Claims: storage.Claims{UserID: mockUserID, Email: "kilgore@kilgore.trout", EmailVerified: true},
				Scopes: []string{"openid", "email"}, ConnectorID: "mock", DPoPJKT: "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I",
			}, "", "")
			require.NoError(t, err)
			return idJAGForm("agent", "agent-secret", tok, oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read")
		}, 400, "invalid_dpop_proof"},
		{"unknown refresh token", func() url.Values {
			raw, _ := internal.Marshal(&internal.RefreshToken{RefreshId: "missing", Token: "x"})
			return idJAGForm("agent", "agent-secret", raw, oauth2.TokenTypeRefresh, chatAS, []string{chatAPI}, "chat.read")
		}, 400, "invalid_request"},
		{"refresh token as an ID token", func() url.Values {
			return idJAGForm("agent", "agent-secret", e.refreshToken("agent", nil), oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read")
		}, 400, "invalid_request"},
		{"untyped access token issued before activation", func() url.Values {
			at, _, err := e.server.issuer.SignAccessToken(ctx, tokens.Authorization{
				Client: storage.Client{ID: "agent"}, Claims: storage.Claims{UserID: mockUserID, Email: "kilgore@kilgore.trout", EmailVerified: true},
				Scopes: []string{"openid", "email"}, ConnectorID: "mock",
			})
			require.NoError(t, err)
			return idJAGForm("agent", "agent-secret", at, oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read")
		}, 400, "invalid_request"},
		{"ID-JAG as subject", func() url.Values {
			jag, _, err := e.server.issuer.SignIDJAG(ctx, tokens.IDJAGClaims{Subject: "x", Audience: chatAS, ClientID: "agent"}, time.Minute)
			require.NoError(t, err)
			return idJAGForm("agent", "agent-secret", jag, oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read")
		}, 400, "invalid_request"},
		{"expired ID token", func() url.Values {
			old := tokens.NewIssuer(e.server.storage, e.signer, e.server.issuerURL.URL, time.Minute, func() time.Time { return time.Now().Add(-time.Hour) }, e.server.logger)
			tok, _, err := old.SignIDToken(ctx, tokens.Authorization{Client: storage.Client{ID: "agent"}, Claims: storage.Claims{UserID: mockUserID}, Scopes: []string{"openid"}, ConnectorID: "mock"}, "", "")
			require.NoError(t, err)
			return idJAGForm("agent", "agent-secret", tok, oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read")
		}, 400, "invalid_request"},
		{"refresh token through a connector the client may not use", func() url.Values {
			return idJAGForm("restricted", "restricted-secret", e.refreshToken("restricted", nil), oauth2.TokenTypeRefresh, chatAS, []string{chatAPI}, "chat.read")
		}, 400, "invalid_grant"},
		{"refresh token with another connector_id", func() url.Values {
			form := idJAGForm("agent", "agent-secret", e.refreshToken("agent", nil), oauth2.TokenTypeRefresh, chatAS, []string{chatAPI}, "chat.read")
			form.Set("connector_id", "other")
			return form
		}, 400, "invalid_request"},
		{"refresh token through a connector without the refresh grant", func() url.Values {
			raw := e.refreshToken("agent", func(rt *storage.RefreshToken) { rt.ConnectorID = "no-refresh-conn" })
			return idJAGForm("agent", "agent-secret", raw, oauth2.TokenTypeRefresh, chatAS, []string{chatAPI}, "chat.read")
		}, 400, "invalid_request"},
		{"no client authentication", func() url.Values {
			return idJAGForm("agent", "", e.idToken("agent"), oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read")
		}, 401, "invalid_client"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body := e.post(tc.form())
			require.Equal(t, tc.status, code, body)
			require.Equal(t, tc.errCode, body["error"], body)
			t.Logf("%v", body)
		})
	}
}

// TestIDJAGRefreshSubjectNeedsSessions: without sessions the refresh grant
// re-reads the identity upstream, which an exchange cannot; refresh token
// subjects are refused rather than accepted on stale claims.
func TestIDJAGRefreshSubjectNeedsSessions(t *testing.T) {
	e := newIDJAGPolicyEnvSessions(t, false)
	code, body := e.post(idJAGForm("agent", "agent-secret", e.refreshToken("agent", nil), oauth2.TokenTypeRefresh, chatAS, []string{chatAPI}, "chat.read"))
	require.Equal(t, http.StatusBadRequest, code, body)
	require.Equal(t, "invalid_request", body["error"])
	code, body = e.post(idJAGForm("agent", "agent-secret", e.idToken("agent"), oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read"))
	require.Equal(t, http.StatusOK, code, body, "ID token subjects need no sessions")
}

// TestIDJAGConnectorFromIDToken: standard ID-JAG clients (draft-06, MCP
// SEP-990) send no connector_id. The connector is the one in the client's
// own verified ID token, and its restrictions apply.
func TestIDJAGConnectorFromIDToken(t *testing.T) {
	e := newIDJAGPolicyEnv(t)
	idTokenVia := func(clientID, connID string) string {
		tok, _, err := e.server.issuer.SignIDToken(e.Context(), tokens.Authorization{
			Client: storage.Client{ID: clientID}, Claims: storage.Claims{UserID: mockUserID, Email: "kilgore@kilgore.trout", EmailVerified: true},
			Scopes: []string{"openid", "email"}, ConnectorID: connID,
		}, "", "")
		require.NoError(e, err)
		return tok
	}
	without := func(clientID, secret, subject string) url.Values {
		form := idJAGForm(clientID, secret, subject, oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read")
		form.Del("connector_id")
		return form
	}
	code, body := e.post(without("agent", "agent-secret", e.idToken("agent")))
	require.Equal(t, http.StatusOK, code, body, "connector derived from the ID token")

	for _, tc := range []struct {
		name          string
		form          url.Values
		status        int
		errCode, desc string
	}{
		{"through a connector the client may not use", without("restricted", "restricted-secret", e.idToken("restricted")), 400, "invalid_grant", "Connector not allowed for this client."},
		{"through a connector without token exchange", without("agent", "agent-secret", idTokenVia("agent", "no-exchange-conn")), 400, "invalid_request", "Requested connector does not support this grant type."},
		{"issued to another client", without("agent", "agent-secret", e.idToken("restricted")), 400, "invalid_request", "Invalid subject_token."},
		{"tampered", without("agent", "agent-secret", e.idToken("agent")+"x"), 400, "invalid_request", "Invalid subject_token."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body := e.post(tc.form)
			require.Equal(t, tc.status, code, body)
			require.Equal(t, tc.errCode, body["error"], body)
			require.Equal(t, tc.desc, body["error_description"])
		})
	}
}

// TestIDJAGServicePrincipalSubject: an ID token of the client_credentials
// grant describes the client, not a user who signed in. The IdP issued it for
// another purpose, so it is no Identity Assertion (draft-06 §4.3.3), with or
// without connector_id; nor is a refresh token without a connector.
func TestIDJAGServicePrincipalSubject(t *testing.T) {
	e := newIDJAGPolicyEnvSessions(t, true, func(c *Config) {
		c.AllowedGrantTypes = append(c.AllowedGrantTypes, oauth2.GrantTypeClientCredentials)
	})

	// The client's own ID token from client_credentials.
	code, body := e.post(url.Values{
		"grant_type": {oauth2.GrantTypeClientCredentials}, "scope": {"openid"},
		"client_id": {"agent"}, "client_secret": {"agent-secret"},
	})
	require.Equal(t, http.StatusOK, code, body)
	serviceToken, _ := body["id_token"].(string)
	require.NotEmpty(t, serviceToken, body)

	// A refresh token without a connector, and the identity it would read.
	require.NoError(t, e.server.storage.CreateUserIdentity(e.Context(), storage.UserIdentity{
		UserID: "agent", ConnectorID: "", LastLogin: time.Now().Add(-time.Minute).Truncate(time.Second),
		Claims: storage.Claims{UserID: "agent"},
	}))
	connectorless := e.refreshToken("agent", func(rt *storage.RefreshToken) {
		rt.ConnectorID = ""
		rt.Claims = storage.Claims{UserID: "agent"}
	})

	for name, form := range map[string]url.Values{
		"ID token without connector_id": func() url.Values {
			f := idJAGForm("agent", "agent-secret", serviceToken, oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read")
			f.Del("connector_id")
			return f
		}(),
		"ID token with connector_id":        idJAGForm("agent", "agent-secret", serviceToken, oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read"),
		"refresh token without a connector": idJAGForm("agent", "agent-secret", connectorless, oauth2.TokenTypeRefresh, chatAS, []string{chatAPI}, "chat.read"),
	} {
		t.Run(name, func(t *testing.T) {
			code, body := e.post(form)
			require.Equal(t, http.StatusBadRequest, code, body)
			require.Equal(t, "invalid_request", body["error"], body)
		})
	}
}

// TestIDJAGRefreshSubjectNeedsRefreshGrant: with the refresh grant disabled
// on the server, refresh tokens are no subject tokens either.
func TestIDJAGRefreshSubjectNeedsRefreshGrant(t *testing.T) {
	e := newIDJAGPolicyEnvSessions(t, true, func(c *Config) {
		c.AllowedGrantTypes = []string{oauth2.GrantTypeAuthorizationCode, oauth2.GrantTypeTokenExchange}
	})
	code, body := e.post(idJAGForm("agent", "agent-secret", e.refreshToken("agent", nil), oauth2.TokenTypeRefresh, chatAS, []string{chatAPI}, "chat.read"))
	require.Equal(t, http.StatusBadRequest, code, body)
	require.Equal(t, "invalid_request", body["error"])
	code, body = e.post(idJAGForm("agent", "agent-secret", e.idToken("agent"), oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read"))
	require.Equal(t, http.StatusOK, code, body)
}

// TestIDJAGCurrentAuthorization: changes to the client's outbound policy
// apply at the next exchange. A policy managed through gRPC behaves like one
// from storage.
func TestIDJAGCurrentAuthorization(t *testing.T) {
	e := newIDJAGPolicyEnv(t)
	ctx := t.Context()
	ok := func(t *testing.T, client, secret string) {
		t.Helper()
		code, body := e.post(idJAGForm(client, secret, e.idToken(client), oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read"))
		require.Equal(t, http.StatusOK, code, body)
	}
	refused := func(t *testing.T, client, secret, errCode string) {
		t.Helper()
		code, body := e.post(idJAGForm(client, secret, e.idToken(client), oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read"))
		require.Equal(t, http.StatusBadRequest, code, body)
		require.Equal(t, errCode, body["error"], body)
	}
	ok(t, "agent", "agent-secret")

	// The same policy through the gRPC API.
	a := apiserver.NewAPI(e.server.storage, e.server.logger, "test", nil, nil, nil)
	apiPolicy := &api.ClientAuthorization{IdJag: &api.IDJAGPolicy{Targets: []*api.IDJAGTarget{{
		Audience: chatAS, ClientId: "chat-agent", Resources: []string{chatAPI}, Scopes: []string{"chat.read"},
	}}}}
	_, err := a.CreateClient(ctx, &api.CreateClientReq{Client: &api.Client{Id: "grpc-agent", Secret: "grpc-secret", Name: "gRPC agent", Authorization: apiPolicy}})
	require.NoError(t, err)
	ok(t, "grpc-agent", "grpc-secret")

	// Withdrawing the target through gRPC refuses the next exchange.
	apiPolicy.IdJag.Targets[0].Audience = calendarAS
	_, err = a.UpdateClient(ctx, &api.UpdateClientReq{Id: "grpc-agent", Authorization: apiPolicy})
	require.NoError(t, err)
	refused(t, "grpc-agent", "grpc-secret", "invalid_target")

	// Invalid policies never reach storage.
	_, err = a.CreateClient(ctx, &api.CreateClientReq{Client: &api.Client{Id: "bad", Secret: "s", Name: "bad", Authorization: &api.ClientAuthorization{IdJag: &api.IDJAGPolicy{Targets: []*api.IDJAGTarget{{Audience: chatAS}}}}}})
	require.Error(t, err, "a target that authorizes nothing")
	_, err = a.CreateClient(ctx, &api.CreateClientReq{Client: &api.Client{Id: "pub", Public: true, Name: "pub", Authorization: apiPolicy}})
	require.Error(t, err, "a public client")
}
