package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/stretchr/testify/require"
	xoauth2 "golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/dexidp/dex/connector/mock"
	"github.com/dexidp/dex/server/grants"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

const (
	exchangeSource = "https://frontend.example.com/api"
	exchangeLedger = "https://ledger.example.com/api"
	exchangeHR     = "https://hr.example.com/api"
	upstreamRP     = "gateway-upstream"
)

// newExchangeEnv extends the resource environment with a source resource
// whose tokens svc obtains, and target resources that grant the gateway
// clients token exchange under explicit sources.
func newExchangeEnv(t *testing.T) *resourceEnv {
	t.Helper()
	e := newResourceEnv(t)
	ctx := t.Context()
	for _, c := range []storage.Client{
		{ID: "gateway", Secret: "gateway-secret"},
		{ID: "gateway-public", Public: true},
		{ID: "gateway-restricted", Secret: "restricted-secret", AllowedConnectors: []string{"another"}},
		{ID: "rs-ledger", Secret: "rs-ledger-secret", Authorization: &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{exchangeLedger}}}},
	} {
		require.NoError(t, e.server.storage.CreateClient(ctx, c))
	}
	exchange := []string{storage.TokenExchangeGrantType}
	ledgerSources := []storage.TokenExchangeSource{
		{Resource: exchangeSource, ScopeMappings: []storage.TokenExchangeScopeMapping{{Source: "fe.orders", Target: []string{"ledger.read"}}}},
		{ConnectorID: "mock", Audiences: []string{upstreamRP}, Scopes: []string{"ledger.read"}},
	}
	ledgerScopes := []string{"ledger.read", "ledger.write", "shared"}
	for _, r := range []storage.Resource{
		{
			ID: exchangeSource, Scopes: []string{"fe.orders", "fe.admin", "shared"},
			Grants: []storage.ResourceGrant{{ClientID: "svc", GrantTypes: []string{"client_credentials"}, Scopes: []string{"fe.orders", "fe.admin", "shared"}}},
		},
		{
			ID: exchangeLedger, Scopes: ledgerScopes, AccessTokenLifetime: 10 * time.Minute,
			Grants: []storage.ResourceGrant{
				{ClientID: "gateway", GrantTypes: exchange, Scopes: ledgerScopes, TokenExchange: ledgerSources},
				{ClientID: "gateway-public", GrantTypes: exchange, Scopes: ledgerScopes, TokenExchange: ledgerSources},
				{ClientID: "gateway-restricted", GrantTypes: exchange, Scopes: ledgerScopes, TokenExchange: ledgerSources},
			},
		},
		{
			// Only identity evidence may be exchanged for the HR API.
			ID: exchangeHR, Scopes: []string{"hr.read"},
			Grants: []storage.ResourceGrant{{ClientID: "gateway", GrantTypes: exchange, Scopes: []string{"hr.read"}, TokenExchange: []storage.TokenExchangeSource{
				{ConnectorID: "mock", Audiences: []string{upstreamRP}, Scopes: []string{"hr.read"}},
			}}},
		},
	} {
		require.NoError(t, r.Validate())
		require.NoError(t, e.server.storage.CreateResource(ctx, r))
	}
	conn, ok := e.server.connectors.Cached("mock")
	require.True(t, ok)
	conn.Connector.(*mock.Callback).TokenAudience = []string{upstreamRP}
	return e
}

// sourceToken is an access token svc obtains for the source resource.
func (e *resourceEnv) sourceToken(t *testing.T, scope string) string {
	t.Helper()
	code, body := e.token(t, ccForm(exchangeSource, scope), "svc", "svc-secret")
	require.Equal(t, http.StatusOK, code, body)
	return body["access_token"].(string)
}

func exchangeForm(subject, resource, scope string) url.Values {
	return url.Values{
		"grant_type":         {oauth2.GrantTypeTokenExchange},
		"subject_token":      {subject},
		"subject_token_type": {oauth2.TokenTypeAccess},
		"resource":           {resource},
		"scope":              {scope},
	}
}

func evidenceForm(resource, scope string) url.Values {
	return url.Values{
		"grant_type":         {oauth2.GrantTypeTokenExchange},
		"subject_token":      {"upstream-id-token"},
		"subject_token_type": {oauth2.TokenTypeID},
		"connector_id":       {"mock"},
		"resource":           {resource},
		"scope":              {scope},
	}
}

// TestResourceTokenExchange: a permitted Dex access token yields only the
// mapped target scopes, for the same subject, no longer than the subject
// token lives, and the resource server introspects it.
func TestResourceTokenExchange(t *testing.T) {
	e := newExchangeEnv(t)
	subject := e.sourceToken(t, "fe.orders fe.admin")
	source, err := e.validator().Validate(t.Context(), subject, exchangeSource)
	require.NoError(t, err)

	code, body := e.token(t, exchangeForm(subject, exchangeLedger, "ledger.read"), "gateway", "gateway-secret")
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, oauth2.TokenTypeAccess, body["issued_token_type"])
	require.Equal(t, "Bearer", body["token_type"])
	require.Equal(t, "ledger.read", body["scope"])
	require.NotContains(t, body, "refresh_token")
	require.NotContains(t, body, "id_token")

	at := body["access_token"].(string)
	claims, err := e.validator().Validate(t.Context(), at, exchangeLedger)
	require.NoError(t, err)
	require.Equal(t, "gateway", claims.ClientID)
	require.Equal(t, source.Subject, claims.Subject, "the subject never changes")
	require.Equal(t, "ledger.read", claims.Scope)
	require.LessOrEqual(t, claims.Expiry, source.Expiry, "not longer than the subject token")
	_, err = e.validator().Validate(t.Context(), at, exchangeSource)
	require.Error(t, err, "the source resource rejects the exchanged token")

	intro := e.introspect(t, at, "rs-ledger", "rs-ledger-secret")
	require.Equal(t, true, intro["active"])
	require.Equal(t, "gateway", intro["client_id"])
	require.Equal(t, "ledger.read", intro["scope"])
	require.Equal(t, exchangeLedger, intro["aud"])
	require.Equal(t, false, e.introspect(t, at, "rs-a", "rs-a-secret")["active"], "another resource server does not see it")
}

func TestResourceTokenExchangeRejections(t *testing.T) {
	e := newExchangeEnv(t)
	ctx := t.Context()
	subject := e.sourceToken(t, "fe.orders shared")
	unmapped := e.sourceToken(t, "fe.admin")

	issuerURL, err := url.Parse(e.httpServer.URL)
	require.NoError(t, err)
	foreign := *issuerURL
	foreign.Host = "evil.example.com"
	sub, err := tokens.GenSubject("svc", "")
	require.NoError(t, err)
	sign := func(iss url.URL, now time.Time, a tokens.APIAuthorization) string {
		tok, _, err := tokens.NewIssuer(e.server.storage, e.signer, iss, time.Hour, func() time.Time { return now }, slog.Default()).SignAPIAccessToken(ctx, a)
		require.NoError(t, err)
		return tok
	}
	srcAuth := tokens.APIAuthorization{ClientID: "svc", Subject: sub, Resource: exchangeSource, Scopes: []string{"fe.orders"}, Lifetime: 5 * time.Minute}
	wrongIssuer := sign(foreign, time.Now(), srcAuth)
	expired := sign(*issuerURL, time.Now().Add(-time.Hour), srcAuth)
	// The payload names another subject; the signature no longer verifies.
	parts := strings.Split(subject, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(payload, &m))
	m["sub"] = "someone-else"
	payload, err = json.Marshal(m)
	require.NoError(t, err)
	changedSubject := parts[0] + "." + base64.RawURLEncoding.EncodeToString(payload) + "." + parts[2]
	idToken := signSubjectToken(t, e.server, "svc", "mock", true, "groups", "profile")

	withActor := exchangeForm(subject, exchangeLedger, "ledger.read")
	withActor.Set("actor_token", subject)
	withActor.Set("actor_token_type", oauth2.TokenTypeAccess)
	idRequested := exchangeForm(subject, exchangeLedger, "ledger.read")
	idRequested.Set("requested_token_type", oauth2.TokenTypeID)
	otherAudience := exchangeForm(subject, exchangeLedger, "ledger.read")
	otherAudience.Set("audience", exchangeHR)
	idAsAccess := exchangeForm(idToken, exchangeLedger, "ledger.read")
	idTyped := exchangeForm(subject, exchangeLedger, "ledger.read")
	idTyped.Set("subject_token_type", oauth2.TokenTypeID)
	publicForm := exchangeForm(subject, exchangeLedger, "ledger.read")
	publicForm.Set("client_id", "gateway-public")
	evidenceAccess := evidenceForm(exchangeLedger, "ledger.read")
	evidenceAccess.Set("subject_token_type", oauth2.TokenTypeAccess)
	evidenceIdentityScopes := evidenceForm(exchangeLedger, "openid profile groups ledger.read")

	cases := []struct {
		name, id, secret string
		form             url.Values
		status           int
		errCode          string
	}{
		{"scope amplification: unmapped target scope", "gateway", "gateway-secret", exchangeForm(subject, exchangeLedger, "ledger.write"), 400, "invalid_scope"},
		{"scope amplification: subject scope without mapping", "gateway", "gateway-secret", exchangeForm(unmapped, exchangeLedger, "ledger.read"), 400, "invalid_scope"},
		{"same scope name is no permission", "gateway", "gateway-secret", exchangeForm(subject, exchangeLedger, "shared"), 400, "invalid_scope"},
		{"scope outside the client's grant", "gateway", "gateway-secret", exchangeForm(subject, exchangeLedger, "fe.orders"), 400, "invalid_scope"},
		{"forbidden source-to-target transition", "gateway", "gateway-secret", exchangeForm(subject, exchangeHR, "hr.read"), 400, "invalid_request"},
		{"client without an exchange grant", "other-svc", "other-secret", exchangeForm(subject, exchangeLedger, "ledger.read"), 400, "invalid_target"},
		{"wrong issuer", "gateway", "gateway-secret", exchangeForm(wrongIssuer, exchangeLedger, "ledger.read"), 400, "invalid_request"},
		{"expired subject token", "gateway", "gateway-secret", exchangeForm(expired, exchangeLedger, "ledger.read"), 400, "invalid_request"},
		{"changed subject", "gateway", "gateway-secret", exchangeForm(changedSubject, exchangeLedger, "ledger.read"), 400, "invalid_request"},
		{"Dex ID token is no access authority", "gateway", "gateway-secret", idAsAccess, 400, "invalid_request"},
		{"subject token type id_token without connector", "gateway", "gateway-secret", idTyped, 400, "invalid_request"},
		{"actor token", "gateway", "gateway-secret", withActor, 400, "invalid_request"},
		{"ID token requested for a resource", "gateway", "gateway-secret", idRequested, 400, "invalid_request"},
		{"audience of another resource", "gateway", "gateway-secret", otherAudience, 400, "invalid_target"},
		{"two resources", "gateway", "gateway-secret", url.Values{"grant_type": {oauth2.GrantTypeTokenExchange}, "subject_token": {subject}, "subject_token_type": {oauth2.TokenTypeAccess}, "resource": {exchangeLedger, exchangeHR}, "scope": {"ledger.read"}}, 400, "invalid_target"},
		{"public client", "", "", publicForm, 400, "unauthorized_client"},
		{"wrong client secret", "gateway", "wrong", exchangeForm(subject, exchangeLedger, "ledger.read"), 401, "invalid_client"},
		{"missing subject token", "gateway", "gateway-secret", exchangeForm("", exchangeLedger, "ledger.read"), 400, "invalid_request"},
		{"identity evidence: access token type", "gateway", "gateway-secret", evidenceAccess, 400, "invalid_request"},
		{"identity evidence: identity scopes confer nothing", "gateway", "gateway-secret", evidenceIdentityScopes, 400, "invalid_scope"},
		{"identity evidence: beyond the source's scopes", "gateway", "gateway-secret", evidenceForm(exchangeLedger, "ledger.write"), 400, "invalid_scope"},
		{"client restriction: connector not allowed", "gateway-restricted", "restricted-secret", evidenceForm(exchangeLedger, "ledger.read"), 400, "invalid_grant"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, body := e.token(t, tc.form, tc.id, tc.secret)
			require.Equal(t, tc.status, code, body)
			require.Equal(t, tc.errCode, body["error"], body)
		})
	}

	// Identity exchange without a resource keeps its own branch: an actor
	// token is refused there too, never flattened into the subject.
	legacy := evidenceForm("", "openid")
	legacy.Del("resource")
	legacy.Set("actor_token", "x")
	code, body := e.token(t, legacy, "gateway", "gateway-secret")
	require.Equal(t, http.StatusBadRequest, code, body)
	require.Equal(t, "invalid_request", body["error"])
}

// TestResourceTokenExchangeIdentityEvidence: an upstream ID token proves who
// the subject is; only the exchange source's explicit scopes are granted,
// and only for a token issued to a trusted recipient.
func TestResourceTokenExchangeIdentityEvidence(t *testing.T) {
	e := newExchangeEnv(t)
	conn, _ := e.server.connectors.Cached("mock")
	cb := conn.Connector.(*mock.Callback)

	code, body := e.token(t, evidenceForm(exchangeHR, "hr.read"), "gateway", "gateway-secret")
	require.Equal(t, http.StatusOK, code, body)
	claims, err := e.validator().Validate(t.Context(), body["access_token"].(string), exchangeHR)
	require.NoError(t, err)
	want, err := tokens.GenSubject(cb.Identity.UserID, "mock")
	require.NoError(t, err)
	require.Equal(t, want, claims.Subject)
	require.Equal(t, "hr.read", claims.Scope)

	t.Run("token for another relying party", func(t *testing.T) {
		cb.TokenAudience = []string{"some-other-app"}
		t.Cleanup(func() { cb.TokenAudience = []string{upstreamRP} })
		code, body := e.token(t, evidenceForm(exchangeHR, "hr.read"), "gateway", "gateway-secret")
		require.Equal(t, http.StatusBadRequest, code, body)
		require.Equal(t, "invalid_request", body["error"])
	})
	t.Run("expired evidence", func(t *testing.T) {
		cb.TokenExpiry = time.Now().Add(-time.Minute)
		t.Cleanup(func() { cb.TokenExpiry = time.Time{} })
		code, body := e.token(t, evidenceForm(exchangeHR, "hr.read"), "gateway", "gateway-secret")
		require.Equal(t, http.StatusBadRequest, code, body)
		require.Equal(t, "invalid_request", body["error"])
	})
	t.Run("evidence near expiry bounds the token", func(t *testing.T) {
		cb.TokenExpiry = time.Now().Add(2 * time.Minute)
		t.Cleanup(func() { cb.TokenExpiry = time.Time{} })
		code, body := e.token(t, evidenceForm(exchangeHR, "hr.read"), "gateway", "gateway-secret")
		require.Equal(t, http.StatusOK, code, body)
		require.LessOrEqual(t, body["expires_in"].(float64), float64(120))
	})
}

// TestResourceTokenExchangeCurrentPolicy: the subject token must still be
// active, and authorization controls apply to the exchanging client and the
// subject at issuance.
func TestResourceTokenExchangeCurrentPolicy(t *testing.T) {
	e := newExchangeEnv(t)
	ctx := t.Context()
	lc := &lifecycle.Checker{Storage: e.server.storage}
	expect := func(t *testing.T, subject, errCode string, msg ...any) {
		t.Helper()
		code, body := e.token(t, exchangeForm(subject, exchangeLedger, "ledger.read"), "gateway", "gateway-secret")
		if errCode == "" {
			require.Equal(t, http.StatusOK, code, append([]any{body}, msg...)...)
			return
		}
		require.Equal(t, http.StatusBadRequest, code, body)
		require.Equal(t, errCode, body["error"], body)
	}

	t.Run("exchanging client disabled", func(t *testing.T) {
		subject := e.sourceToken(t, "fe.orders")
		target := storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: "gateway"}
		_, err := lc.Apply(ctx, target, lifecycle.Disable, "")
		require.NoError(t, err)
		expect(t, subject, "unauthorized_client")
		_, err = lc.Apply(ctx, target, lifecycle.Enable, "")
		require.NoError(t, err)
		expect(t, subject, "")
	})
	t.Run("subject token retired", func(t *testing.T) {
		subject := e.sourceToken(t, "fe.orders")
		time.Sleep(1100 * time.Millisecond) // issued-at has second precision
		_, err := lc.Apply(ctx, storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: "svc"}, lifecycle.Revoke, "")
		require.NoError(t, err)
		expect(t, subject, "invalid_request")
		time.Sleep(1100 * time.Millisecond)
		expect(t, e.sourceToken(t, "fe.orders"), "", "a token issued after the revocation is exchanged")
	})
	t.Run("exchange source withdrawn", func(t *testing.T) {
		subject := e.sourceToken(t, "fe.orders")
		require.NoError(t, e.server.storage.UpdateResource(ctx, exchangeLedger, func(r storage.Resource) (storage.Resource, error) {
			r.Grants[0].TokenExchange = r.Grants[0].TokenExchange[1:]
			return r, nil
		}))
		expect(t, subject, "invalid_request")
	})
	t.Run("source client deleted", func(t *testing.T) {
		subject := e.sourceToken(t, "fe.orders")
		require.NoError(t, e.server.storage.UpdateResource(ctx, exchangeHR, func(r storage.Resource) (storage.Resource, error) {
			r.Grants[0].Scopes = []string{"hr.read"}
			r.Grants[0].TokenExchange = append(r.Grants[0].TokenExchange, storage.TokenExchangeSource{Resource: exchangeSource, ScopeMappings: []storage.TokenExchangeScopeMapping{{Source: "fe.orders", Target: []string{"hr.read"}}}})
			return r, nil
		}))
		code, body := e.token(t, exchangeForm(subject, exchangeHR, "hr.read"), "gateway", "gateway-secret")
		require.Equal(t, http.StatusOK, code, body)
		require.NoError(t, e.server.storage.DeleteClient(ctx, "svc"))
		code, body = e.token(t, exchangeForm(subject, exchangeHR, "hr.read"), "gateway", "gateway-secret")
		require.Equal(t, http.StatusBadRequest, code, body)
		require.Equal(t, "invalid_request", body["error"])
	})
}

// TestTokenExchangeBranchesStayApart: with ID-JAG issuance enabled, an
// ID-JAG request is served by the ID-JAG branch even with a resource, and a
// refused ID-JAG request is not retried as a resource exchange; a resource
// exchange without the ID-JAG token type is not an ID-JAG request.
func TestTokenExchangeBranchesStayApart(t *testing.T) {
	httpServer, s := newIDJAGTestServer(t, map[string]grants.IDJAGPolicy{
		"client_1": {AllowedAudiences: []string{idJAGAudience}},
	}, nil)
	defer httpServer.Close()
	ctx := t.Context()
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "svc", Secret: "svc-secret"}))
	require.NoError(t, s.storage.CreateResource(ctx, storage.Resource{ID: exchangeSource, Scopes: []string{"fe.orders"}, Grants: []storage.ResourceGrant{
		{ClientID: "svc", GrantTypes: []string{"client_credentials"}, Scopes: []string{"fe.orders"}},
	}}))
	require.NoError(t, s.storage.CreateResource(ctx, storage.Resource{ID: exchangeLedger, Scopes: []string{"ledger.read"}, Grants: []storage.ResourceGrant{
		{ClientID: "client_1", GrantTypes: []string{storage.TokenExchangeGrantType}, Scopes: []string{"ledger.read"}, TokenExchange: []storage.TokenExchangeSource{
			{Resource: exchangeSource, ScopeMappings: []storage.TokenExchangeScopeMapping{{Source: "fe.orders", Target: []string{"ledger.read"}}}},
		}},
	}}))
	cc := postToken(t, s, httpServer, url.Values{"grant_type": {"client_credentials"}, "client_id": {"svc"}, "client_secret": {"svc-secret"}, "resource": {exchangeSource}, "scope": {"fe.orders"}})
	require.Equal(t, http.StatusOK, cc.Code, cc.Body.String())
	var ccBody map[string]any
	require.NoError(t, json.Unmarshal(cc.Body.Bytes(), &ccBody))
	subject := ccBody["access_token"].(string)

	// Resource exchange.
	form := exchangeForm(subject, exchangeLedger, "ledger.read")
	form.Set("client_id", "client_1")
	form.Set("client_secret", "secret_1")
	rr := postToken(t, s, httpServer, form)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var res tokens.Response
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &res))
	require.Equal(t, oauth2.TokenTypeAccess, res.IssuedTokenType)

	// The same subject token as an ID-JAG request: the ID-JAG branch
	// rejects it (it is no ID token); no resource token is issued instead.
	jag := idJAGRequest(subject)
	jag.Set("resource", exchangeLedger)
	jag.Set("subject_token_type", oauth2.TokenTypeAccess)
	rr = postToken(t, s, httpServer, jag)
	require.NotEqual(t, http.StatusOK, rr.Code, rr.Body.String())
	require.NotContains(t, rr.Body.String(), "access_token")

	// A valid ID-JAG request with a resource stays an ID-JAG.
	jag = idJAGRequest(signSubjectToken(t, s, "client_1", "mock", true))
	jag.Set("resource", exchangeLedger)
	rr = postToken(t, s, httpServer, jag)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &res))
	require.Equal(t, oauth2.TokenTypeIDJAG, res.IssuedTokenType)
}

func TestAuditResourceTokenExchange(t *testing.T) {
	e := newExchangeEnv(t)
	subject := e.sourceToken(t, "fe.orders")
	code, body := e.token(t, exchangeForm(subject, exchangeLedger, "ledger.read"), "gateway", "gateway-secret")
	require.Equal(t, http.StatusOK, code, body)
	at := body["access_token"].(string)
	code, _ = e.token(t, exchangeForm(subject, exchangeLedger, "ledger.write"), "gateway", "gateway-secret")
	require.Equal(t, http.StatusBadRequest, code)
	code, _ = e.token(t, exchangeForm(subject, exchangeHR, "hr.read"), "gateway", "gateway-secret")
	require.Equal(t, http.StatusBadRequest, code)

	var events []map[string]any
	for _, ev := range e.log.only(t, "token") {
		if ev["action"] == oauth2.GrantTypeTokenExchange {
			events = append(events, ev)
		}
	}
	require.Len(t, events, 3)
	require.Equal(t, "success", events[0]["outcome"])
	require.Equal(t, exchangeLedger, events[0]["resource"])
	require.Equal(t, []any{"ledger.read"}, events[0]["granted_scopes"])
	require.Equal(t, "invalid_scope", events[1]["reason"])
	require.NotContains(t, events[1], "granted_scopes")
	require.Equal(t, "invalid_request", events[2]["reason"])
	require.Equal(t, exchangeHR, events[2]["resource"])
	raw := e.log.raw()
	require.NotContains(t, raw, subject, "subject tokens are never logged")
	require.NotContains(t, raw, at, "issued tokens are never logged")
	require.NotContains(t, raw, "gateway-secret")
}

// replicaPost posts form to path on one replica, authenticated as clientID.
func replicaPost(t *testing.T, h http.Handler, issuer, path, clientID, secret string, form url.Values) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, issuer+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, secret)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
	return rr.Code, body
}

// TestInteropResourceTokenExchangeAcrossReplicas: a token obtained with
// x/oauth2's client credentials on one replica is exchanged on the other and
// introspected on the first; a control applied on one replica refuses the
// exchange on the other. Policy and controls live in the shared storage.
func TestInteropResourceTokenExchangeAcrossReplicas(t *testing.T) {
	logClientVersions(t)
	for name, open := range replicaBackends(t) {
		t.Run(name, func(t *testing.T) {
			r := newReplicaPair(t, open)
			ctx := t.Context()
			suffix := strings.TrimPrefix(r.clientID, "crm-app-")
			svc, gateway, rs := "svc-"+suffix, "gateway-"+suffix, "rs-"+suffix
			source, target := "https://frontend.example.com/"+suffix, "https://ledger.example.com/"+suffix
			t.Cleanup(func() {
				for _, id := range []string{svc, gateway, rs} {
					_ = r.storage.DeleteClient(context.Background(), id)
				}
				for _, id := range []string{source, target} {
					_ = r.storage.DeleteResource(context.Background(), id)
				}
			})
			for _, c := range []storage.Client{
				{ID: svc, Secret: "svc-secret"},
				{ID: gateway, Secret: "gateway-secret"},
				{ID: rs, Secret: "rs-secret", Authorization: &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{target}}}},
			} {
				require.NoError(t, r.storage.CreateClient(ctx, c))
			}
			require.NoError(t, r.storage.CreateResource(ctx, storage.Resource{ID: source, Scopes: []string{"fe.orders", "fe.admin"}, Grants: []storage.ResourceGrant{
				{ClientID: svc, GrantTypes: []string{"client_credentials"}, Scopes: []string{"fe.orders", "fe.admin"}},
			}}))
			require.NoError(t, r.storage.CreateResource(ctx, storage.Resource{ID: target, Scopes: []string{"ledger.read", "ledger.write"}, Grants: []storage.ResourceGrant{
				{ClientID: gateway, GrantTypes: []string{storage.TokenExchangeGrantType}, Scopes: []string{"ledger.read", "ledger.write"}, TokenExchange: []storage.TokenExchangeSource{
					{Resource: source, ScopeMappings: []storage.TokenExchangeScopeMapping{{Source: "fe.orders", Target: []string{"ledger.read"}}}},
				}},
			}}))

			// x/oauth2 against replica A obtains the subject token.
			conf := clientcredentials.Config{
				ClientID: svc, ClientSecret: "svc-secret", TokenURL: r.endpoint.TokenURL, AuthStyle: xoauth2.AuthStyleInHeader,
				Scopes: []string{"fe.orders", "fe.admin"}, EndpointParams: url.Values{"resource": {source}},
			}
			tok, err := conf.Token(oidc.ClientContext(ctx, &http.Client{Transport: &replicaTransport{replicas: r.replicas[:1]}}))
			require.NoError(t, err)

			// Replica B exchanges it.
			code, body := replicaPost(t, r.replicas[1], r.issuer, "/token", gateway, "gateway-secret", exchangeForm(tok.AccessToken, target, "ledger.read"))
			require.Equal(t, http.StatusOK, code, body)
			require.Equal(t, oauth2.TokenTypeAccess, body["issued_token_type"])
			at := body["access_token"].(string)
			claims, err := r.validator.Validate(ctx, at, target)
			require.NoError(t, err)
			require.Equal(t, gateway, claims.ClientID)
			require.Equal(t, "ledger.read", claims.Scope)
			code, body = replicaPost(t, r.replicas[1], r.issuer, "/token", gateway, "gateway-secret", exchangeForm(tok.AccessToken, target, "ledger.write"))
			require.Equal(t, http.StatusBadRequest, code, body)
			require.Equal(t, "invalid_scope", body["error"])

			// Replica A introspects the exchanged token.
			code, intro := replicaPost(t, r.replicas[0], r.issuer, "/token/introspect", rs, "rs-secret", url.Values{"token": {at}})
			require.Equal(t, http.StatusOK, code, intro)
			require.Equal(t, true, intro["active"])
			require.Equal(t, gateway, intro["client_id"])

			// A control written through replica A's storage refuses the
			// exchange on replica B.
			lc := &lifecycle.Checker{Storage: r.storage}
			_, err = lc.Apply(ctx, storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: gateway}, lifecycle.Disable, "")
			require.NoError(t, err)
			code, body = replicaPost(t, r.replicas[1], r.issuer, "/token", gateway, "gateway-secret", exchangeForm(tok.AccessToken, target, "ledger.read"))
			require.Equal(t, http.StatusBadRequest, code, body)
			require.Equal(t, "unauthorized_client", body["error"])
		})
	}
}

// TestResourceTokenExchangeProvenance: an exchanged token records the Dex
// tokens it derives from; retiring or deleting a source retires the derived
// tokens at introspection and for further exchanges, along a chain too.
func TestResourceTokenExchangeProvenance(t *testing.T) {
	e := newExchangeEnv(t)
	ctx := t.Context()
	// The HR API accepts ledger tokens as a second hop.
	require.NoError(t, e.server.storage.UpdateResource(ctx, exchangeHR, func(r storage.Resource) (storage.Resource, error) {
		r.Grants[0].TokenExchange = append(r.Grants[0].TokenExchange, storage.TokenExchangeSource{Resource: exchangeLedger, ScopeMappings: []storage.TokenExchangeScopeMapping{{Source: "ledger.read", Target: []string{"hr.read"}}}})
		return r, nil
	}))
	require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "rs-hr", Secret: "rs-hr-secret", Authorization: &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{exchangeHR}}}}))

	subject := e.sourceToken(t, "fe.orders")
	source, err := e.validator().Validate(ctx, subject, exchangeSource)
	require.NoError(t, err)
	code, body := e.token(t, exchangeForm(subject, exchangeLedger, "ledger.read"), "gateway", "gateway-secret")
	require.Equal(t, http.StatusOK, code, body)
	ledger := body["access_token"].(string)
	claims, err := e.validator().Validate(ctx, ledger, exchangeLedger)
	require.NoError(t, err)
	require.Equal(t, []tokens.ExchangeProvenance{{ClientID: "svc", Resource: exchangeSource, IssuedAt: source.IssuedAt}}, claims.ExchangedFrom)

	code, body = e.token(t, exchangeForm(ledger, exchangeHR, "hr.read"), "gateway", "gateway-secret")
	require.Equal(t, http.StatusOK, code, body)
	hr := body["access_token"].(string)
	claims, err = e.validator().Validate(ctx, hr, exchangeHR)
	require.NoError(t, err)
	require.Len(t, claims.ExchangedFrom, 2, "the chain is recorded")
	require.Equal(t, true, e.introspect(t, hr, "rs-hr", "rs-hr-secret")["active"])

	// Revoking the original client's tokens retires everything derived.
	time.Sleep(1100 * time.Millisecond)
	_, err = (&lifecycle.Checker{Storage: e.server.storage}).Apply(ctx, storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: "svc"}, lifecycle.Revoke, "")
	require.NoError(t, err)
	require.Equal(t, false, e.introspect(t, ledger, "rs-ledger", "rs-ledger-secret")["active"])
	require.Equal(t, false, e.introspect(t, hr, "rs-hr", "rs-hr-secret")["active"])
	code, body = e.token(t, exchangeForm(ledger, exchangeHR, "hr.read"), "gateway", "gateway-secret")
	require.Equal(t, http.StatusBadRequest, code, body)
	require.Equal(t, "invalid_request", body["error"])

	// Deleting the source resource also retires derived tokens.
	time.Sleep(1100 * time.Millisecond)
	subject = e.sourceToken(t, "fe.orders")
	code, body = e.token(t, exchangeForm(subject, exchangeLedger, "ledger.read"), "gateway", "gateway-secret")
	require.Equal(t, http.StatusOK, code, body)
	ledger = body["access_token"].(string)
	require.Equal(t, true, e.introspect(t, ledger, "rs-ledger", "rs-ledger-secret")["active"])
	require.NoError(t, e.server.storage.DeleteResource(ctx, exchangeSource))
	require.Equal(t, false, e.introspect(t, ledger, "rs-ledger", "rs-ledger-secret")["active"])
}

// TestResourceTokenExchangeRecipient: identity evidence for several
// audiences counts only through its authorized party.
func TestResourceTokenExchangeRecipient(t *testing.T) {
	e := newExchangeEnv(t)
	conn, _ := e.server.connectors.Cached("mock")
	cb := conn.Connector.(*mock.Callback)
	t.Cleanup(func() { cb.TokenAudience, cb.TokenAuthorizedParty = []string{upstreamRP}, "" })
	for _, tc := range []struct {
		name     string
		audience []string
		azp      string
		ok       bool
	}{
		{"single trusted audience", []string{upstreamRP}, "", true},
		{"several audiences without azp", []string{"untrusted-app", upstreamRP}, "", false},
		{"issued to an untrusted party that lists a trusted one", []string{"untrusted-app", upstreamRP}, "untrusted-app", false},
		{"issued to the trusted party", []string{"untrusted-app", upstreamRP}, upstreamRP, true},
		{"azp outside the audience", []string{"untrusted-app"}, upstreamRP, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cb.TokenAudience, cb.TokenAuthorizedParty = tc.audience, tc.azp
			code, body := e.token(t, evidenceForm(exchangeHR, "hr.read"), "gateway", "gateway-secret")
			if tc.ok {
				require.Equal(t, http.StatusOK, code, body)
				return
			}
			require.Equal(t, http.StatusBadRequest, code, body)
			require.Equal(t, "invalid_request", body["error"])
		})
	}

	// A public client is refused before its subject token is looked at.
	form := exchangeForm("not-a-token", exchangeLedger, "ledger.read")
	form.Set("client_id", "gateway-public")
	code, body := e.token(t, form, "", "")
	require.Equal(t, http.StatusBadRequest, code, body)
	require.Equal(t, "unauthorized_client", body["error"])
}

// TestTokenExchangeIDJAGRefusesActor: the ID-JAG branch does not ignore an
// actor token either.
func TestTokenExchangeIDJAGRefusesActor(t *testing.T) {
	httpServer, s := newIDJAGTestServer(t, map[string]grants.IDJAGPolicy{
		"client_1": {AllowedAudiences: []string{idJAGAudience}},
	}, nil)
	defer httpServer.Close()
	jag := idJAGRequest(signSubjectToken(t, s, "client_1", "mock", true))
	jag.Set("actor_token", "x")
	jag.Set("actor_token_type", oauth2.TokenTypeJWT)
	rr := postToken(t, s, httpServer, jag)
	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	require.Contains(t, rr.Body.String(), "invalid_request")
}

// TestExchangeProvenanceBounds: provenance is bounded when signing and must
// be well formed when validating.
func TestExchangeProvenanceBounds(t *testing.T) {
	e := newResourceEnv(t)
	ctx := t.Context()
	sub, err := tokens.GenSubject("svc", "")
	require.NoError(t, err)
	p := tokens.ExchangeProvenance{ClientID: "svc", Resource: resourceA, IssuedAt: time.Now().Unix()}
	a := tokens.APIAuthorization{ClientID: "svc", Subject: sub, Resource: resourceA, Scopes: []string{"api.read"}, Lifetime: time.Minute}
	a.ExchangedFrom = make([]tokens.ExchangeProvenance, tokens.MaxExchangeDepth+1)
	for i := range a.ExchangedFrom {
		a.ExchangedFrom[i] = p
	}
	_, _, err = e.server.issuer.SignAPIAccessToken(ctx, a)
	require.Error(t, err, "too deep")

	payload, err := json.Marshal(map[string]any{
		"iss": e.httpServer.URL, "sub": sub, "aud": resourceA, "client_id": "svc", "jti": "j",
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(), "scope": "api.read",
		"exchanged_from": []map[string]any{{"client_id": "svc"}},
	})
	require.NoError(t, err)
	malformed, err := e.signer.SignWithType(ctx, payload, "at+jwt")
	require.NoError(t, err)
	_, err = e.validator().Validate(ctx, malformed, resourceA)
	require.Error(t, err)
}

// TestResourceTokenExchangeRefusesDPoPBoundSubject: a DPoP-bound access
// token is useless without its key, and exchanging it would launder it into
// a token without the binding.
func TestResourceTokenExchangeRefusesDPoPBoundSubject(t *testing.T) {
	e := newExchangeEnv(t)
	source, err := e.validator().Validate(t.Context(), e.sourceToken(t, "fe.orders"), exchangeSource)
	require.NoError(t, err)
	bound, _, err := e.server.issuer.SignAPIAccessToken(t.Context(), tokens.APIAuthorization{
		ClientID: "svc", Subject: source.Subject, Resource: exchangeSource, Scopes: []string{"fe.orders"},
		Lifetime: time.Minute, DPoPJKT: "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I",
	})
	require.NoError(t, err)
	code, body := e.token(t, exchangeForm(bound, exchangeLedger, "ledger.read"), "gateway", "gateway-secret")
	require.Equal(t, http.StatusBadRequest, code, body)
	require.Equal(t, "invalid_request", body["error"])
}
