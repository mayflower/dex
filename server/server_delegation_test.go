package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

const (
	delegationAPI    = "https://tasks.example.com/api"
	delegationOther  = "https://notes.example.com/api"
	delegationClient = "assistant-app"
	delegationRogue  = "rogue-app"
)

type delegationEnv struct {
	*testing.T
	server           *Server
	url              string
	platform, shared *wipKey
}

func newDelegationEnv(t *testing.T, opts ...func(*Config)) *delegationEnv {
	t.Helper()
	ctx := t.Context()
	platform, shared := newWIPKey(t), newWIPKey(t)
	workload := []assertion.PrincipalKind{assertion.KindWorkload}
	wag := []assertion.Profile{assertion.ProfileWAG}
	es := []string{"ES256"}
	httpServer, s := newTestServer(t, func(c *Config) {
		c.AssertionTrust = &assertion.Config{Issuers: []assertion.TrustedIssuer{
			{Issuer: platformWIP, Profiles: wag, PrincipalKinds: workload, Algorithms: es, JWKS: platform.jwks(t)},
			{Issuer: sharedWIP, Profiles: wag, PrincipalKinds: workload, Algorithms: es, JWKS: shared.jwks(t), Tenant: &assertion.TenantConstraint{Claim: "tenant", Value: "acme"}},
			{Issuer: sharedWIP, Profiles: wag, PrincipalKinds: workload, Algorithms: es, JWKS: shared.jwks(t), Tenant: &assertion.TenantConstraint{Claim: "tenant", Value: "globex"}},
		}}
		exchangeGrant := func(client string) storage.ResourceGrant {
			return storage.ResourceGrant{
				ClientID: client, GrantTypes: []string{storage.TokenExchangeGrantType}, Scopes: []string{"tasks.read", "tasks.write"},
				TokenExchange: []storage.TokenExchangeSource{{Resource: delegationAPI, ScopeMappings: []storage.TokenExchangeScopeMapping{
					{Source: "tasks.read", Target: []string{"tasks.read"}}, {Source: "tasks.write", Target: []string{"tasks.write"}},
				}}},
			}
		}
		for _, r := range []storage.Resource{
			{ID: delegationAPI, Scopes: []string{"tasks.read", "tasks.write"}, Grants: []storage.ResourceGrant{exchangeGrant(delegationClient), exchangeGrant(delegationRogue)}},
			{ID: delegationOther, Scopes: []string{"tasks.read"}, Grants: []storage.ResourceGrant{{
				ClientID: delegationClient, GrantTypes: []string{storage.TokenExchangeGrantType}, Scopes: []string{"tasks.read"},
				TokenExchange: []storage.TokenExchangeSource{{Resource: delegationAPI, ScopeMappings: []storage.TokenExchangeScopeMapping{{Source: "tasks.read", Target: []string{"tasks.read"}}}}},
			}}},
		} {
			require.NoError(t, r.Validate())
			require.NoError(t, c.Storage.CreateResource(ctx, r))
		}
		for _, id := range []string{delegationClient, delegationRogue} {
			require.NoError(t, c.Storage.CreateClient(ctx, storage.Client{ID: id, Secret: id + "-secret"}))
		}
		require.NoError(t, c.Storage.CreateClient(ctx, storage.Client{ID: "tasks-rs", Secret: "rs-secret", Authorization: &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{delegationAPI, delegationOther}}}}))
		for _, o := range opts {
			o(c)
		}
	})
	t.Cleanup(httpServer.Close)
	return &delegationEnv{T: t, server: s, url: httpServer.URL, platform: platform, shared: shared}
}

// userToken is the user's own access token for the client (as the code flow
// would issue it).
func (e *delegationEnv) userToken(user, client string, mutate func(*tokens.APIAuthorization)) string {
	e.Helper()
	sub, err := tokens.GenSubject(user, "mock")
	require.NoError(e, err)
	a := tokens.APIAuthorization{ClientID: client, Subject: sub, Resource: delegationAPI, Scopes: []string{"tasks.read", "tasks.write"}, Lifetime: 10 * time.Minute}
	if mutate != nil {
		mutate(&a)
	}
	tok, _, err := e.server.issuer.SignAPIAccessToken(e.Context(), a)
	require.NoError(e, err)
	return tok
}

// agentWAG is a WAG of the local platform for agent.
func (e *delegationEnv) agentWAG(agent string, mutate func(map[string]any)) string {
	now := time.Now()
	c := map[string]any{"iss": platformWIP, "sub": agent, "aud": e.url, "client_id": delegationClient, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": uuid.NewString()}
	if mutate != nil {
		mutate(c)
	}
	return e.platform.sign(e.T, "oauth-wag+jwt", c, nil)
}

func (e *delegationEnv) tenantWAG(tenant, agent string) string {
	now := time.Now()
	return e.shared.sign(e.T, "oauth-wag+jwt", map[string]any{
		"iss": sharedWIP, "tenant": tenant, "sub": agent, "aud": e.url, "client_id": delegationClient, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": uuid.NewString(),
	}, nil)
}

// delegate records a delegation of user to the actor through client.
func (e *delegationEnv) delegate(user, client string, actor storage.DelegationActor, resource string, scopes []string, onward bool) storage.Delegation {
	e.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	d := storage.Delegation{
		ClientID: client, ConnectorID: "mock", UserID: user, Actor: actor, Resource: resource,
		Scopes: scopes, Onward: onward, CreatedAt: now.Add(-time.Minute), Expiry: now.Add(time.Hour),
	}
	d.ID = storage.DelegationID(d.ClientID, d.ConnectorID, d.UserID, d.Actor, d.Resource)
	require.NoError(e, d.Validate())
	require.NoError(e, e.server.storage.CreateDelegation(e.Context(), d))
	return d
}

func platformAgent(sub string) storage.DelegationActor {
	return storage.DelegationActor{Issuer: platformWIP, Subject: sub}
}

func (e *delegationEnv) exchange(client, subject, actor, resource, scope string) tokenResult {
	e.Helper()
	form := url.Values{
		"grant_type": {oauth2.GrantTypeTokenExchange}, "subject_token": {subject}, "subject_token_type": {oauth2.TokenTypeAccess},
		"resource": {resource}, "scope": {scope},
	}
	if actor != "" {
		form.Set("actor_token", actor)
		form.Set("actor_token_type", oauth2.TokenTypeJWT)
	}
	return postTokenTo(e.T, e.server, e.url, form, client, client+"-secret")
}

func (e *delegationEnv) introspect(token string) map[string]any {
	e.Helper()
	req := httptest.NewRequest(http.MethodPost, e.url+"/token/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("tasks-rs", "rs-secret")
	rr := httptest.NewRecorder()
	e.server.ServeHTTP(rr, req)
	require.Equal(e, http.StatusOK, rr.Code, rr.Body.String())
	var body map[string]any
	require.NoError(e, json.Unmarshal(rr.Body.Bytes(), &body))
	return body
}

func userSubject(t *testing.T, user string) string {
	t.Helper()
	s, err := tokens.GenSubject(user, "mock")
	require.NoError(t, err)
	return s
}

// TestDelegation: an entitled agent obtains a token for the user, the
// resource and the delegated scopes, with separate user (sub), client
// (client_id) and agent (act) identities; the token is introspectable,
// validates as RFC 9068, and is not a UserInfo credential.
func TestDelegation(t *testing.T) {
	e := newDelegationEnv(t)
	d := e.delegate("user-1", delegationClient, platformAgent("agent-1"), delegationAPI, []string{"tasks.read"}, false)
	user := e.userToken("user-1", delegationClient, nil)

	r := e.exchange(delegationClient, user, e.agentWAG("agent-1", nil), delegationAPI, "tasks.read")
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, oauth2.TokenTypeAccess, r.str("issued_token_type"))
	require.Equal(t, "tasks.read", r.str("scope"))
	require.NotContains(t, r.body, "refresh_token")
	at := r.str("access_token")

	validator := &tokens.APIAccessTokenValidator{Issuer: e.url, Keys: oidc.NewRemoteKeySet(t.Context(), e.url+"/keys")}
	claims, err := validator.Validate(t.Context(), at, delegationAPI)
	require.NoError(t, err)
	require.Equal(t, userSubject(t, "user-1"), claims.Subject, "the user stays the subject")
	require.Equal(t, delegationClient, claims.ClientID, "the client stays the application")
	require.Equal(t, &tokens.Actor{Issuer: platformWIP, Subject: "agent-1"}, claims.Actor, "the agent is the actor")
	require.Equal(t, []string{d.ID}, claims.Delegations)
	raw := unverifiedClaims(t, at)
	require.Equal(t, map[string]any{"iss": platformWIP, "sub": "agent-1"}, raw["act"])
	require.NotContains(t, raw, "azp")

	intro := e.introspect(at)
	require.Equal(t, true, intro["active"])
	require.Equal(t, userSubject(t, "user-1"), intro["sub"])
	require.Equal(t, delegationClient, intro["client_id"])
	require.Equal(t, map[string]any{"iss": platformWIP, "sub": "agent-1"}, intro["act"])

	ui := httptest.NewRequest(http.MethodGet, e.url+"/userinfo", nil)
	ui.Header.Set("Authorization", "Bearer "+at)
	rr := httptest.NewRecorder()
	e.server.ServeHTTP(rr, ui)
	require.Equal(t, http.StatusUnauthorized, rr.Code)

	// The tenant is part of the actor's identity.
	e.delegate("user-1", delegationClient, storage.DelegationActor{Issuer: sharedWIP, Tenant: "acme", Subject: "agent-1"}, delegationAPI, []string{"tasks.read"}, false)
	r = e.exchange(delegationClient, user, e.tenantWAG("acme", "agent-1"), delegationAPI, "tasks.read")
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, map[string]any{"iss": sharedWIP, "tenant": "acme", "sub": "agent-1"}, unverifiedClaims(t, r.str("access_token"))["act"])
}

// TestDelegationDenials: an entitlement binds exactly one user, client,
// agent and resource; no valid token, client or WAG substitutes for it, and
// nothing is widened.
func TestDelegationDenials(t *testing.T) {
	e := newDelegationEnv(t)
	d := e.delegate("user-1", delegationClient, platformAgent("agent-1"), delegationAPI, []string{"tasks.read"}, false)
	e.delegate("user-1", delegationRogue, platformAgent("agent-1"), delegationAPI, []string{"tasks.read"}, false)
	e.delegate("user-1", delegationClient, storage.DelegationActor{Issuer: sharedWIP, Tenant: "acme", Subject: "agent-1"}, delegationAPI, []string{"tasks.read"}, false)
	e.delegate("user-2", delegationClient, platformAgent("agent-2"), delegationAPI, []string{"tasks.read"}, false)
	user := e.userToken("user-1", delegationClient, nil)
	wag := func() string { return e.agentWAG("agent-1", nil) }

	for name, tc := range map[string]struct {
		client, subject, actor, resource, scope string
		code                                    string
	}{
		"unrelated user's token":      {delegationClient, e.userToken("user-3", delegationClient, nil), wag(), delegationAPI, "tasks.read", "invalid_request"},
		"another user's agent":        {delegationClient, user, e.agentWAG("agent-2", nil), delegationAPI, "tasks.read", "invalid_request"},
		"user-2's token, agent-1":     {delegationClient, e.userToken("user-2", delegationClient, nil), wag(), delegationAPI, "tasks.read", "invalid_request"},
		"unentitled agent":            {delegationClient, user, e.agentWAG("agent-9", nil), delegationAPI, "tasks.read", "invalid_request"},
		"client substitution":         {delegationRogue, user, wag(), delegationAPI, "tasks.read", "invalid_request"},
		"cross-tenant pairing":        {delegationClient, user, e.tenantWAG("globex", "agent-1"), delegationAPI, "tasks.read", "invalid_request"},
		"scope widening":              {delegationClient, user, wag(), delegationAPI, "tasks.write", "invalid_scope"},
		"resource switch":             {delegationClient, user, wag(), delegationOther, "tasks.read", "invalid_request"},
		"actor token signed scope":    {delegationClient, user, e.agentWAG("agent-1", func(c map[string]any) { c["scope"] = "tasks.write" }), delegationAPI, "tasks.read", "invalid_scope"},
		"WAG for another AS":          {delegationClient, user, e.agentWAG("agent-1", func(c map[string]any) { c["aud"] = "https://other.example.com" }), delegationAPI, "tasks.read", "invalid_request"},
		"WAG with act":                {delegationClient, user, e.agentWAG("agent-1", func(c map[string]any) { c["act"] = map[string]any{"sub": "x"} }), delegationAPI, "tasks.read", "invalid_request"},
		"expired WAG":                 {delegationClient, user, e.agentWAG("agent-1", func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }), delegationAPI, "tasks.read", "invalid_request"},
		"user token as actor":         {delegationClient, user, user, delegationAPI, "tasks.read", "invalid_request"},
		"WAG not bound to a client":   {delegationClient, user, e.agentWAG("agent-1", func(c map[string]any) { delete(c, "client_id") }), delegationAPI, "tasks.read", "invalid_request"},
		"WAG bound to another client": {delegationClient, user, e.agentWAG("agent-1", func(c map[string]any) { c["client_id"] = delegationRogue }), delegationAPI, "tasks.read", "invalid_request"},
		"WAG with an account":         {delegationClient, user, e.agentWAG("agent-1", func(c map[string]any) { c["aud_tenant"] = "acme-prod" }), delegationAPI, "tasks.read", "invalid_request"},
		"DPoP-bound user token":       {delegationClient, e.userToken("user-1", delegationClient, func(a *tokens.APIAuthorization) { a.DPoPJKT = newDPoPKey(t).jkt }), wag(), delegationAPI, "tasks.read", "invalid_request"},
		"user token beyond the scope": {delegationClient, e.userToken("user-1", delegationClient, func(a *tokens.APIAuthorization) { a.Scopes = []string{"tasks.write"} }), wag(), delegationAPI, "tasks.read", "invalid_scope"},
	} {
		t.Run(name, func(t *testing.T) {
			requireError(t, e.exchange(tc.client, tc.subject, tc.actor, tc.resource, tc.scope), http.StatusBadRequest, tc.code)
		})
	}

	// The rogue client has its own delegation for user-1 but holds no token
	// of user-1's issued to it; user-1's token for the assistant does not
	// serve it.
	r := e.exchange(delegationRogue, user, wag(), delegationAPI, "tasks.read")
	require.Equal(t, "The subject token was issued to another client.", r.str("error_description"))

	// The client's own client_credentials token describes the client, not
	// a user who could have delegated to the agent.
	service, err := tokens.GenSubject(delegationClient, "")
	require.NoError(t, err)
	serviceToken, _, err := e.server.issuer.SignAPIAccessToken(t.Context(), tokens.APIAuthorization{
		ClientID: delegationClient, Subject: service, Resource: delegationAPI, Scopes: []string{"tasks.read"}, Lifetime: 10 * time.Minute,
	})
	require.NoError(t, err)
	r = e.exchange(delegationClient, serviceToken, wag(), delegationAPI, "tasks.read")
	requireError(t, r, http.StatusBadRequest, "invalid_request")
	require.Equal(t, "The subject token does not describe a user.", r.str("error_description"))

	form := func(mutate func(url.Values)) url.Values {
		f := url.Values{
			"grant_type": {oauth2.GrantTypeTokenExchange}, "subject_token": {user}, "subject_token_type": {oauth2.TokenTypeAccess},
			"resource": {delegationAPI}, "scope": {"tasks.read"}, "actor_token": {wag()}, "actor_token_type": {oauth2.TokenTypeJWT},
		}
		mutate(f)
		return f
	}
	for name, mutate := range map[string]func(url.Values){
		"missing actor token":      func(f url.Values) { f.Del("actor_token") },
		"actor token type":         func(f url.Values) { f.Set("actor_token_type", oauth2.TokenTypeAccess) },
		"actor without a resource": func(f url.Values) { f.Del("resource") },
		"actor with a connector":   func(f url.Values) { f.Set("connector_id", "mock") },
		"actor for an ID-JAG":      func(f url.Values) { f.Set("requested_token_type", oauth2.TokenTypeIDJAG) },
	} {
		t.Run(name, func(t *testing.T) {
			r := postTokenTo(t, e.server, e.url, form(mutate), delegationClient, delegationClient+"-secret")
			require.Equal(t, http.StatusBadRequest, r.status, r.body)
		})
	}

	// A refused request leaves the WAG unconsumed; it is single use.
	raw := wag()
	requireError(t, e.exchange(delegationClient, user, raw, delegationAPI, "tasks.write"), http.StatusBadRequest, "invalid_scope")
	ok := e.exchange(delegationClient, user, raw, delegationAPI, "tasks.read")
	require.Equal(t, http.StatusOK, ok.status, ok.body)
	requireError(t, e.exchange(delegationClient, user, raw, delegationAPI, "tasks.read"), http.StatusBadRequest, "invalid_request")

	// The token never outlives the subject token or the delegation.
	short := e.userToken("user-1", delegationClient, func(a *tokens.APIAuthorization) { a.Lifetime = 90 * time.Second })
	r = e.exchange(delegationClient, short, wag(), delegationAPI, "tasks.read")
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.LessOrEqual(t, r.body["expires_in"], float64(90))
	require.LessOrEqual(t, ok.body["expires_in"], float64(300), "bounded like the agent's own tokens")
	claims := unverifiedClaims(t, r.str("access_token"))
	require.LessOrEqual(t, int64(claims["exp"].(float64)), d.Expiry.Unix())

	// A delegated token is not exchanged without an actor: the actor would
	// be dropped.
	delegatedToken := ok.str("access_token")
	requireError(t, e.exchange(delegationClient, delegatedToken, "", delegationAPI, "tasks.read"), http.StatusBadRequest, "invalid_request")

	// A resource that requires DPoP refuses the exchange: the token would
	// be a bearer token.
	require.NoError(t, e.server.storage.UpdateResource(t.Context(), delegationAPI, func(r storage.Resource) (storage.Resource, error) {
		r.RequireDPoP = true
		return r, nil
	}))
	r = e.exchange(delegationClient, user, wag(), delegationAPI, "tasks.read")
	require.Equal(t, http.StatusBadRequest, r.status, r.body)
}

// TestDelegationOnward: a delegated token is delegated onward only when the
// current actor's delegation permits it and the next agent has its own
// delegation; the chain keeps the current actor outermost, stays finite and
// never repeats an agent.
func TestDelegationOnward(t *testing.T) {
	e := newDelegationEnv(t)
	scopes := []string{"tasks.read"}
	d1 := e.delegate("user-1", delegationClient, platformAgent("agent-1"), delegationAPI, scopes, true)
	d2 := e.delegate("user-1", delegationClient, platformAgent("agent-2"), delegationAPI, scopes, true)
	d3 := e.delegate("user-1", delegationClient, platformAgent("agent-3"), delegationAPI, scopes, true)
	e.delegate("user-1", delegationClient, platformAgent("agent-4"), delegationAPI, scopes, false)
	e.delegate("user-1", delegationClient, platformAgent("agent-5"), delegationAPI, scopes, false)

	t1 := e.exchange(delegationClient, e.userToken("user-1", delegationClient, nil), e.agentWAG("agent-1", nil), delegationAPI, "tasks.read")
	require.Equal(t, http.StatusOK, t1.status, t1.body)
	t2 := e.exchange(delegationClient, t1.str("access_token"), e.agentWAG("agent-2", nil), delegationAPI, "tasks.read")
	require.Equal(t, http.StatusOK, t2.status, t2.body)
	c2 := unverifiedClaims(t, t2.str("access_token"))
	require.Equal(t, map[string]any{"iss": platformWIP, "sub": "agent-2", "act": map[string]any{"iss": platformWIP, "sub": "agent-1"}}, c2["act"])
	require.Equal(t, []any{d2.ID, d1.ID}, c2["delegations"])
	require.Equal(t, userSubject(t, "user-1"), c2["sub"])
	require.Equal(t, e.introspect(t2.str("access_token"))["act"], c2["act"])

	// Cycle.
	requireError(t, e.exchange(delegationClient, t2.str("access_token"), e.agentWAG("agent-1", nil), delegationAPI, "tasks.read"), http.StatusBadRequest, "invalid_request")
	// Depth: user → agent-1 → agent-2 → agent-3 is the limit.
	t3 := e.exchange(delegationClient, t2.str("access_token"), e.agentWAG("agent-3", nil), delegationAPI, "tasks.read")
	require.Equal(t, http.StatusOK, t3.status, t3.body)
	require.Equal(t, []any{d3.ID, d2.ID, d1.ID}, unverifiedClaims(t, t3.str("access_token"))["delegations"])
	requireError(t, e.exchange(delegationClient, t3.str("access_token"), e.agentWAG("agent-4", nil), delegationAPI, "tasks.read"), http.StatusBadRequest, "invalid_request")

	// agent-4's delegation does not permit onward delegation.
	t4 := e.exchange(delegationClient, t1.str("access_token"), e.agentWAG("agent-4", nil), delegationAPI, "tasks.read")
	require.Equal(t, http.StatusOK, t4.status, t4.body)
	r := e.exchange(delegationClient, t4.str("access_token"), e.agentWAG("agent-5", nil), delegationAPI, "tasks.read")
	requireError(t, r, http.StatusBadRequest, "invalid_request")
	require.Equal(t, "The current actor's delegation does not permit onward delegation.", r.str("error_description"))

	// Canceling the first delegation retires the whole chain built on it.
	require.NoError(t, e.server.storage.DeleteDelegation(t.Context(), d1.ID))
	for _, tok := range []string{t1.str("access_token"), t2.str("access_token"), t3.str("access_token")} {
		require.Equal(t, false, e.introspect(tok)["active"])
	}
	requireError(t, e.exchange(delegationClient, t2.str("access_token"), e.agentWAG("agent-3", nil), delegationAPI, "tasks.read"), http.StatusBadRequest, "invalid_request")
}

// TestDelegationLifecycle: canceling or disabling one delegation stops its
// exchanges and retires its tokens at introspection at once, without
// affecting another user's independent delegation to the same agent;
// disabling the agent stops all of its delegations.
func TestDelegationLifecycle(t *testing.T) {
	e := newDelegationEnv(t)
	ctx := t.Context()
	lc := &lifecycle.Checker{Storage: e.server.storage}
	scopes := []string{"tasks.read"}
	d1 := e.delegate("user-1", delegationClient, platformAgent("agent-1"), delegationAPI, scopes, false)
	d2 := e.delegate("user-2", delegationClient, platformAgent("agent-1"), delegationAPI, scopes, false)
	u1, u2 := e.userToken("user-1", delegationClient, nil), e.userToken("user-2", delegationClient, nil)
	obtain := func(user string) tokenResult {
		return e.exchange(delegationClient, user, e.agentWAG("agent-1", nil), delegationAPI, "tasks.read")
	}
	t1, t2 := obtain(u1), obtain(u2)
	require.Equal(t, http.StatusOK, t1.status, t1.body)
	require.Equal(t, http.StatusOK, t2.status, t2.body)

	// Disable user-1's delegation reference.
	_, err := lc.Apply(ctx, storage.AuthorizationTarget{Scope: storage.ControlDelegation, Delegation: d1.ID}, lifecycle.Disable, "task canceled")
	require.NoError(t, err)
	requireError(t, obtain(u1), http.StatusBadRequest, "invalid_grant")
	require.Equal(t, false, e.introspect(t1.str("access_token"))["active"])
	require.Equal(t, true, e.introspect(t2.str("access_token"))["active"], "another user's delegation is independent")
	require.Equal(t, http.StatusOK, obtain(u2).status)

	// Deleting user-2's delegation cancels it. Creating it again, later and
	// narrower, revives none of the earlier tokens.
	require.NoError(t, e.server.storage.DeleteDelegation(ctx, d2.ID))
	requireError(t, obtain(u2), http.StatusBadRequest, "invalid_request")
	require.Equal(t, false, e.introspect(t2.str("access_token"))["active"])
	again := d2
	again.CreatedAt = time.Now().Add(2 * time.Second).UTC().Truncate(time.Second)
	require.NoError(t, e.server.storage.CreateDelegation(ctx, again))
	require.Equal(t, false, e.introspect(t2.str("access_token"))["active"], "re-creating a delegation does not revive tokens")
	require.NoError(t, e.server.storage.DeleteDelegation(ctx, d2.ID))
	narrower := d2
	narrower.Scopes = []string{"tasks.write"}
	require.NoError(t, e.server.storage.CreateDelegation(ctx, narrower))
	require.Equal(t, false, e.introspect(t2.str("access_token"))["active"], "a token's scopes must stay within its delegation")

	// Disabling the agent stops every delegation to it.
	d3 := e.delegate("user-3", delegationClient, platformAgent("agent-1"), delegationAPI, scopes, false)
	t3 := obtain(e.userToken("user-3", delegationClient, nil))
	require.Equal(t, http.StatusOK, t3.status, t3.body)
	_, err = lc.Apply(ctx, storage.AuthorizationTarget{Scope: storage.ControlPrincipal, ConnectorID: assertion.PrincipalNamespace(assertion.KindWorkload, platformWIP, ""), Subject: "agent-1"}, lifecycle.Disable, "")
	require.NoError(t, err)
	require.Equal(t, false, e.introspect(t3.str("access_token"))["active"])
	requireError(t, obtain(e.userToken("user-3", delegationClient, nil)), http.StatusBadRequest, "invalid_grant")
	_ = d3

	// Revoking the user's relationship with the client retires the
	// delegated token too.
	d4 := e.delegate("user-4", delegationClient, platformAgent("agent-2"), delegationAPI, scopes, false)
	t4 := e.exchange(delegationClient, e.userToken("user-4", delegationClient, nil), e.agentWAG("agent-2", nil), delegationAPI, "tasks.read")
	require.Equal(t, http.StatusOK, t4.status, t4.body)
	_, err = lc.Apply(ctx, storage.AuthorizationTarget{Scope: storage.ControlUserClient, ConnectorID: "mock", Subject: "user-4", ClientID: delegationClient}, lifecycle.Revoke, "")
	require.NoError(t, err)
	require.Equal(t, false, e.introspect(t4.str("access_token"))["active"])
	_ = d4
}

// TestAuditDelegation: a delegated exchange records the user as principal,
// the client, the agent as actor with its issuer, and the delegation; the
// tokens are never logged.
func TestAuditDelegation(t *testing.T) {
	log := &auditLog{}
	e := newDelegationEnv(t, auditConfig(log, nil))
	d := e.delegate("user-1", delegationClient, platformAgent("agent-1"), delegationAPI, []string{"tasks.read"}, false)
	user, wag := e.userToken("user-1", delegationClient, nil), e.agentWAG("agent-1", nil)
	r := e.exchange(delegationClient, user, wag, delegationAPI, "tasks.read")
	require.Equal(t, http.StatusOK, r.status, r.body)
	requireError(t, e.exchange(delegationClient, user, e.agentWAG("agent-9", nil), delegationAPI, "tasks.read"), http.StatusBadRequest, "invalid_request")

	events := log.only(t, "token")
	require.Len(t, events, 2)
	ok := events[0]
	require.Equal(t, "success", ok["outcome"])
	require.Equal(t, "agent-1", ok["actor"])
	require.Equal(t, platformWIP, ok["assertion_issuer"])
	require.Equal(t, d.ID, ok["delegation"])
	require.Equal(t, delegationClient, ok["client"].(map[string]any)["id"])
	require.Equal(t, "user-1", ok["principal"].(map[string]any)["subject"])
	require.Equal(t, "failure", events[1]["outcome"])
	require.Equal(t, "agent-9", events[1]["actor"])
	for _, secret := range []string{user, wag, r.str("access_token")} {
		require.NotContains(t, log.raw(), secret)
	}
}

// TestInteropDelegationAcrossReplicas: a delegation recorded in the shared
// storage serves exchanges on either replica; canceling it on one replica
// refuses the next exchange and retires the issued token on the other.
func TestInteropDelegationAcrossReplicas(t *testing.T) {
	logClientVersions(t)
	key := newWIPKey(t)
	for name, open := range replicaBackends(t) {
		t.Run(name, func(t *testing.T) {
			suffix := uuid.NewString()[:8]
			issuer := "https://wip-" + suffix + ".example.com"
			api := "https://tasks-" + suffix + ".example.com/api"
			app, rs := "app-"+suffix, "rs-"+suffix
			r := newReplicaPair(t, open, func(c *Config) {
				c.AssertionTrust = &assertion.Config{Issuers: []assertion.TrustedIssuer{{
					Issuer: issuer, Profiles: []assertion.Profile{assertion.ProfileWAG},
					PrincipalKinds: []assertion.PrincipalKind{assertion.KindWorkload}, Algorithms: []string{"ES256"}, JWKS: key.jwks(t),
				}}}
			})
			ctx := t.Context()
			now := time.Now().UTC().Truncate(time.Second)
			d := storage.Delegation{
				ClientID: app, ConnectorID: r.connID, UserID: "user-" + suffix, Actor: storage.DelegationActor{Issuer: issuer, Subject: "agent-" + suffix},
				Resource: api, Scopes: []string{"tasks.read"}, CreatedAt: now.Add(-time.Minute), Expiry: now.Add(time.Hour),
			}
			d.ID = storage.DelegationID(d.ClientID, d.ConnectorID, d.UserID, d.Actor, d.Resource)
			t.Cleanup(func() {
				_ = r.storage.DeleteClient(context.Background(), app)
				_ = r.storage.DeleteClient(context.Background(), rs)
				_ = r.storage.DeleteResource(context.Background(), api)
				_ = r.storage.DeleteDelegation(context.Background(), d.ID)
			})
			require.NoError(t, r.storage.CreateClient(ctx, storage.Client{ID: app, Secret: "app-secret"}))
			require.NoError(t, r.storage.CreateClient(ctx, storage.Client{ID: rs, Secret: "rs-secret", Authorization: &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{api}}}}))
			require.NoError(t, r.storage.CreateResource(ctx, storage.Resource{ID: api, Scopes: []string{"tasks.read"}, Grants: []storage.ResourceGrant{{
				ClientID: app, GrantTypes: []string{storage.TokenExchangeGrantType}, Scopes: []string{"tasks.read"},
				TokenExchange: []storage.TokenExchangeSource{{Resource: api, ScopeMappings: []storage.TokenExchangeScopeMapping{{Source: "tasks.read", Target: []string{"tasks.read"}}}}},
			}}}))
			require.NoError(t, r.storage.CreateDelegation(ctx, d))

			sub, err := tokens.GenSubject(d.UserID, r.connID)
			require.NoError(t, err)
			issuerURL, err := url.Parse(r.issuer)
			require.NoError(t, err)
			iss := tokens.NewIssuer(r.storage, r.signer, *issuerURL, time.Hour, time.Now, newLogger(t))
			user, _, err := iss.SignAPIAccessToken(ctx, tokens.APIAuthorization{ClientID: app, Subject: sub, Resource: api, Scopes: []string{"tasks.read"}, Lifetime: 10 * time.Minute})
			require.NoError(t, err)
			form := func() url.Values {
				n := time.Now()
				wag := key.sign(t, "oauth-wag+jwt", map[string]any{"iss": issuer, "sub": d.Actor.Subject, "aud": r.issuer, "client_id": app, "jti": uuid.NewString(), "iat": n.Unix(), "exp": n.Add(time.Minute).Unix()}, nil)
				return url.Values{
					"grant_type": {oauth2.GrantTypeTokenExchange}, "subject_token": {user}, "subject_token_type": {oauth2.TokenTypeAccess},
					"resource": {api}, "scope": {"tasks.read"}, "actor_token": {wag}, "actor_token_type": {oauth2.TokenTypeJWT},
				}
			}
			code, body := replicaPost(t, r.replicas[0], r.issuer, "/token", app, "app-secret", form())
			require.Equal(t, http.StatusOK, code, body)
			delegated := body["access_token"].(string)
			code, intro := replicaPost(t, r.replicas[1], r.issuer, "/token/introspect", rs, "rs-secret", url.Values{"token": {delegated}})
			require.Equal(t, http.StatusOK, code)
			require.Equal(t, true, intro["active"])
			require.Equal(t, map[string]any{"iss": issuer, "sub": d.Actor.Subject}, intro["act"])

			require.NoError(t, r.storage.DeleteDelegation(ctx, d.ID))
			code, body = replicaPost(t, r.replicas[1], r.issuer, "/token", app, "app-secret", form())
			require.Equal(t, http.StatusBadRequest, code, body)
			code, intro = replicaPost(t, r.replicas[0], r.issuer, "/token/introspect", rs, "rs-secret", url.Values{"token": {delegated}})
			require.Equal(t, http.StatusOK, code)
			require.Equal(t, false, intro["active"], "cancellation applies on every replica")
		})
	}
}
