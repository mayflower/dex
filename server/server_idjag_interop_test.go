package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	xoauth2 "golang.org/x/oauth2"

	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/grants"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/storage"
)

// postBasic posts a form to an HTTP endpoint with client secret basic.
func postBasic(t *testing.T, endpoint, clientID, secret string, form url.Values) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, secret)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	return resp.StatusCode, body
}

// TestInteropIDJAGEndToEnd runs both roles of draft-06 over real HTTP
// between two Dex servers. The enterprise IdP Dex signs a user in (x/oauth2,
// PKCE) and issues an ID-JAG for its client's registration at the resource
// AS, which has a different client ID. The resource AS Dex trusts the IdP
// through its jwks_uri and redeems the ID-JAG. The same user signing in at
// the resource AS through its OIDC connector to the IdP gets the same
// subject the ID-JAG resolved to: SSO and ID-JAG name one user.
func TestInteropIDJAGEndToEnd(t *testing.T) {
	logClientVersions(t)
	ctx := t.Context()

	idpKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	idpSigner, err := signer.NewMockSigner(idpKey)
	require.NoError(t, err)
	idpHTTP, idp := newTestServer(t, func(c *Config) {
		c.Now, c.Signer = time.Now, idpSigner
		c.IDJAG = &grants.IDJAGConfig{}
	})
	t.Cleanup(idpHTTP.Close)

	rasHTTP, ras := newTestServerWith(t, nil, func(c *Config) {
		c.Now = time.Now
		connConfig, err := json.Marshal(map[string]any{
			"issuer": idpHTTP.URL, "clientID": "ras-login", "clientSecret": "ras-login-secret",
			"redirectURI": c.Issuer + "/callback",
		})
		require.NoError(t, err)
		require.NoError(t, c.Storage.CreateConnector(ctx, storage.Connector{ID: "idp", Type: "oidc", Name: "Enterprise IdP", ResourceVersion: "1", Config: connConfig}))
		c.AllowedGrantTypes = []string{oauth2.GrantTypeAuthorizationCode, oauth2.GrantTypeRefreshToken, oauth2.GrantTypeJWTBearer}
		c.AssertionTrust = &assertion.Config{Issuers: []assertion.TrustedIssuer{{
			Issuer: idpHTTP.URL, Profiles: []assertion.Profile{assertion.ProfileIDJAG},
			PrincipalKinds: []assertion.PrincipalKind{assertion.KindHuman}, Algorithms: []string{"RS256"},
			JWKSURI: idpHTTP.URL + "/keys",
			// The claim the OIDC connector uses as its user ID.
			Binding: &assertion.IdentityBinding{Mode: assertion.BindingConnector, ConnectorID: "idp", SubjectClaim: "sub"},
		}}}
		for _, cl := range []storage.Client{
			{ID: "agent-at-ras", Secret: "agent-ras-secret"},
			{ID: "ras-web", Secret: "ras-web-secret", RedirectURIs: []string{interopRedirect}},
			{ID: "orders-rs", Secret: "rs-secret", Authorization: &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{ordersAPI}}}},
		} {
			require.NoError(t, c.Storage.CreateClient(ctx, cl))
		}
		require.NoError(t, c.Storage.CreateResource(ctx, storage.Resource{ID: ordersAPI, Scopes: []string{"orders.read", "orders.write"}, Grants: []storage.ResourceGrant{{
			ClientID: "agent-at-ras", GrantTypes: []string{storage.JWTBearerGrantType}, Scopes: []string{"orders.read"},
			IDJAG: []storage.IDJAGSource{{Issuer: idpHTTP.URL, Scopes: []string{"orders.read"}}},
		}}}))
	})
	t.Cleanup(rasHTTP.Close)

	// The IdP's clients: the agent (with an ID-JAG policy naming its client
	// ID at the resource AS) and the resource AS's own login client.
	for _, cl := range []storage.Client{
		{ID: "agent", Secret: "agent-secret", RedirectURIs: []string{interopRedirect}, Authorization: &storage.ClientAuthorization{IDJAG: &storage.IDJAGPolicy{Targets: []storage.IDJAGTarget{{
			Audience: rasHTTP.URL, ClientID: "agent-at-ras", Resources: []string{ordersAPI}, Scopes: []string{"orders.read"},
		}}}}},
		{ID: "ras-login", Secret: "ras-login-secret", RedirectURIs: []string{rasHTTP.URL + "/callback"}},
	} {
		require.NoError(t, idp.storage.CreateClient(ctx, cl))
	}

	login := func(issuer, clientID, secret, connectorID string) string {
		t.Helper()
		jar, err := cookiejar.New(nil)
		require.NoError(t, err)
		c := browser(http.DefaultTransport)
		c.Jar = jar
		octx := oidc.ClientContext(ctx, http.DefaultClient)
		provider, err := oidc.NewProvider(octx, issuer)
		require.NoError(t, err)
		conf := &xoauth2.Config{ClientID: clientID, ClientSecret: secret, Endpoint: provider.Endpoint(), RedirectURL: interopRedirect, Scopes: []string{"openid", "email"}}
		verifier := xoauth2.GenerateVerifier()
		params := authorize(t, c, conf.AuthCodeURL(uuid.NewString(), xoauth2.S256ChallengeOption(verifier), xoauth2.SetAuthURLParam("connector_id", connectorID)))
		tok, err := conf.Exchange(octx, params.Get("code"), xoauth2.VerifierOption(verifier))
		require.NoError(t, err)
		raw, _ := tok.Extra("id_token").(string)
		idToken, err := provider.Verifier(&oidc.Config{ClientID: clientID}).Verify(octx, raw)
		require.NoError(t, err)
		return raw + " " + idToken.Subject
	}

	// 1. SSO at the resource AS through its OIDC connector to the IdP.
	ssoSubject := strings.Fields(login(rasHTTP.URL, "ras-web", "ras-web-secret", "idp"))[1]

	// 2. The agent signs the user in at the IdP and obtains an ID-JAG.
	idToken := strings.Fields(login(idpHTTP.URL, "agent", "agent-secret", "mock"))[0]
	code, body := postBasic(t, idpHTTP.URL+"/token", "agent", "agent-secret", url.Values{
		"grant_type": {oauth2.GrantTypeTokenExchange}, "requested_token_type": {oauth2.TokenTypeIDJAG},
		"subject_token": {idToken}, "subject_token_type": {oauth2.TokenTypeID}, "connector_id": {"mock"},
		"audience": {rasHTTP.URL}, "resource": {ordersAPI}, "scope": {"orders.read"},
	})
	require.Equal(t, http.StatusOK, code, body)
	jag := body["access_token"].(string)

	// 3. The agent redeems it at the resource AS under its registration there.
	code, body = postBasic(t, rasHTTP.URL+"/token", "agent-at-ras", "agent-ras-secret", url.Values{
		"grant_type": {oauth2.GrantTypeJWTBearer}, "assertion": {jag},
	})
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "orders.read", body["scope"])
	at := body["access_token"].(string)

	code, intro := postBasic(t, rasHTTP.URL+"/token/introspect", "orders-rs", "rs-secret", url.Values{"token": {at}})
	require.Equal(t, http.StatusOK, code, intro)
	require.Equal(t, true, intro["active"])
	require.Equal(t, ssoSubject, intro["sub"], "SSO and the ID-JAG resolve to the same user")
	require.Equal(t, "agent-at-ras", intro["client_id"])
	require.Equal(t, ordersAPI, intro["aud"])

	// The IdP's ID-JAG is for agent-at-ras: another client cannot use it,
	// and the IdP's own client ID is unknown here.
	code, body = postBasic(t, rasHTTP.URL+"/token", "ras-web", "ras-web-secret", url.Values{"grant_type": {oauth2.GrantTypeJWTBearer}, "assertion": {jag}})
	require.Equal(t, http.StatusBadRequest, code, body)
	require.Equal(t, "invalid_grant", body["error"])
	_ = ras
}

// TestInteropIDJAGAcceptanceAcrossReplicas: one ID-JAG redeemed on both
// replicas (reuse within its lifetime is the configured policy, the same on
// every replica), the token of one introspected on the other with the same
// subject and resource, and a control written through the shared storage
// refusing a fresh ID-JAG on the other replica.
func TestInteropIDJAGAcceptanceAcrossReplicas(t *testing.T) {
	logClientVersions(t)
	keys := newEnterpriseKeys(t)
	for name, open := range replicaBackends(t) {
		t.Run(name, func(t *testing.T) {
			suffix := uuid.NewString()[:8]
			issuer := "https://idp-" + suffix + ".example.com"
			api := "https://orders-" + suffix + ".example.com/api"
			agent, rs := "agent-"+suffix, "rs-"+suffix
			r := newReplicaPair(t, open, func(c *Config) {
				c.AssertionTrust = &assertion.Config{Issuers: []assertion.TrustedIssuer{{
					Issuer: issuer, Profiles: []assertion.Profile{assertion.ProfileIDJAG},
					PrincipalKinds: []assertion.PrincipalKind{assertion.KindHuman}, Algorithms: []string{"RS256"}, JWKS: keys.jwks(t),
				}}}
			})
			ctx := t.Context()
			t.Cleanup(func() {
				_ = r.storage.DeleteClient(context.Background(), agent)
				_ = r.storage.DeleteClient(context.Background(), rs)
				_ = r.storage.DeleteResource(context.Background(), api)
			})
			require.NoError(t, r.storage.CreateClient(ctx, storage.Client{ID: agent, Secret: "agent-secret"}))
			require.NoError(t, r.storage.CreateClient(ctx, storage.Client{ID: rs, Secret: "rs-secret", Authorization: &storage.ClientAuthorization{Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{api}}}}))
			require.NoError(t, r.storage.CreateResource(ctx, storage.Resource{ID: api, Scopes: []string{"orders.read"}, Grants: []storage.ResourceGrant{{
				ClientID: agent, GrantTypes: []string{storage.JWTBearerGrantType}, Scopes: []string{"orders.read"},
				IDJAG: []storage.IDJAGSource{{Issuer: issuer, Scopes: []string{"orders.read"}}},
			}}}))
			mint := func(sub string) string {
				now := time.Now()
				return keys.sign(t, "RS256", "oauth-id-jag+jwt", map[string]any{
					"iss": issuer, "sub": sub, "aud": r.issuer, "client_id": agent, "jti": uuid.NewString(),
					"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "resource": api, "scope": "orders.read",
				})
			}
			form := func(raw string) url.Values {
				return url.Values{"grant_type": {oauth2.GrantTypeJWTBearer}, "assertion": {raw}}
			}

			raw := mint("user-1")
			tokens := make([]string, 0, len(r.replicas))
			for _, replica := range r.replicas {
				code, body := replicaPost(t, replica, r.issuer, "/token", agent, "agent-secret", form(raw))
				require.Equal(t, http.StatusOK, code, body)
				tokens = append(tokens, body["access_token"].(string))
			}
			want := federatedSubject(t, issuer, "", "user-1")
			code, intro := replicaPost(t, r.replicas[0], r.issuer, "/token/introspect", rs, "rs-secret", url.Values{"token": {tokens[1]}})
			require.Equal(t, http.StatusOK, code, intro)
			require.Equal(t, true, intro["active"])
			require.Equal(t, want, intro["sub"])
			require.Equal(t, api, intro["aud"])
			claims, err := r.validator.Validate(ctx, tokens[0], api)
			require.NoError(t, err)
			require.Equal(t, want, claims.Subject, "JWT validation and introspection agree")

			lc := &lifecycle.Checker{Storage: r.storage}
			_, err = lc.Apply(ctx, storage.AuthorizationTarget{Scope: storage.ControlIssuer, Issuer: issuer}, lifecycle.Disable, "")
			require.NoError(t, err)
			code, body := replicaPost(t, r.replicas[1], r.issuer, "/token", agent, "agent-secret", form(mint("user-2")))
			require.Equal(t, http.StatusBadRequest, code, body)
			require.Equal(t, "invalid_grant", body["error"])
			code, intro = replicaPost(t, r.replicas[1], r.issuer, "/token/introspect", rs, "rs-secret", url.Values{"token": {tokens[0]}})
			require.Equal(t, http.StatusOK, code)
			require.Equal(t, false, intro["active"], "the issuer partition retires issued tokens on every replica")
		})
	}
}
