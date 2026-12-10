package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/dpop"
	"github.com/dexidp/dex/server/grants"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// dpopAPI is a resource that admits only DPoP-bound tokens; its ID-JAG
// source lets a bound ID-JAG stand in for client authentication.
const dpopAPI = "https://dpop.example.com/api"

func withDPoPResource(t *testing.T) func(*Config) {
	return func(c *Config) {
		r := storage.Resource{ID: dpopAPI, Scopes: []string{"dpop.read"}, RequireDPoP: true, Grants: []storage.ResourceGrant{{
			ClientID: "agent", GrantTypes: []string{storage.JWTBearerGrantType}, Scopes: []string{"dpop.read"},
			IDJAG: []storage.IDJAGSource{{Issuer: enterpriseIdP, Scopes: []string{"dpop.read"}, BindingAuthenticatesClient: true}},
		}, {
			// A client whose explicit policy allows only private_key_jwt.
			ClientID: "jwt-agent", GrantTypes: []string{storage.JWTBearerGrantType}, Scopes: []string{"dpop.read"},
			IDJAG: []storage.IDJAGSource{{Issuer: enterpriseIdP, Scopes: []string{"dpop.read"}, BindingAuthenticatesClient: true}},
		}}}
		require.NoError(t, r.Validate())
		require.NoError(t, c.Storage.CreateResource(t.Context(), r))
	}
}

// redeemWith posts an assertion grant with client_secret_basic (a secret),
// a client_id alone (no secret) or no client identification at all.
func (e *idJAGAcceptEnv) redeemWith(grantType, clientID, secret, raw string, proofs ...string) tokenResult {
	e.Helper()
	return postTokenTo(e.T, e.server, e.url, url.Values{"grant_type": {grantType}, "assertion": {raw}}, clientID, secret, proofs...)
}

// TestIDJAGDPoPRedemption: a DPoP-bound ID-JAG is redeemed only through the
// JWT-DPoP grant with a proof of its key, never as a bearer grant, and the
// access token is bound to the same key.
func TestIDJAGDPoPRedemption(t *testing.T) {
	e := newIDJAGAcceptEnv(t, withDPoPResource(t))
	key, thief := newDPoPKey(t), newDPoPKey(t)
	tokenURL := e.url + "/token"
	proof := func(k *dpopKey) string { return k.proof(t, http.MethodPost, tokenURL, nil) }
	bound := func(mutate func(map[string]any)) string {
		return e.signed(e.jag(func(c map[string]any) {
			c["cnf"] = map[string]any{"jkt": key.jkt}
			if mutate != nil {
				mutate(c)
			}
		}))
	}
	jwtDPoP, jwtBearer := oauth2.GrantTypeJWTDPoP, oauth2.GrantTypeJWTBearer
	jag := bound(nil)

	// Authenticated client, proof of the bound key.
	r := e.redeemWith(jwtDPoP, "agent", "agent-secret", jag, proof(key))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, "DPoP", r.str("token_type"))
	require.Equal(t, key.jkt, cnfJKT(t, r.str("access_token")))
	intro := e.introspect(r.str("access_token"))
	require.Equal(t, true, intro["active"])
	require.Equal(t, map[string]any{"jkt": key.jkt}, intro["cnf"])

	// Reuse within the lifetime (the profile's policy) with a fresh proof.
	p := proof(key)
	r = e.redeemWith(jwtDPoP, "agent", "agent-secret", jag, p)
	require.Equal(t, http.StatusOK, r.status, r.body)
	// The proof itself is single use.
	requireError(t, e.redeemWith(jwtDPoP, "agent", "agent-secret", jag, p), http.StatusBadRequest, dpop.ErrInvalidProof)

	for name, tc := range map[string]struct {
		grantType, clientID, secret, raw string
		proofs                           []string
		status                           int
		code                             string
	}{
		"no proof":                                 {jwtDPoP, "agent", "agent-secret", jag, nil, 400, dpop.ErrInvalidProof},
		"proof of another key":                     {jwtDPoP, "agent", "agent-secret", jag, []string{proof(thief)}, 400, "invalid_grant"},
		"proof for another URL":                    {jwtDPoP, "agent", "agent-secret", jag, []string{key.proof(t, http.MethodPost, e.url+"/userinfo", nil)}, 400, dpop.ErrInvalidProof},
		"bound ID-JAG as bearer grant":             {jwtBearer, "agent", "agent-secret", jag, nil, 400, "invalid_grant"},
		"bound ID-JAG as bearer, proof":            {jwtBearer, "agent", "agent-secret", jag, []string{proof(key)}, 400, "invalid_grant"},
		"unbound ID-JAG":                           {jwtDPoP, "agent", "agent-secret", e.signed(e.jag(nil)), []string{proof(key)}, 400, "invalid_grant"},
		"unbound ID-JAG, no client authentication": {jwtDPoP, "", "", e.signed(e.jag(nil)), []string{proof(key)}, 401, "invalid_client"},
		"cnf with another member":                  {jwtDPoP, "agent", "agent-secret", bound(func(c map[string]any) { c["cnf"] = map[string]any{"jkt": key.jkt, "x5t#S256": "abc"} }), []string{proof(key)}, 400, "invalid_grant"},
		"cnf with a jwk":                           {jwtDPoP, "agent", "agent-secret", bound(func(c map[string]any) { c["cnf"] = map[string]any{"jwk": map[string]any{"kty": "EC"}} }), []string{proof(key)}, 400, "invalid_grant"},
		"malformed jkt":                            {jwtDPoP, "agent", "agent-secret", bound(func(c map[string]any) { c["cnf"] = map[string]any{"jkt": "short"} }), []string{proof(key)}, 400, "invalid_grant"},
		"cnf not an object":                        {jwtDPoP, "agent", "agent-secret", bound(func(c map[string]any) { c["cnf"] = key.jkt }), []string{proof(key)}, 400, "invalid_grant"},
		"another client":                           {jwtDPoP, "other", "other-secret", jag, []string{proof(key)}, 400, "invalid_grant"},
		// The orders API's source does not accept the binding in place of
		// client authentication.
		"no client authentication, source without policy": {jwtDPoP, "", "", jag, []string{proof(key)}, 401, "invalid_client"},
		"no client authentication, unknown client":        {jwtDPoP, "", "", bound(func(c map[string]any) { c["client_id"] = "ghost" }), []string{proof(key)}, 401, "invalid_client"},
		"no client authentication, other client_id":       {jwtDPoP, "other", "", bound(func(c map[string]any) { c["resource"] = dpopAPI; c["scope"] = "dpop.read" }), []string{proof(key)}, 400, "invalid_grant"},
		"no client authentication, client with an authentication policy": {jwtDPoP, "", "", bound(func(c map[string]any) {
			c["client_id"] = "jwt-agent"
			c["resource"] = dpopAPI
			c["scope"] = "dpop.read"
		}), []string{proof(key)}, 401, "invalid_client"},
		"wrong secret": {jwtDPoP, "agent", "wrong", jag, []string{proof(key)}, 401, "invalid_client"},
	} {
		t.Run(name, func(t *testing.T) {
			requireError(t, e.redeemWith(tc.grantType, tc.clientID, tc.secret, tc.raw, tc.proofs...), tc.status, tc.code)
		})
	}

	// Without client authentication where the resource's source accepts the
	// binding in its place, with and without the client_id parameter.
	forDPoPAPI := bound(func(c map[string]any) { c["resource"] = dpopAPI; c["scope"] = "dpop.read" })
	for _, clientID := range []string{"", "agent"} {
		r = e.redeemWith(jwtDPoP, clientID, "", forDPoPAPI, proof(key))
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, key.jkt, cnfJKT(t, r.str("access_token")))
		require.Equal(t, "dpop.read", r.str("scope"))
	}

	// An unbound ID-JAG with a proof yields a bound access token
	// (draft-06 §9.11.1.2.3).
	r = e.redeemWith(jwtBearer, "agent", "agent-secret", e.signed(e.jag(nil)), proof(key))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, "DPoP", r.str("token_type"))
	require.Equal(t, key.jkt, cnfJKT(t, r.str("access_token")))

	// A resource that admits only bound tokens refuses a bearer redemption
	// and accepts one with a proof.
	unboundForDPoPAPI := e.signed(e.jag(func(c map[string]any) { c["resource"] = dpopAPI; c["scope"] = "dpop.read" }))
	r = e.redeemWith(jwtBearer, "agent", "agent-secret", unboundForDPoPAPI)
	requireError(t, r, http.StatusBadRequest, "invalid_grant")
	require.Equal(t, "Sender-constrained tokens required for this resource server", r.str("error_description"))
	r = e.redeemWith(jwtBearer, "agent", "agent-secret", unboundForDPoPAPI, proof(thief))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, thief.jkt, cnfJKT(t, r.str("access_token")))

	// private_key_jwt with one key, DPoP with another.
	form := url.Values{"grant_type": {jwtDPoP}, "assertion": {bound(func(c map[string]any) { c["client_id"] = "jwt-agent"; c["scope"] = "orders.read" })}}
	for k, v := range assertionParams(e.client.assertion(t, e.url)) {
		form[k] = v
	}
	r = postTokenTo(t, e.server, e.url, form, "", "", proof(key))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, key.jkt, cnfJKT(t, r.str("access_token")))
}

// TestIDJAGDPoPSingleUseAndNonce: with single use configured for the
// issuer, a refused proof, a nonce challenge or a key mismatch consumes
// nothing; the first complete redemption consumes the ID-JAG.
func TestIDJAGDPoPSingleUseAndNonce(t *testing.T) {
	e := newIDJAGAcceptEnv(t, func(c *Config) {
		c.DPoP.RequireNonce = true
		c.AssertionTrust.Issuers[0].SingleUse = true
	})
	key, thief := newDPoPKey(t), newDPoPKey(t)
	tokenURL := e.url + "/token"
	jag := e.signed(e.jag(func(c map[string]any) { c["cnf"] = map[string]any{"jkt": key.jkt} }))
	redeem := func(proofs ...string) tokenResult {
		return e.redeemWith(oauth2.GrantTypeJWTDPoP, "agent", "agent-secret", jag, proofs...)
	}

	r := redeem(key.proof(t, http.MethodPost, tokenURL, nil))
	requireError(t, r, http.StatusBadRequest, dpop.ErrUseNonce)
	nonce := r.header.Get(dpop.NonceHeader)
	require.NotEmpty(t, nonce)
	withNonce := func(k *dpopKey) string {
		return k.proof(t, http.MethodPost, tokenURL, func(c map[string]any) { c["nonce"] = nonce })
	}
	requireError(t, redeem(key.proof(t, http.MethodGet, tokenURL, func(c map[string]any) { c["nonce"] = nonce })), http.StatusBadRequest, dpop.ErrInvalidProof)
	requireError(t, redeem(withNonce(thief)), http.StatusBadRequest, "invalid_grant")

	r = redeem(withNonce(key))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.NotEmpty(t, r.header.Get(dpop.NonceHeader))
	requireError(t, redeem(withNonce(key)), http.StatusBadRequest, "invalid_grant")
}

// TestIDJAGDPoPIssuance: an ID-JAG requested with a proof is bound to its
// key, only for targets that accept bound ID-JAGs; a bound subject token
// yields only an ID-JAG bound to the same key.
func TestIDJAGDPoPIssuance(t *testing.T) {
	e := newIDJAGPolicyEnvSessions(t, true, func(c *Config) {
		cl := storage.Client{ID: "dpop-agent", Secret: "dpop-secret", Authorization: &storage.ClientAuthorization{IDJAG: &storage.IDJAGPolicy{
			RefreshTokenSubjects: true,
			Targets: []storage.IDJAGTarget{
				{Audience: chatAS, Resources: []string{chatAPI}, Scopes: []string{"chat.read"}, DPoP: true},
				{Audience: calendarAS, Scopes: []string{"cal.read"}},
			},
		}}}
		require.NoError(t, cl.Authorization.Validate())
		require.NoError(t, c.Storage.CreateClient(t.Context(), cl))
	})
	key, thief := newDPoPKey(t), newDPoPKey(t)
	tokenURL := e.url + "/token"
	proof := func(k *dpopKey) string { return k.proof(t, http.MethodPost, tokenURL, nil) }
	chat := func(subject, subjectType string) url.Values {
		return idJAGForm("dpop-agent", "dpop-secret", subject, subjectType, chatAS, []string{chatAPI}, "chat.read")
	}
	post := func(form url.Values, proofs ...string) tokenResult {
		return postTokenTo(t, e.server, e.url, form, "", "", proofs...)
	}

	r := post(chat(e.idToken("dpop-agent"), oauth2.TokenTypeID), proof(key))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, "N_A", r.str("token_type"))
	require.Equal(t, oauth2.TokenTypeIDJAG, r.str("issued_token_type"))
	require.Equal(t, key.jkt, cnfJKT(t, r.str("access_token")))

	// Without a proof the ID-JAG is unbound.
	r = post(chat(e.idToken("dpop-agent"), oauth2.TokenTypeID))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.NotContains(t, unverifiedClaims(t, r.str("access_token")), "cnf")

	boundRefresh := func() string {
		return e.refreshToken("dpop-agent", func(rt *storage.RefreshToken) { rt.DPoPJKT = key.jkt })
	}
	boundID := func() string {
		tok, _, err := e.server.issuer.SignIDToken(t.Context(), tokens.Authorization{
			Client: storage.Client{ID: "dpop-agent"}, Claims: storage.Claims{UserID: mockUserID, Email: "kilgore@kilgore.trout", EmailVerified: true},
			Scopes: []string{"openid", "email"}, ConnectorID: "mock", DPoPJKT: key.jkt,
		}, "", "")
		require.NoError(t, err)
		return tok
	}
	for _, subject := range []url.Values{chat(boundRefresh(), oauth2.TokenTypeRefresh), chat(boundID(), oauth2.TokenTypeID)} {
		r = post(subject, proof(key))
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, key.jkt, cnfJKT(t, r.str("access_token")))
	}

	for name, tc := range map[string]struct {
		form   url.Values
		proofs []string
		code   string
	}{
		"target without DPoP":                           {idJAGForm("dpop-agent", "dpop-secret", e.idToken("dpop-agent"), oauth2.TokenTypeID, calendarAS, nil, "cal.read"), []string{proof(key)}, "invalid_request"},
		"client without DPoP targets":                   {idJAGForm("agent", "agent-secret", e.idToken("agent"), oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read"), []string{proof(key)}, "invalid_request"},
		"invalid proof":                                 {chat(e.idToken("dpop-agent"), oauth2.TokenTypeID), []string{key.proof(t, http.MethodGet, tokenURL, nil)}, dpop.ErrInvalidProof},
		"bound refresh token without a proof":           {chat(boundRefresh(), oauth2.TokenTypeRefresh), nil, dpop.ErrInvalidProof},
		"bound refresh token, another key":              {chat(boundRefresh(), oauth2.TokenTypeRefresh), []string{proof(thief)}, "invalid_request"},
		"bound ID token, another key":                   {chat(boundID(), oauth2.TokenTypeID), []string{proof(thief)}, "invalid_request"},
		"bound refresh token for a target without DPoP": {idJAGForm("dpop-agent", "dpop-secret", boundRefresh(), oauth2.TokenTypeRefresh, calendarAS, nil, "cal.read"), []string{proof(key)}, "invalid_request"},
	} {
		t.Run(name, func(t *testing.T) {
			requireError(t, post(tc.form, tc.proofs...), http.StatusBadRequest, tc.code)
		})
	}
}

// TestIDJAGDPoPDiscovery: the JWT-DPoP grant is advertised and served only
// with DPoP and ID-JAG acceptance enabled.
func TestIDJAGDPoPDiscovery(t *testing.T) {
	grantTypes := func(s *Server, base string) []any {
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, base+"/.well-known/openid-configuration", nil))
		require.Equal(t, http.StatusOK, rr.Code)
		var d map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &d))
		return d["grant_types_supported"].([]any)
	}
	e := newIDJAGAcceptEnv(t)
	require.Contains(t, grantTypes(e.server, e.url), oauth2.GrantTypeJWTDPoP)

	off := newIDJAGAcceptEnv(t, func(c *Config) { c.DPoP.Disabled = true })
	require.NotContains(t, grantTypes(off.server, off.url), oauth2.GrantTypeJWTDPoP)
	require.Contains(t, grantTypes(off.server, off.url), oauth2.GrantTypeJWTBearer)
	requireError(t, off.redeemWith(oauth2.GrantTypeJWTDPoP, "agent", "agent-secret", "x.y.z"), http.StatusBadRequest, "unsupported_grant_type")
	// A proof the server does not verify is refused, never dropped.
	offProof := newDPoPKey(t).proof(t, http.MethodPost, off.url+"/token", nil)
	requireError(t, off.redeemWith(oauth2.GrantTypeJWTBearer, "agent", "agent-secret", off.signed(off.jag(nil)), offProof), http.StatusBadRequest, "invalid_request")
	r := off.redeemWith(oauth2.GrantTypeJWTBearer, "agent", "agent-secret", off.signed(off.jag(nil)))
	require.Equal(t, http.StatusOK, r.status, r.body)

	issuer := newIDJAGPolicyEnvSessions(t, true, func(c *Config) { c.DPoP.Disabled = true })
	form := idJAGForm("agent", "agent-secret", issuer.idToken("agent"), oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read")
	requireError(t, postTokenTo(t, issuer.server, issuer.url, form, "", "", newDPoPKey(t).proof(t, http.MethodPost, issuer.url+"/token", nil)), http.StatusBadRequest, "invalid_request")
	r = postTokenTo(t, issuer.server, issuer.url, form, "", "")
	require.Equal(t, http.StatusOK, r.status, r.body)

	httpServer, plain := newTestServer(t, nil)
	defer httpServer.Close()
	require.NotContains(t, grantTypes(plain, httpServer.URL), oauth2.GrantTypeJWTDPoP)
}

// TestAuditIDJAGDPoP: a redemption without client authentication records
// the client as identified, not authenticated, with the proof's key.
func TestAuditIDJAGDPoP(t *testing.T) {
	log := &auditLog{}
	e := newIDJAGAcceptEnv(t, withDPoPResource(t), auditConfig(log, nil))
	key := newDPoPKey(t)
	jag := e.signed(e.jag(func(c map[string]any) {
		c["cnf"] = map[string]any{"jkt": key.jkt}
		c["resource"], c["scope"] = dpopAPI, "dpop.read"
	}))
	// A thief's key identifies no client; a refused proof names the client
	// the request claimed, as unverified.
	requireError(t, e.redeemWith(oauth2.GrantTypeJWTDPoP, "", "", jag, newDPoPKey(t).proof(t, http.MethodPost, e.url+"/token", nil)), http.StatusBadRequest, "invalid_grant")
	requireError(t, e.redeemWith(oauth2.GrantTypeJWTDPoP, "agent", "agent-secret", jag, key.proof(t, http.MethodGet, e.url+"/token", nil)), http.StatusBadRequest, dpop.ErrInvalidProof)
	r := e.redeemWith(oauth2.GrantTypeJWTDPoP, "", "", jag, key.proof(t, http.MethodPost, e.url+"/token", nil))
	require.Equal(t, http.StatusOK, r.status, r.body)

	events := log.only(t, "token")
	require.Len(t, events, 3)
	require.Equal(t, "failure", events[0]["outcome"])
	require.NotContains(t, events[0], "client", "an unproven ID-JAG identifies no client")
	require.Equal(t, "failure", events[1]["outcome"])
	require.Equal(t, "agent", events[1]["attempted_client_id"])
	require.NotContains(t, events[1], "client")
	events = events[2:]
	require.Equal(t, "success", events[0]["outcome"])
	require.Equal(t, key.jkt, events[0]["dpop_jkt"])
	client := events[0]["client"].(map[string]any)
	require.Equal(t, "agent", client["id"])
	require.Equal(t, false, client["authenticated"])
	require.Equal(t, "dpop_bound_assertion", client["auth_method"])
	require.NotContains(t, log.raw(), jag)
}

// TestInteropIDJAGDPoPEndToEnd runs both roles over real HTTP between two
// Dex servers: the IdP issues an ID-JAG bound to the agent's DPoP key, the
// resource AS redeems it through the JWT-DPoP grant without separate client
// authentication, and a resource server accepts the access token only with
// a proof of the same key. A thief holding the ID-JAG gets nothing.
func TestInteropIDJAGDPoPEndToEnd(t *testing.T) {
	ctx := t.Context()
	idpHTTP, idp := newTestServer(t, func(c *Config) {
		c.Now = time.Now
		c.IDJAG = &grants.IDJAGConfig{}
	})
	t.Cleanup(idpHTTP.Close)

	rasHTTP, _ := newTestServer(t, func(c *Config) {
		c.Now = time.Now
		c.AssertionTrust = &assertion.Config{Issuers: []assertion.TrustedIssuer{{
			Issuer: idpHTTP.URL, Profiles: []assertion.Profile{assertion.ProfileIDJAG},
			PrincipalKinds: []assertion.PrincipalKind{assertion.KindHuman}, Algorithms: []string{"RS256"},
			JWKSURI: idpHTTP.URL + "/keys",
		}}}
		require.NoError(t, c.Storage.CreateClient(ctx, storage.Client{ID: "agent-at-ras", Secret: "agent-ras-secret"}))
		require.NoError(t, c.Storage.CreateResource(ctx, storage.Resource{ID: ordersAPI, Scopes: []string{"orders.read"}, RequireDPoP: true, Grants: []storage.ResourceGrant{{
			ClientID: "agent-at-ras", GrantTypes: []string{storage.JWTBearerGrantType}, Scopes: []string{"orders.read"},
			IDJAG: []storage.IDJAGSource{{Issuer: idpHTTP.URL, Scopes: []string{"orders.read"}, BindingAuthenticatesClient: true}},
		}}}))
	})
	t.Cleanup(rasHTTP.Close)

	require.NoError(t, idp.storage.CreateClient(ctx, storage.Client{ID: "agent", Secret: "agent-secret", Authorization: &storage.ClientAuthorization{IDJAG: &storage.IDJAGPolicy{Targets: []storage.IDJAGTarget{{
		Audience: rasHTTP.URL, ClientID: "agent-at-ras", Resources: []string{ordersAPI}, Scopes: []string{"orders.read"}, DPoP: true,
	}}}}}))

	key, thief := newDPoPKey(t), newDPoPKey(t)
	issue := func(proofs ...string) tokenResult {
		return dpopPostToken(t, http.DefaultClient, idpHTTP.URL, url.Values{
			"grant_type": {oauth2.GrantTypeTokenExchange}, "requested_token_type": {oauth2.TokenTypeIDJAG},
			"subject_token": {signSubjectToken(t, idp, "agent", "mock", true, "openid", "email")}, "subject_token_type": {oauth2.TokenTypeID},
			"connector_id": {"mock"}, "audience": {rasHTTP.URL}, "resource": {ordersAPI}, "scope": {"orders.read"},
		}, "agent", "agent-secret", proofs...)
	}
	redeem := func(grantType, clientID, secret, jag string, proofs ...string) tokenResult {
		return dpopPostToken(t, http.DefaultClient, rasHTTP.URL, url.Values{"grant_type": {grantType}, "assertion": {jag}}, clientID, secret, proofs...)
	}
	rasProof := func(k *dpopKey) string { return k.proof(t, http.MethodPost, rasHTTP.URL+"/token", nil) }

	// 1. The IdP binds the ID-JAG to the key of the proof sent to it.
	r := issue(key.proof(t, http.MethodPost, idpHTTP.URL+"/token", nil))
	require.Equal(t, http.StatusOK, r.status, r.body)
	jag := r.str("access_token")
	require.Equal(t, key.jkt, cnfJKT(t, jag))

	// 2. A thief with the ID-JAG gets nothing, as bearer or with its key.
	requireError(t, redeem(oauth2.GrantTypeJWTDPoP, "", "", jag, rasProof(thief)), http.StatusBadRequest, "invalid_grant")
	requireError(t, redeem(oauth2.GrantTypeJWTBearer, "agent-at-ras", "agent-ras-secret", jag), http.StatusBadRequest, "invalid_grant")
	requireError(t, redeem(oauth2.GrantTypeJWTDPoP, "", "", jag), http.StatusBadRequest, dpop.ErrInvalidProof)

	// 3. The key holder redeems it without separate client authentication.
	r = redeem(oauth2.GrantTypeJWTDPoP, "", "", jag, rasProof(key))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, "DPoP", r.str("token_type"))
	at := r.str("access_token")
	require.Equal(t, key.jkt, cnfJKT(t, at))

	// 4. The resource accepts the token only with a proof of the key.
	rs := referenceResource(t, &tokens.APIAccessTokenValidator{Issuer: rasHTTP.URL, Keys: oidc.NewRemoteKeySet(ctx, rasHTTP.URL+"/keys")}, ordersAPI)
	call := func(authorization string, proofs ...string) int {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rs.URL+"/orders", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", authorization)
		for _, p := range proofs {
			req.Header.Add(dpop.HeaderName, p)
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}
	require.Equal(t, http.StatusOK, call("DPoP "+at, key.accessProof(t, http.MethodGet, rs.URL+"/orders", at)))
	require.Equal(t, http.StatusUnauthorized, call("Bearer "+at))
	require.Equal(t, http.StatusUnauthorized, call("DPoP "+at, thief.accessProof(t, http.MethodGet, rs.URL+"/orders", at)))

	// 5. An unbound ID-JAG needs client authentication and, for this
	// resource, a proof.
	r = issue()
	require.Equal(t, http.StatusOK, r.status, r.body)
	unbound := r.str("access_token")
	require.Empty(t, cnfJKT(t, unbound))
	requireError(t, redeem(oauth2.GrantTypeJWTDPoP, "", "", unbound, rasProof(key)), http.StatusUnauthorized, "invalid_client")
	requireError(t, redeem(oauth2.GrantTypeJWTBearer, "agent-at-ras", "agent-ras-secret", unbound), http.StatusBadRequest, "invalid_grant")
	r = redeem(oauth2.GrantTypeJWTBearer, "agent-at-ras", "agent-ras-secret", unbound, rasProof(key))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, key.jkt, cnfJKT(t, r.str("access_token")))
}
