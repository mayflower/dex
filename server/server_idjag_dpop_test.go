package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/dpop"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// dpopAPI is a resource whose ID-JAG source lets a bound ID-JAG stand in
// for client authentication.
const dpopAPI = "https://dpop.example.com/api"

func withDPoPResource(t *testing.T) func(*Config) {
	return func(c *Config) {
		r := storage.Resource{ID: dpopAPI, Scopes: []string{"dpop.read"}, Grants: []storage.ResourceGrant{{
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
func (e *idJAGAcceptEnv) redeemWith(grantType, clientID, secret, raw string, proofs ...string) dpopResult {
	e.Helper()
	return postTokenTo(e.T, e.server, e.url, url.Values{"grant_type": {grantType}, "assertion": {raw}}, clientID, secret, proofs...)
}

// postTokenTo posts a token request: client_secret_basic with a secret, a
// client_id in the form without one, or no client identification at all.
func postTokenTo(t *testing.T, h http.Handler, issuer string, form url.Values, clientID, secret string, proofs ...string) dpopResult {
	t.Helper()
	f := url.Values{}
	for k, v := range form {
		f[k] = append([]string(nil), v...)
	}
	if secret == "" && clientID != "" {
		f.Set("client_id", clientID)
	}
	req := httptest.NewRequest(http.MethodPost, issuer+"/token", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if secret != "" {
		req.SetBasicAuth(clientID, secret)
	}
	for _, p := range proofs {
		req.Header.Add(dpop.HeaderName, p)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var body map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
	return dpopResult{status: rr.Code, body: body, header: rr.Header()}
}

// unverifiedClaims decodes a JWT's claims without checking it.
func unverifiedClaims(t *testing.T, raw string) map[string]any {
	t.Helper()
	jws, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256, jose.ES256})
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &claims))
	return claims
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
	requireDPoPError(t, e.redeemWith(jwtDPoP, "agent", "agent-secret", jag, p), http.StatusBadRequest, dpop.ErrInvalidProof)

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
			requireDPoPError(t, e.redeemWith(tc.grantType, tc.clientID, tc.secret, tc.raw, tc.proofs...), tc.status, tc.code)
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
	redeem := func(proofs ...string) dpopResult {
		return e.redeemWith(oauth2.GrantTypeJWTDPoP, "agent", "agent-secret", jag, proofs...)
	}

	r := redeem(key.proof(t, http.MethodPost, tokenURL, nil))
	requireDPoPError(t, r, http.StatusBadRequest, dpop.ErrUseNonce)
	nonce := r.header.Get(dpop.NonceHeader)
	require.NotEmpty(t, nonce)
	withNonce := func(k *dpopKey) string {
		return k.proof(t, http.MethodPost, tokenURL, func(c map[string]any) { c["nonce"] = nonce })
	}
	requireDPoPError(t, redeem(key.proof(t, http.MethodGet, tokenURL, func(c map[string]any) { c["nonce"] = nonce })), http.StatusBadRequest, dpop.ErrInvalidProof)
	requireDPoPError(t, redeem(withNonce(thief)), http.StatusBadRequest, "invalid_grant")

	r = redeem(withNonce(key))
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.NotEmpty(t, r.header.Get(dpop.NonceHeader))
	requireDPoPError(t, redeem(withNonce(key)), http.StatusBadRequest, "invalid_grant")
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
	post := func(form url.Values, proofs ...string) dpopResult {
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
			requireDPoPError(t, post(tc.form, tc.proofs...), http.StatusBadRequest, tc.code)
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
	requireDPoPError(t, off.redeemWith(oauth2.GrantTypeJWTDPoP, "agent", "agent-secret", "x.y.z"), http.StatusBadRequest, "unsupported_grant_type")
	// A proof the server does not verify is refused, never dropped.
	offProof := newDPoPKey(t).proof(t, http.MethodPost, off.url+"/token", nil)
	requireDPoPError(t, off.redeemWith(oauth2.GrantTypeJWTBearer, "agent", "agent-secret", off.signed(off.jag(nil)), offProof), http.StatusBadRequest, "invalid_request")
	r := off.redeemWith(oauth2.GrantTypeJWTBearer, "agent", "agent-secret", off.signed(off.jag(nil)))
	require.Equal(t, http.StatusOK, r.status, r.body)

	issuer := newIDJAGPolicyEnvSessions(t, true, func(c *Config) { c.DPoP.Disabled = true })
	form := idJAGForm("agent", "agent-secret", issuer.idToken("agent"), oauth2.TokenTypeID, chatAS, []string{chatAPI}, "chat.read")
	requireDPoPError(t, postTokenTo(t, issuer.server, issuer.url, form, "", "", newDPoPKey(t).proof(t, http.MethodPost, issuer.url+"/token", nil)), http.StatusBadRequest, "invalid_request")
	r = postTokenTo(t, issuer.server, issuer.url, form, "", "")
	require.Equal(t, http.StatusOK, r.status, r.body)

	httpServer, plain := newTestServer(t, nil)
	defer httpServer.Close()
	require.NotContains(t, grantTypes(plain, httpServer.URL), oauth2.GrantTypeJWTDPoP)
}
