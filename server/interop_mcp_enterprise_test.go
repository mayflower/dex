package server

// Enterprise-managed MCP authorization (MCP SEP-990: ID token → ID-JAG at
// the enterprise IdP, ID-JAG → access token at the MCP server's
// authorization server) driven by the MCP Go SDK's EnterpriseHandler
// (mayflower/dex#15). Dex plays each role against Dex and against an
// independent counterpart written with golang-jwt, so a mistake shared by
// both Dex roles cannot supply all of the evidence:
//
//   - Dex IdP → Dex authorization server;
//   - independent IdP → Dex authorization server (Dex accepts a foreign
//     ID-JAG);
//   - Dex IdP → independent authorization server (the Dex ID-JAG is verified
//     by code that is not Dex's, against draft-06 claims).

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/auth/extauth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"github.com/stretchr/testify/require"
	xoauth2 "golang.org/x/oauth2"

	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/grants"
	"github.com/dexidp/dex/storage"
)

const (
	sepAgent       = "agent"          // the MCP client at the IdP
	sepAgentAtAS   = "agent-at-tasks" // the MCP client at the authorization server
	sepAgentSecret = "agent-secret"
	sepASSecret    = "agent-as-secret"
	sepScope       = "tasks.read"
)

// Protocol identifiers, spelled out so the fixtures use no Dex package.
const (
	grantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	grantJWTBearer     = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	tokenTypeIDJAG     = "urn:ietf:params:oauth:token-type:id-jag"
	tokenTypeIDToken   = "urn:ietf:params:oauth:token-type:id_token"
)

// fixtureIdP is an enterprise IdP written with golang-jwt: OIDC discovery,
// JWKS, and the token exchange of its own ID token for an ID-JAG.
type fixtureIdP struct {
	*httptest.Server
	key      *ecdsa.PrivateKey
	audience string // the authorization server's issuer
	resource string
}

func newFixtureIdP(t *testing.T) *fixtureIdP {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	f := &fixtureIdP{key: key}
	mux := http.NewServeMux()
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer": f.URL, "authorization_endpoint": f.URL + "/authorize", "token_endpoint": f.URL + "/token",
			"jwks_uri": f.URL + "/jwks", "grant_types_supported": []string{grantTokenExchange},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		point, err := key.PublicKey.Bytes()
		require.NoError(t, err)
		enc := base64.RawURLEncoding.EncodeToString
		writeJSON(w, http.StatusOK, map[string]any{"keys": []map[string]any{{
			"kty": "EC", "crv": "P-256", "kid": "fx-1", "alg": "ES256", "use": "sig", "x": enc(point[1:33]), "y": enc(point[33:]),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		fail := func(code, desc string) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": code, "error_description": desc})
		}
		if r.PostFormValue("client_id") != sepAgent || r.PostFormValue("client_secret") != sepAgentSecret {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
			return
		}
		if r.PostFormValue("grant_type") != grantTokenExchange || r.PostFormValue("requested_token_type") != tokenTypeIDJAG ||
			r.PostFormValue("subject_token_type") != tokenTypeIDToken {
			fail("invalid_request", "unsupported exchange")
			return
		}
		var id jwt.RegisteredClaims
		if _, err := jwt.ParseWithClaims(r.PostFormValue("subject_token"), &id, func(*jwt.Token) (any, error) { return &key.PublicKey, nil },
			jwt.WithIssuer(f.URL), jwt.WithAudience(sepAgent), jwt.WithValidMethods([]string{"ES256"})); err != nil {
			fail("invalid_request", "invalid subject_token")
			return
		}
		if r.PostFormValue("audience") != f.audience || r.PostFormValue("resource") != f.resource {
			fail("invalid_target", "unknown audience or resource")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token": f.sign(t, "oauth-id-jag+jwt", jwt.MapClaims{
				"iss": f.URL, "sub": id.Subject, "aud": f.audience, "client_id": sepAgentAtAS, "jti": uuid.NewString(),
				"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(), "resource": f.resource, "scope": r.PostFormValue("scope"),
			}),
			"issued_token_type": tokenTypeIDJAG, "token_type": "N_A", "expires_in": 300,
		})
	})
	return f
}

func (f *fixtureIdP) sign(t *testing.T, typ string, claims jwt.MapClaims) string {
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["typ"], tok.Header["kid"] = typ, "fx-1"
	raw, err := tok.SignedString(f.key)
	require.NoError(t, err)
	return raw
}

// idToken is what the user's sign-in at the fixture IdP yields.
func (f *fixtureIdP) idToken(t *testing.T, sub string) *xoauth2.Token {
	raw := f.sign(t, "JWT", jwt.MapClaims{"iss": f.URL, "sub": sub, "aud": sepAgent, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()})
	return (&xoauth2.Token{AccessToken: "opaque", TokenType: "Bearer"}).WithExtra(map[string]any{"id_token": raw})
}

// fixtureAS is an MCP authorization server written with golang-jwt that
// accepts ID-JAGs of one IdP for one client (draft-06 §5) and issues opaque
// tokens.
type fixtureAS struct {
	*httptest.Server
	idp, resource string
	mu            sync.Mutex
	used          map[string]bool
	tokens        map[string]auth.TokenInfo
	accepted      []jwt.MapClaims
}

func newFixtureAS(t *testing.T, idp string, idpKeys func() map[string]any) *fixtureAS {
	a := &fixtureAS{idp: idp, used: map[string]bool{}, tokens: map[string]auth.TokenInfo{}}
	mux := http.NewServeMux()
	a.Server = httptest.NewServer(mux)
	t.Cleanup(a.Close)
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer": a.URL, "token_endpoint": a.URL + "/token", "grant_types_supported": []string{grantJWTBearer},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		fail := func(desc string) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": desc})
		}
		if r.PostFormValue("client_id") != sepAgentAtAS || r.PostFormValue("client_secret") != sepASSecret {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
			return
		}
		if r.PostFormValue("grant_type") != grantJWTBearer {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
			return
		}
		keys := idpKeys()
		claims := jwt.MapClaims{}
		_, err := jwt.ParseWithClaims(r.PostFormValue("assertion"), claims, func(tok *jwt.Token) (any, error) {
			if tok.Header["typ"] != "oauth-id-jag+jwt" {
				return nil, fmt.Errorf("typ %v", tok.Header["typ"])
			}
			kid, _ := tok.Header["kid"].(string)
			if k, ok := keys[kid]; ok {
				return k, nil
			}
			return nil, errors.New("unknown key")
		}, jwt.WithIssuer(a.idp), jwt.WithAudience(a.URL), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithValidMethods([]string{"RS256", "ES256"}))
		if err != nil {
			fail(err.Error())
			return
		}
		jti, _ := claims["jti"].(string)
		sub, _ := claims["sub"].(string)
		var resources []string
		switch v := claims["resource"].(type) {
		case string:
			resources = []string{v}
		case []any:
			for _, r := range v {
				s, _ := r.(string)
				resources = append(resources, s)
			}
		}
		switch {
		case claims["client_id"] != sepAgentAtAS:
			fail("issued for another client")
			return
		case jti == "" || sub == "":
			fail("jti and sub are required")
			return
		case !slices.Contains(resources, a.resource):
			fail("not for this resource")
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.used[jti] {
			fail("replayed")
			return
		}
		a.used[jti] = true
		a.accepted = append(a.accepted, claims)
		scope, _ := claims["scope"].(string)
		token := uuid.NewString()
		a.tokens[token] = auth.TokenInfo{Scopes: strings.Fields(scope), Expiration: time.Now().Add(5 * time.Minute), UserID: sub, Extra: map[string]any{"client_id": sepAgentAtAS}}
		writeJSON(w, http.StatusOK, map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": 300, "scope": scope})
	})
	return a
}

func (a *fixtureAS) verify(_ context.Context, token, _ string) (*auth.TokenInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	info, ok := a.tokens[token]
	if !ok {
		return nil, errors.New("unknown token")
	}
	return &info, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// dexIdP is a Dex enterprise IdP issuing ID-JAGs for the agent.
func newDexIdP(t *testing.T) (*httptest.Server, *Server) {
	idpHTTP, idp := newTestServer(t, func(c *Config) {
		c.Now = time.Now
		c.IDJAG = &grants.IDJAGConfig{}
	})
	t.Cleanup(idpHTTP.Close)
	return idpHTTP, idp
}

// dexIdPPolicy registers the agent at the Dex IdP with an ID-JAG policy for
// the authorization server and resource.
func dexIdPPolicy(t *testing.T, idp *Server, as, resource string) {
	require.NoError(t, idp.storage.CreateClient(t.Context(), storage.Client{
		ID: sepAgent, Secret: sepAgentSecret, RedirectURIs: []string{interopRedirect},
		Authorization: &storage.ClientAuthorization{IDJAG: &storage.IDJAGPolicy{Targets: []storage.IDJAGTarget{{
			Audience: as, ClientID: sepAgentAtAS, Resources: []string{resource}, Scopes: []string{sepScope},
		}}}},
	}))
}

// dexLogin signs the user in at the Dex IdP (x/oauth2, PKCE) and returns
// the token response with the ID token.
func dexLogin(t *testing.T, issuer string) *xoauth2.Token {
	ctx := oidc.ClientContext(t.Context(), http.DefaultClient)
	provider, err := oidc.NewProvider(ctx, issuer)
	require.NoError(t, err)
	conf := &xoauth2.Config{ClientID: sepAgent, ClientSecret: sepAgentSecret, Endpoint: provider.Endpoint(), RedirectURL: interopRedirect, Scopes: []string{oidc.ScopeOpenID, "email"}}
	verifier := xoauth2.GenerateVerifier()
	params := authorize(t, browser(http.DefaultTransport), conf.AuthCodeURL(uuid.NewString(), xoauth2.S256ChallengeOption(verifier), xoauth2.SetAuthURLParam("connector_id", "mock")))
	tok, err := conf.Exchange(ctx, params.Get("code"), xoauth2.VerifierOption(verifier))
	require.NoError(t, err)
	return tok
}

// newDexAS is a Dex authorization server for the MCP server that trusts
// the IdP's ID-JAGs; the resource is registered by dexASResource.
func newDexAS(t *testing.T, idpIssuer string, alg string) (*httptest.Server, *Server) {
	conn := mockConnector("mock")
	conn.Config = []byte(`{}`)
	asHTTP, as := newTestServerWith(t, []storage.Connector{conn}, func(c *Config) {
		c.Now = time.Now
		c.AllowedGrantTypes = []string{"authorization_code", "refresh_token", grantJWTBearer}
		c.AssertionTrust = &assertion.Config{Issuers: []assertion.TrustedIssuer{{
			Issuer: idpIssuer, Profiles: []assertion.Profile{assertion.ProfileIDJAG},
			PrincipalKinds: []assertion.PrincipalKind{assertion.KindHuman}, Algorithms: []string{alg},
			JWKSURI: idpIssuer + map[string]string{"RS256": "/keys", "ES256": "/jwks"}[alg],
		}}}
	})
	t.Cleanup(asHTTP.Close)
	return asHTTP, as
}

func dexASResource(t *testing.T, as *Server, idpIssuer, resource string) {
	ctx := t.Context()
	require.NoError(t, as.storage.CreateClient(ctx, storage.Client{ID: sepAgentAtAS, Secret: sepASSecret}))
	require.NoError(t, as.storage.CreateClient(ctx, introspector("rs-tasks", resource)))
	require.NoError(t, as.storage.CreateResource(ctx, storage.Resource{ID: resource, Name: "Tasks", Scopes: []string{"tasks.read", "tasks.write"}, Grants: []storage.ResourceGrant{{
		ClientID: sepAgentAtAS, GrantTypes: []string{storage.JWTBearerGrantType}, Scopes: []string{sepScope},
		IDJAG: []storage.IDJAGSource{{Issuer: idpIssuer, Scopes: []string{sepScope}}},
	}}}))
}

// enterpriseSession connects the SDK's EnterpriseHandler to the MCP server
// and calls whoami.
func enterpriseSession(t *testing.T, idpIssuer, asIssuer string, rs *mcpResource, fetch extauth.IDTokenFetcher) (map[string]string, *extauth.EnterpriseHandler) {
	h, err := extauth.NewEnterpriseHandler(&extauth.EnterpriseHandlerConfig{
		IdPIssuerURL:     idpIssuer,
		IdPCredentials:   &oauthex.ClientCredentials{ClientID: sepAgent, ClientSecretAuth: &oauthex.ClientSecretAuth{ClientSecret: sepAgentSecret}},
		MCPAuthServerURL: asIssuer,
		MCPResourceURI:   rs.url,
		MCPCredentials:   &oauthex.ClientCredentials{ClientID: sepAgentAtAS, ClientSecretAuth: &oauthex.ClientSecretAuth{ClientSecret: sepASSecret}},
		MCPScopes:        []string{sepScope},
		IDTokenFetcher:   fetch,
	})
	require.NoError(t, err)
	client := mcp.NewClient(&mcp.Implementation{Name: "dex-interop-enterprise", Version: "1.0.0"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: rs.url, OAuthHandler: h}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = session.Close() })
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "whoami"})
	require.NoError(t, err)
	require.False(t, res.IsError)
	raw, err := json.Marshal(res.StructuredContent)
	require.NoError(t, err)
	var who map[string]string
	require.NoError(t, json.Unmarshal(raw, &who))
	return who, h
}

func TestInteropMCPEnterpriseSDK(t *testing.T) {
	t.Logf("MCP Go SDK %s (extauth.EnterpriseHandler, SEP-990), golang-jwt %s", moduleVersion("github.com/modelcontextprotocol/go-sdk"), moduleVersion("github.com/golang-jwt/jwt/v5"))

	t.Run("Dex IdP to Dex authorization server", func(t *testing.T) {
		idpHTTP, idp := newDexIdP(t)
		asHTTP, as := newDexAS(t, idpHTTP.URL, "RS256")
		rs := newMCPResource(t, asHTTP.URL, independentVerifier(t, http.DefaultClient, asHTTP.URL, asHTTP.URL+"/keys", "rs-tasks"))
		dexIdPPolicy(t, idp, asHTTP.URL, rs.url)
		dexASResource(t, as, idpHTTP.URL, rs.url)

		var sub string
		who, _ := enterpriseSession(t, idpHTTP.URL, asHTTP.URL, rs, func(context.Context) (*xoauth2.Token, error) {
			tok := dexLogin(t, idpHTTP.URL)
			return tok, nil
		})
		require.Equal(t, sepAgentAtAS, who["client_id"])
		require.Equal(t, sepScope, who["scope"])
		sub = who["sub"]
		require.NotEmpty(t, sub)
		// The user is a federated principal of the IdP at the authorization
		// server, not one of its own connector users.
		require.NotContains(t, sub, "mock")
	})

	t.Run("independent IdP to Dex authorization server", func(t *testing.T) {
		f := newFixtureIdP(t)
		asHTTP, as := newDexAS(t, f.URL, "ES256")
		rs := newMCPResource(t, asHTTP.URL, independentVerifier(t, http.DefaultClient, asHTTP.URL, asHTTP.URL+"/keys", "rs-tasks"))
		f.audience, f.resource = asHTTP.URL, rs.url
		dexASResource(t, as, f.URL, rs.url)

		who, _ := enterpriseSession(t, f.URL, asHTTP.URL, rs, func(context.Context) (*xoauth2.Token, error) {
			return f.idToken(t, "employee-42"), nil
		})
		require.Equal(t, sepAgentAtAS, who["client_id"])
		require.Equal(t, sepScope, who["scope"])

		// Dex refuses what the independent IdP signs wrongly.
		redeem := func(claims jwt.MapClaims, typ string) map[string]any {
			base := jwt.MapClaims{
				"iss": f.URL, "sub": "employee-42", "aud": asHTTP.URL, "client_id": sepAgentAtAS, "jti": uuid.NewString(),
				"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(), "resource": rs.url, "scope": sepScope,
			}
			for k, v := range claims {
				if v == nil {
					delete(base, k)
				} else {
					base[k] = v
				}
			}
			_, body := postBasic(t, asHTTP.URL+"/token", sepAgentAtAS, sepASSecret, url.Values{"grant_type": {grantJWTBearer}, "assertion": {f.sign(t, typ, base)}})
			return body
		}
		require.NotNil(t, redeem(nil, "oauth-id-jag+jwt")["access_token"], "a well-formed ID-JAG")
		for name, c := range map[string]struct {
			claims  jwt.MapClaims
			typ     string
			errCode string
		}{
			"another audience":    {jwt.MapClaims{"aud": "https://other-as.example.com"}, "oauth-id-jag+jwt", "invalid_grant"},
			"another client":      {jwt.MapClaims{"client_id": "someone-else"}, "oauth-id-jag+jwt", "invalid_grant"},
			"expired":             {jwt.MapClaims{"exp": time.Now().Add(-time.Minute).Unix()}, "oauth-id-jag+jwt", "invalid_grant"},
			"no jti":              {jwt.MapClaims{"jti": nil}, "oauth-id-jag+jwt", "invalid_grant"},
			"an ID token":         {nil, "JWT", "invalid_grant"},
			"scope beyond source": {jwt.MapClaims{"scope": "tasks.write"}, "oauth-id-jag+jwt", "access_denied"},
			"another resource":    {jwt.MapClaims{"resource": "https://other.example.com/api"}, "oauth-id-jag+jwt", "invalid_grant"},
		} {
			body := redeem(c.claims, c.typ)
			require.Nil(t, body["access_token"], name)
			require.Equal(t, c.errCode, body["error"], "%s: %v", name, body["error_description"])
		}
	})

	t.Run("Dex IdP to independent authorization server", func(t *testing.T) {
		idpHTTP, idp := newDexIdP(t)
		a := newFixtureAS(t, idpHTTP.URL, func() map[string]any { return jwksKeys(t, http.DefaultClient, idpHTTP.URL+"/keys") })
		rs := newMCPResource(t, a.URL, a.verify)
		a.resource = rs.url
		dexIdPPolicy(t, idp, a.URL, rs.url)

		var idTokenSub string
		who, _ := enterpriseSession(t, idpHTTP.URL, a.URL, rs, func(context.Context) (*xoauth2.Token, error) {
			tok := dexLogin(t, idpHTTP.URL)
			id, err := oidc.NewVerifier(idpHTTP.URL, oidc.NewRemoteKeySet(t.Context(), idpHTTP.URL+"/keys"), &oidc.Config{ClientID: sepAgent}).
				Verify(t.Context(), tok.Extra("id_token").(string))
			require.NoError(t, err)
			idTokenSub = id.Subject
			return tok, nil
		})
		require.Equal(t, idTokenSub, who["sub"], "the ID-JAG names the signed-in user")
		require.Equal(t, sepScope, who["scope"])
		require.Len(t, a.accepted, 1)
		c := a.accepted[0]
		require.Equal(t, idpHTTP.URL, c["iss"])
		require.Equal(t, sepAgentAtAS, c["client_id"], "the client ID at the authorization server, not at the IdP")
		require.Equal(t, sepScope, c["scope"])
	})
}
