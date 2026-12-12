package server

// MCP authorization end to end with the maintained MCP Go SDK
// (mayflower/dex#15): the SDK's client discovers Dex from the resource's
// protected resource metadata, identifies itself with a Client ID Metadata
// Document, runs the authorization code flow with S256 PKCE and the resource
// indicator, and calls a tool of an MCP server protected by the SDK's own
// bearer middleware. The resource validates tokens without Dex code
// (golang-jwt against the published JWKS) and asks Dex whether they are
// still active (RFC 7662).

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// moduleVersion reports the version of a dependency of the test binary.
func moduleVersion(path string) string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, m := range info.Deps {
			if m.Path == path {
				return m.Version
			}
		}
	}
	return "unknown"
}

// jwksKeys parses the public keys of a JWKS without Dex code.
func jwksKeys(t *testing.T, c *http.Client, uri string) map[string]any {
	t.Helper()
	resp, err := c.Get(uri)
	require.NoError(t, err)
	defer resp.Body.Close()
	var set struct {
		Keys []struct {
			Kid, Kty, Crv, N, E, X, Y string
		} `json:"keys"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&set))
	num := func(s string) *big.Int {
		b, err := base64.RawURLEncoding.DecodeString(s)
		require.NoError(t, err)
		return new(big.Int).SetBytes(b)
	}
	keys := map[string]any{}
	for _, k := range set.Keys {
		switch k.Kty {
		case "RSA":
			keys[k.Kid] = &rsa.PublicKey{N: num(k.N), E: int(num(k.E).Int64())}
		case "EC":
			require.Equal(t, "P-256", k.Crv)
			point := append([]byte{4}, append(num(k.X).FillBytes(make([]byte, 32)), num(k.Y).FillBytes(make([]byte, 32))...)...)
			pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
			require.NoError(t, err)
			keys[k.Kid] = pub
		}
	}
	return keys
}

// mcpResource is an MCP server behind the SDK's bearer middleware.
type mcpResource struct {
	*httptest.Server
	url     string // the MCP endpoint, the resource indicator
	calls   atomic.Int32
	refused atomic.Int32
}

// newMCPResource serves a "whoami" tool at /mcp requiring tasks.read and an
// "admin" endpoint requiring tasks.write. verify validates the bearer token
// for the resource.
func newMCPResource(t *testing.T, issuer string, verify func(ctx context.Context, token, resource string) (*auth.TokenInfo, error)) *mcpResource {
	t.Helper()
	r := &mcpResource{}
	mux := http.NewServeMux()
	r.Server = httptest.NewServer(mux)
	t.Cleanup(r.Close)
	r.url = r.URL + "/mcp"

	srv := mcp.NewServer(&mcp.Implementation{Name: "tasks", Version: "1.0.0"}, nil)
	type whoami struct {
		Subject  string `json:"sub"`
		ClientID string `json:"client_id"`
		Scope    string `json:"scope"`
	}
	mcp.AddTool(srv, &mcp.Tool{Name: "whoami", Description: "the caller"}, func(_ context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, whoami, error) {
		r.calls.Add(1)
		info := req.Extra.TokenInfo
		return nil, whoami{Subject: info.UserID, ClientID: info.Extra["client_id"].(string), Scope: strings.Join(info.Scopes, " ")}, nil
	})
	verifier := func(ctx context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
		info, err := verify(ctx, token, r.url)
		if err != nil {
			r.refused.Add(1)
			return nil, fmt.Errorf("%w: %v", auth.ErrInvalidToken, err)
		}
		return info, nil
	}
	metadataURL := r.URL + "/.well-known/oauth-protected-resource/mcp"
	mux.Handle("/.well-known/oauth-protected-resource/mcp", auth.ProtectedResourceMetadataHandler(&oauthex.ProtectedResourceMetadata{
		Resource: r.url, AuthorizationServers: []string{issuer}, ScopesSupported: []string{"tasks.read"},
		BearerMethodsSupported: []string{"header"},
	}))
	mux.Handle("/mcp", auth.RequireBearerToken(verifier, &auth.RequireBearerTokenOptions{ResourceMetadataURL: metadataURL, Scopes: []string{"tasks.read"}})(
		mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil)))
	mux.Handle("/admin", auth.RequireBearerToken(verifier, &auth.RequireBearerTokenOptions{ResourceMetadataURL: metadataURL, Scopes: []string{"tasks.write"}})(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })))
	return r
}

// independentVerifier validates an RFC 9068 access token with golang-jwt
// against Dex's published keys, then asks Dex's introspection endpoint
// whether it is still active.
func independentVerifier(t *testing.T, c *http.Client, issuer, jwksURI, introspector string) func(ctx context.Context, token, resource string) (*auth.TokenInfo, error) {
	return func(_ context.Context, token, resource string) (*auth.TokenInfo, error) {
		keys := jwksKeys(t, c, jwksURI)
		var claims struct {
			jwt.RegisteredClaims
			ClientID string `json:"client_id"`
			Scope    string `json:"scope"`
		}
		parsed, err := jwt.ParseWithClaims(token, &claims, func(tok *jwt.Token) (any, error) {
			if typ, _ := tok.Header["typ"].(string); !strings.EqualFold(typ, "at+jwt") {
				return nil, fmt.Errorf("typ %q is not at+jwt", typ)
			}
			kid, _ := tok.Header["kid"].(string)
			if k, ok := keys[kid]; ok {
				return k, nil
			}
			return nil, errors.New("unknown key")
		}, jwt.WithIssuer(issuer), jwt.WithAudience(resource), jwt.WithExpirationRequired(), jwt.WithIssuedAt(),
			jwt.WithValidMethods([]string{"RS256", "ES256"}))
		if err != nil || !parsed.Valid {
			return nil, fmt.Errorf("token rejected: %v", err)
		}
		if claims.ClientID == "" || claims.Subject == "" {
			return nil, errors.New("client_id and sub are required")
		}
		in := introspectWith(t, c, issuer, token, introspector)
		if in["active"] != true {
			return nil, errors.New("token is not active")
		}
		return &auth.TokenInfo{
			Scopes: strings.Fields(claims.Scope), Expiration: claims.ExpiresAt.Time, UserID: claims.Subject,
			Extra: map[string]any{"client_id": claims.ClientID},
		}, nil
	}
}

// TestInteropMCPSDK: the MCP Go SDK client authorizes against Dex as a CIMD
// client and calls a tool; the resource enforces audience, scope, token type
// and the current authorization.
func TestInteropMCPSDK(t *testing.T) {
	t.Logf("MCP Go SDK %s, golang-jwt %s", moduleVersion("github.com/modelcontextprotocol/go-sdk"), moduleVersion("github.com/golang-jwt/jwt/v5"))
	f := newCIMDFixture(t)
	e := newInteropEnv(t, enableCIMD(f))
	ctx := t.Context()
	var meta struct {
		JWKSURI string `json:"jwks_uri"`
	}
	require.NoError(t, e.provider.Claims(&meta))

	rs := newMCPResource(t, e.issuer, independentVerifier(t, e.client, e.issuer, meta.JWKSURI, "rs-tasks"))
	clientID := f.serveJSON(t, "/mcp-sdk.json", cimdDoc(f.URL+"/mcp-sdk.json", map[string]any{
		"client_name": "MCP SDK client", "grant_types": []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_method": "none",
	}))
	require.NoError(t, e.server.storage.CreateResource(ctx, storage.Resource{
		ID: rs.url, Name: "Tasks", Scopes: []string{"tasks.read", "tasks.write"},
		Grants: []storage.ResourceGrant{{ClientID: clientID, GrantTypes: []string{"authorization_code"}, Scopes: []string{"tasks.read"}}},
	}))
	require.NoError(t, e.server.storage.CreateClient(ctx, introspector("rs-tasks", rs.url)))

	var authorizations atomic.Int32
	var disabled atomic.Bool
	var page string
	handler, err := auth.NewAuthorizationCodeHandler(&auth.AuthorizationCodeHandlerConfig{
		ClientIDMetadataDocumentConfig: &auth.ClientIDMetadataDocumentConfig{URL: clientID},
		RedirectURL:                    interopRedirect,
		RequestRefreshToken:            true,
		Client:                         e.client,
		AuthorizationCodeFetcher: func(_ context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
			authorizations.Add(1)
			u, err := url.Parse(args.URL)
			if err != nil {
				return nil, err
			}
			q := u.Query()
			// What the SDK asks for: S256 PKCE and the resource indicator.
			if q.Get("code_challenge_method") != "S256" || q.Get("resource") != rs.url || q.Get("client_id") != clientID {
				return nil, fmt.Errorf("unexpected authorization request %s", args.URL)
			}
			if disabled.Load() {
				// Dex checks the authorization when it answers: approving
				// yields no code for the disabled client.
				c := browserFor(e.client.Transport, e.issuer)
				resp, err := c.Get(args.URL)
				if err != nil {
					return nil, err
				}
				page, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					return nil, err
				}
				approve, err := c.PostForm(resp.Request.URL.String(), approvalForm(resp.Request.URL, string(page), "approve"))
				if err != nil {
					return nil, err
				}
				approve.Body.Close()
				loc, err := url.Parse(approve.Header.Get("Location"))
				if err != nil {
					return nil, err
				}
				return nil, fmt.Errorf("authorization refused: %d %q code=%q", approve.StatusCode, loc.Query().Get("error"), loc.Query().Get("code"))
			}
			loc, p := consentAndAuthorize(t, browserFor(e.client.Transport, e.issuer), args.URL)
			page = p
			lq := loc.Query()
			return &auth.AuthorizationResult{Code: lq.Get("code"), State: lq.Get("state"), Iss: lq.Get("iss")}, nil
		},
	})
	require.NoError(t, err)

	client := mcp.NewClient(&mcp.Implementation{Name: "dex-interop", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: rs.url, OAuthHandler: handler, HTTPClient: e.client}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = session.Close() })
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "whoami"})
	require.NoError(t, err)
	require.False(t, res.IsError)
	var who map[string]string
	raw, err := json.Marshal(res.StructuredContent)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &who))
	wantSub, err := tokens.GenSubject(mockUserID, "mock")
	require.NoError(t, err)
	require.Equal(t, map[string]string{"sub": wantSub, "client_id": clientID, "scope": "tasks.read"}, who)
	require.Equal(t, int32(1), authorizations.Load(), "one authorization")
	require.Contains(t, page, "data-declared-name>MCP SDK client<")
	require.Contains(t, page, "tasks.read")

	ts, err := handler.TokenSource(ctx)
	require.NoError(t, err)
	tok, err := ts.Token()
	require.NoError(t, err)
	require.NotEmpty(t, tok.RefreshToken, "offline_access was advertised and requested")
	access := tok.AccessToken

	call := func(path, authorization string) (int, string) {
		req, err := http.NewRequest(http.MethodPost, rs.URL+path, strings.NewReader(`{}`))
		require.NoError(t, err)
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		resp, err := e.client.Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("WWW-Authenticate")
	}

	t.Run("resource refuses", func(t *testing.T) {
		status, challenge := call("/mcp", "")
		require.Equal(t, http.StatusUnauthorized, status)
		require.Contains(t, challenge, `resource_metadata="`+rs.URL+`/.well-known/oauth-protected-resource/mcp"`)

		status, challenge = call("/admin", "Bearer "+access)
		require.Equal(t, http.StatusForbidden, status, "insufficient scope")
		require.Contains(t, challenge, `error="insufficient_scope"`)

		// A token for another resource: a registered client's resource-bound
		// client-credentials token.
		require.NoError(t, e.server.storage.CreateResource(ctx, storage.Resource{
			ID: billingResource, Name: "Billing", Scopes: []string{"invoices.read"},
			Grants: []storage.ResourceGrant{{ClientID: "svc", GrantTypes: []string{"client_credentials"}, Scopes: []string{"invoices.read"}}},
		}))
		require.NoError(t, e.server.storage.CreateClient(ctx, storage.Client{ID: "svc", Secret: "svc-secret"}))
		st, body := postForm(t, e.client, e.issuer+"/token", url.Values{
			"grant_type": {"client_credentials"}, "client_id": {"svc"}, "client_secret": {"svc-secret"},
			"resource": {billingResource}, "scope": {"invoices.read"},
		})
		require.Equal(t, http.StatusOK, st, body)
		status, challenge = call("/mcp", "Bearer "+body["access_token"].(string))
		require.Equal(t, http.StatusUnauthorized, status, "token for another resource")
		require.Contains(t, challenge, `error="invalid_token"`)

		// The ID token of the same user is no access token (typ, audience).
		// The same user's Dex ID token for the same client is no access
		// token (typ, audience). The SDK asks for no openid scope, so it
		// holds none; one is signed as the code flow would issue it.
		idToken, _, err := e.server.issuer.SignIDToken(ctx, tokens.Authorization{
			Client: storage.Client{ID: clientID}, Claims: storage.Claims{UserID: mockUserID, Email: "jane@example.com"},
			Scopes: []string{"openid", "email"}, ConnectorID: "mock",
		}, "", "")
		require.NoError(t, err)
		require.NotEmpty(t, idToken)
		status, challenge = call("/mcp", "Bearer "+idToken)
		require.Equal(t, http.StatusUnauthorized, status, "ID token")
		require.Contains(t, challenge, `error="invalid_token"`)

		// A modified token fails the signature check.
		parts := strings.Split(access, ".")
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		require.NoError(t, err)
		forged := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(payload), "tasks.read", "tasks.write", 1))) + "." + parts[2]
		status, _ = call("/admin", "Bearer "+forged)
		require.Equal(t, http.StatusUnauthorized, status, "forged scope")
	})

	t.Run("refresh keeps the resource", func(t *testing.T) {
		st, body := postForm(t, e.client, e.issuer+"/token", url.Values{
			"grant_type": {"refresh_token"}, "client_id": {clientID}, "refresh_token": {tok.RefreshToken}, "resource": {rs.url},
		})
		require.Equal(t, http.StatusOK, st, body)
		status, _ := call("/admin", "Bearer "+body["access_token"].(string))
		require.Equal(t, http.StatusForbidden, status, "refresh does not widen the scope")
		access = body["access_token"].(string)
	})

	t.Run("disabled authorization is enforced by the resource", func(t *testing.T) {
		refused := rs.refused.Load()
		_, err := (&lifecycle.Checker{Storage: e.server.storage}).Apply(ctx,
			storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: clientID}, lifecycle.Disable, "interop")
		require.NoError(t, err)
		disabled.Store(true)
		status, challenge := call("/mcp", "Bearer "+access)
		require.Equal(t, http.StatusUnauthorized, status)
		require.Contains(t, challenge, `error="invalid_token"`)
		require.Greater(t, rs.refused.Load(), refused)

		// The SDK session's own token is refused as well; the SDK then asks
		// for a new authorization, which Dex refuses for the disabled client.
		calls := rs.calls.Load()
		_, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "whoami"})
		require.Error(t, err)
		// The refusal is an access_denied error response to the client
		// (RFC 6749 §4.1.2.1), no code.
		require.ErrorContains(t, err, `authorization refused: 303 "access_denied" code=""`)
		require.Equal(t, calls, rs.calls.Load(), "the tool did not run")
		require.Equal(t, int32(2), authorizations.Load())
	})
}
