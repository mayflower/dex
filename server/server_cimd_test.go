package server

// Client ID Metadata Document clients through Dex's public endpoints: a
// client identified by an https URL, unknown to Dex's storage, whose
// document an HTTP fixture serves over TLS. The token endpoint tests seed
// authorization codes in storage; the interactive tests run the front
// channel through /auth, consent and the mock connector.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/pkg/featureflags"
	"github.com/dexidp/dex/pkg/httpclient"
	"github.com/dexidp/dex/server/apiserver"
	"github.com/dexidp/dex/server/authflow"
	"github.com/dexidp/dex/server/cimd"
	"github.com/dexidp/dex/server/clientlookup"
	"github.com/dexidp/dex/server/grants"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

// cimdRedirect is the redirect URI the metadata clients of these tests
// register.
const cimdRedirect = "https://client.example/callback"

// cimdUserID is the user the mock connector signs in.
const cimdUserID = "0-385-28089-0"

// cimdFixture serves client metadata documents and key sets over TLS.
type cimdFixture struct {
	*httptest.Server
	mu      sync.Mutex
	bodies  map[string]func(w http.ResponseWriter)
	fetches map[string]*atomic.Int32
}

func newCIMDFixture(t *testing.T) *cimdFixture {
	f := &cimdFixture{bodies: map[string]func(http.ResponseWriter){}, fetches: map[string]*atomic.Int32{}}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		h, n := f.bodies[r.URL.Path], f.fetches[r.URL.Path]
		f.mu.Unlock()
		if n != nil {
			n.Add(1)
		}
		if h == nil {
			http.NotFound(w, r)
			return
		}
		h(w)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *cimdFixture) set(path string, h func(w http.ResponseWriter)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.bodies[path] = h
	if f.fetches[path] == nil {
		f.fetches[path] = &atomic.Int32{}
	}
}

func (f *cimdFixture) serveJSON(t *testing.T, path string, v any) string {
	b, err := json.Marshal(v)
	require.NoError(t, err)
	f.set(path, func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(b)
	})
	return f.URL + path
}

func (f *cimdFixture) count(path string) int32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	if n := f.fetches[path]; n != nil {
		return n.Load()
	}
	return 0
}

// enableCIMD enables metadata clients, trusting the fixture's loopback TLS
// server (the development exception of draft-03 §10.7).
func enableCIMD(f *cimdFixture) func(c *Config) {
	return func(c *Config) {
		c.Now = time.Now
		pool := f.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
		c.ClientMetadata = &cimd.Resolver{
			HTTPClient: cimd.NewHTTPClient(httpclient.RestrictedOptions{RootCAs: pool, AllowLoopback: true}),
		}
	}
}

// enableCIMDUncached enables metadata clients with documents that expire at
// once, so every lookup fetches the document again.
func enableCIMDUncached(f *cimdFixture) func(c *Config) {
	return func(c *Config) {
		enableCIMD(f)(c)
		m := c.ClientMetadata
		m.MinTTL, m.DefaultTTL, m.RetryInterval, m.FailureTTL = time.Nanosecond, time.Nanosecond, time.Nanosecond, time.Nanosecond
	}
}

var (
	metadataGrants = map[string]any{"grant_types": []string{"authorization_code", "refresh_token"}}
	// confidentialBinding is the binding of a private_key_jwt metadata client.
	confidentialBinding = clientlookup.Binding(clientlookup.Provenance{Source: clientlookup.SourceMetadataDocument}, false)
)

func cimdDoc(id string, extra map[string]any) map[string]any {
	doc := map[string]any{"client_id": id, "client_name": "Agent", "redirect_uris": []string{cimdRedirect}}
	for k, v := range extra {
		doc[k] = v
	}
	return doc
}

// seedCode stores an authorization code issued to the public metadata client
// clientID with an S256 challenge and returns the code and its verifier.
func seedCode(t *testing.T, s storage.Storage, clientID string) (string, string) {
	return seedCodeFor(t, s, clientID, string(clientlookup.SourceMetadataDocument))
}

// seedCodeFor stores an authorization code issued to clientID of the given
// source (empty: a registered client).
func seedCodeFor(t *testing.T, s storage.Storage, clientID, source string) (string, string) {
	verifier := oauth2.GenerateVerifier()
	sum := sha256.Sum256([]byte(verifier))
	code := storage.NewID()
	require.NoError(t, s.CreateAuthCode(t.Context(), storage.AuthCode{
		ID: code, ClientID: clientID, ClientSource: source, RedirectURI: cimdRedirect, Scopes: []string{"openid", "offline_access"},
		ConnectorID: "mock", Claims: storage.Claims{UserID: cimdUserID, Username: "jane", Email: "jane@example.com", EmailVerified: true},
		Expiry: time.Now().Add(time.Minute),
		PKCE:   storage.PKCE{CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256"},
	}))
	return code, verifier
}

func codeForm(auth url.Values, code, verifier string) url.Values {
	auth.Set("grant_type", "authorization_code")
	auth.Set("code", code)
	auth.Set("code_verifier", verifier)
	auth.Set("redirect_uri", cimdRedirect)
	return auth
}

func refreshForm(auth url.Values, refresh string) url.Values {
	auth.Set("grant_type", "refresh_token")
	auth.Set("refresh_token", refresh)
	return auth
}

// token posts form to the token endpoint of s.
func token(t *testing.T, s *Server, form url.Values) (int, map[string]any) {
	t.Helper()
	rr, body := postForm(t, s, "/token", form)
	return rr.Code, body
}

// introspect asks the introspection endpoint of s whether tok is active.
func introspect(t *testing.T, s *Server, tok string) any {
	t.Helper()
	_, body := postForm(t, s, "/token/introspect", url.Values{"token": {tok}})
	return body["active"]
}

// browserFor follows redirects like a user agent while they stay on the
// issuer's host, and stops at the first redirect anywhere else.
func browserFor(t *testing.T, base http.RoundTripper, issuer string) *http.Client {
	iss, err := url.Parse(issuer)
	require.NoError(t, err)
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	return &http.Client{Transport: base, Jar: jar, CheckRedirect: func(req *http.Request, _ []*http.Request) error {
		if req.URL.Host != iss.Host {
			return http.ErrUseLastResponse
		}
		return nil
	}}
}

// metadataAuthURL is an authorization request with S256 PKCE.
func metadataAuthURL(issuer, clientID, redirectURI string, scopes ...string) (string, string) {
	verifier := oauth2.GenerateVerifier()
	conf := &oauth2.Config{ClientID: clientID, Endpoint: oauth2.Endpoint{AuthURL: issuer + "/auth"}, RedirectURL: redirectURI, Scopes: scopes}
	return conf.AuthCodeURL("st", oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("connector_id", "mock")), verifier
}

// consentAndAuthorize runs the front channel of a metadata client, which
// always ends at the approval page: it approves and returns where the
// authorization response is sent, and the approval page.
func consentAndAuthorize(t *testing.T, c *http.Client, authURL string) (*url.URL, string) {
	t.Helper()
	resp, err := c.Get(authURL)
	require.NoError(t, err)
	page, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(page))
	require.True(t, strings.HasSuffix(resp.Request.URL.Path, "/approval"), "the approval page is shown, got %s", resp.Request.URL)
	approve, err := c.PostForm(resp.Request.URL.String(), url.Values{"req": {resp.Request.URL.Query().Get("req")}, "approval": {"approve"}})
	require.NoError(t, err)
	approve.Body.Close()
	require.Equal(t, http.StatusSeeOther, approve.StatusCode)
	loc, err := url.Parse(approve.Header.Get("Location"))
	require.NoError(t, err)
	return loc, string(page)
}

// TestCIMDClientAuthentication: metadata clients at the token endpoint,
// through the shared client authenticator.
func TestCIMDClientAuthentication(t *testing.T) {
	f := newCIMDFixture(t)
	httpServer, s := newTestServer(t, enableCIMD(f))
	defer httpServer.Close()
	issuer := s.issuerURL.String()

	t.Run("public client: code redemption and refresh with client_id only", func(t *testing.T) {
		id := f.serveJSON(t, "/public.json", cimdDoc(f.URL+"/public.json", metadataGrants))
		code, verifier := seedCode(t, s.storage, id)
		status, body := token(t, s, codeForm(url.Values{"client_id": {id}}, code, verifier))
		require.Equal(t, http.StatusOK, status, body)
		require.NotEmpty(t, body["id_token"])
		refresh, _ := body["refresh_token"].(string)
		require.NotEmpty(t, refresh)

		status, body = token(t, s, refreshForm(url.Values{"client_id": {id}}, refresh))
		require.Equal(t, http.StatusOK, status, body)
		require.NotEqual(t, refresh, body["refresh_token"])
		require.Equal(t, int32(1), f.count("/public.json"), "the document is cached")
	})

	t.Run("public client presenting credentials is rejected", func(t *testing.T) {
		id := f.URL + "/public.json"
		code, verifier := seedCode(t, s.storage, id)
		key := newKeyClient(t, id)
		status, body := token(t, s, codeForm(assertionParams(key.assertion(t, issuer)), code, verifier))
		require.Equal(t, http.StatusUnauthorized, status)
		require.Equal(t, "invalid_client", body["error"])
	})

	t.Run("private_key_jwt negotiated from the document", func(t *testing.T) {
		id := f.URL + "/keyed.json"
		key := newKeyClient(t, id)
		f.serveJSON(t, "/keyed-jwks.json", key.jwks(t))
		f.serveJSON(t, "/keyed.json", cimdDoc(id, map[string]any{
			"grant_types":                           []string{"authorization_code", "refresh_token"},
			"token_endpoint_auth_methods_supported": []string{"none", "private_key_jwt"},
			"token_endpoint_auth_signing_alg":       "ES256",
			"jwks_uri":                              f.URL + "/keyed-jwks.json",
		}))

		// none is declared too, but Dex selects private_key_jwt: a
		// client_id-only redemption fails.
		code, verifier := seedCode(t, s.storage, id)
		status, body := token(t, s, codeForm(url.Values{"client_id": {id}}, code, verifier))
		require.Equal(t, http.StatusUnauthorized, status)
		require.Equal(t, "invalid_client", body["error"])

		code, verifier = seedCodeFor(t, s.storage, id, confidentialBinding)
		status, body = token(t, s, codeForm(assertionParams(key.assertion(t, issuer)), code, verifier))
		require.Equal(t, http.StatusOK, status, body)
		require.NotEmpty(t, body["refresh_token"])
		require.Equal(t, int32(1), f.count("/keyed-jwks.json"), "keys fetched through the metadata key resolver")
	})

	t.Run("effective restrictions survive resolution", func(t *testing.T) {
		id := f.URL + "/code-only.json"
		f.serveJSON(t, "/code-only.json", cimdDoc(id, map[string]any{
			"grant_types": []string{"authorization_code", "client_credentials"},
		}))
		code, verifier := seedCode(t, s.storage, id)
		status, body := token(t, s, codeForm(url.Values{"client_id": {id}}, code, verifier))
		require.Equal(t, http.StatusOK, status, body)
		require.Empty(t, body["refresh_token"], "no refresh token for a client that may not refresh, despite offline_access")

		// refresh_token is not declared; client_credentials is declared but
		// not supported for metadata clients.
		status, body = token(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}, "client_id": {id}})
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "unauthorized_client", body["error"])
		status, body = token(t, s, url.Values{"grant_type": {"client_credentials"}, "client_id": {id}})
		require.NotEqual(t, http.StatusOK, status)
		require.Contains(t, []string{"unauthorized_client", "invalid_client"}, body["error"])
	})

	t.Run("registered clients take precedence", func(t *testing.T) {
		id := f.URL + "/registered.json"
		require.NoError(t, s.storage.CreateClient(t.Context(), storage.Client{ID: id, Secret: "registered-secret", RedirectURIs: []string{cimdRedirect}}))
		f.serveJSON(t, "/registered.json", cimdDoc(id, nil))
		code, verifier := seedCodeFor(t, s.storage, id, "")
		status, body := token(t, s, codeForm(url.Values{"client_id": {id}, "client_secret": {"registered-secret"}}, code, verifier))
		require.Equal(t, http.StatusOK, status, body)
		require.Zero(t, f.count("/registered.json"))
	})

	t.Run("invalid documents fail safely", func(t *testing.T) {
		for name, doc := range map[string]map[string]any{
			"mismatch":      cimdDoc("https://elsewhere.example.com/c.json", nil),
			"secret":        cimdDoc(f.URL+"/bad-secret.json", map[string]any{"client_secret": "x"}),
			"secret auth":   cimdDoc(f.URL+"/bad-auth.json", map[string]any{"token_endpoint_auth_method": "client_secret_post"}),
			"no grant":      cimdDoc(f.URL+"/bad-grant.json", map[string]any{"grant_types": []string{"password"}}),
			"key not https": cimdDoc(f.URL+"/bad-keys.json", map[string]any{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "http://127.0.0.1/k"}),
		} {
			t.Run(name, func(t *testing.T) {
				path := "/bad-" + strings.ReplaceAll(name, " ", "-") + ".json"
				if id, _ := doc["client_id"].(string); strings.HasPrefix(id, f.URL) {
					doc["client_id"] = f.URL + path
				}
				id := f.serveJSON(t, path, doc)
				code, verifier := seedCode(t, s.storage, id)
				status, body := token(t, s, codeForm(url.Values{"client_id": {id}}, code, verifier))
				require.Equal(t, http.StatusUnauthorized, status)
				require.Equal(t, "invalid_client", body["error"])
			})
		}
	})

	t.Run("temporary outage without a cached document is 503", func(t *testing.T) {
		f.set("/down.json", func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) })
		status, body := token(t, s, url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "client_id": {f.URL + "/down.json"}})
		require.Equal(t, http.StatusServiceUnavailable, status)
		require.Equal(t, "temporarily_unavailable", body["error"])
	})
}

// TestCIMDKeyURLsAreRestricted: the key URL of a metadata document is fetched
// as restrictively as the document.
func TestCIMDKeyURLsAreRestricted(t *testing.T) {
	f := newCIMDFixture(t)
	httpServer, s := newTestServer(t, enableCIMD(f))
	defer httpServer.Close()
	// The key URL names a link-local address: the metadata key resolver
	// refuses it, although the document resolver may reach the fixture.
	id := f.URL + "/ssrf.json"
	key := newKeyClient(t, id)
	f.serveJSON(t, "/ssrf.json", cimdDoc(id, map[string]any{
		"token_endpoint_auth_method": "private_key_jwt",
		"jwks_uri":                   "https://169.254.169.254/latest/meta-data/jwks",
	}))
	code, verifier := seedCodeFor(t, s.storage, id, confidentialBinding)
	status, body := token(t, s, codeForm(assertionParams(key.assertion(t, s.issuerURL.String())), code, verifier))
	require.Equal(t, http.StatusUnauthorized, status)
	require.Equal(t, "invalid_client", body["error"])
}

// TestCIMDDiscovery: metadata clients are off unless configured, and
// discovery advertises them only when they are on.
func TestCIMDDiscovery(t *testing.T) {
	f := newCIMDFixture(t)
	discover := func(s *Server) map[string]any {
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
		var doc map[string]any
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &doc))
		return doc
	}

	httpServer, s := newTestServer(t, func(c *Config) { c.Now = time.Now })
	defer httpServer.Close()
	id := f.serveJSON(t, "/c.json", cimdDoc(f.URL+"/c.json", nil))
	code, verifier := seedCode(t, s.storage, id)
	status, body := token(t, s, codeForm(url.Values{"client_id": {id}}, code, verifier))
	require.Equal(t, http.StatusUnauthorized, status)
	require.Equal(t, "invalid_client", body["error"])
	require.Zero(t, f.count("/c.json"))
	require.NotContains(t, discover(s), "client_id_metadata_document_supported")

	enabledServer, enabled := newTestServer(t, enableCIMD(f))
	defer enabledServer.Close()
	doc := discover(enabled)
	require.Equal(t, true, doc["client_id_metadata_document_supported"])
	require.Contains(t, doc["code_challenge_methods_supported"], "S256")

	// Metadata clients need S256 PKCE.
	_, err := newServer(t.Context(), Config{
		Issuer: "https://dex.example.com", Storage: memory.New(newLogger(t)), Logger: newLogger(t),
		Web: WebConfig{Dir: "../web"}, ClientMetadata: &cimd.Resolver{},
		PKCE: authflow.PKCEConfig{CodeChallengeMethodsSupported: []string{"plain"}},
	})
	require.ErrorContains(t, err, "S256")
}

// TestCIMDAuthorizationCode: a public and a private_key_jwt metadata client
// each run the code flow with S256 PKCE and consent, redeem their code,
// refresh and are introspected without a stored client record.
func TestCIMDAuthorizationCode(t *testing.T) {
	f := newCIMDFixture(t)
	httpServer, s := newTestServer(t, enableCIMD(f))
	defer httpServer.Close()
	issuer := s.issuerURL.String()
	ctx := t.Context()

	publicID := f.serveJSON(t, "/mcp-public.json", cimdDoc(f.URL+"/mcp-public.json", metadataGrants))
	keyedID := f.URL + "/mcp-keyed.json"
	key := newKeyClient(t, keyedID)
	f.serveJSON(t, "/mcp-keyed-jwks.json", key.jwks(t))
	f.serveJSON(t, "/mcp-keyed.json", cimdDoc(keyedID, map[string]any{
		"grant_types":                     []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_method":      "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"jwks_uri":                        f.URL + "/mcp-keyed-jwks.json",
	}))
	fixtureHost := strings.TrimPrefix(f.URL, "https://")

	for _, tc := range []struct {
		name    string
		id      string
		binding string
		auth    func() url.Values
	}{
		{"public client", publicID, "metadata_document", func() url.Values { return url.Values{"client_id": {publicID}} }},
		{"private_key_jwt client", keyedID, "metadata_document:confidential", func() url.Values { return assertionParams(key.assertion(t, issuer)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authURL, verifier := metadataAuthURL(issuer, tc.id, cimdRedirect, "openid", "email", "offline_access")
			// The server-wide skipApprovalScreen of the test server does not
			// apply to metadata clients.
			loc, page := consentAndAuthorize(t, browserFor(t, httpServer.Client().Transport, issuer), authURL)
			require.Equal(t, "client.example", loc.Host)
			params := loc.Query()
			require.Equal(t, "st", params.Get("state"))
			require.NotEmpty(t, params.Get("code"))

			// The approval page names the client by its identifier's host and
			// shows where the result goes; the declared name is marked as such.
			require.Contains(t, page, "data-client-host>"+fixtureHost+"<")
			require.Contains(t, page, "data-redirect-host>client.example<")
			require.Contains(t, page, "data-declared-name>Agent<")
			require.NotContains(t, page, "data-redirect-scheme")
			require.NotContains(t, page, "data-loopback-warning")
			require.Regexp(t, `name="client_version" value="[0-9a-f]{64}"`, page)

			status, body := token(t, s, codeForm(tc.auth(), params.Get("code"), verifier))
			require.Equal(t, http.StatusOK, status, body)
			access, _ := body["access_token"].(string)
			refresh, _ := body["refresh_token"].(string)
			require.NotEmpty(t, refresh)
			require.Equal(t, true, introspect(t, s, access))

			sessions, err := s.storage.GetOfflineSessions(ctx, cimdUserID, "mock")
			require.NoError(t, err)
			stored, err := s.storage.GetRefresh(ctx, sessions.Refresh[tc.id].ID)
			require.NoError(t, err)
			require.Equal(t, tc.binding, stored.ClientSource)

			status, body = token(t, s, refreshForm(tc.auth(), refresh))
			require.Equal(t, http.StatusOK, status, body)
			require.NotEqual(t, refresh, body["refresh_token"])
			require.Equal(t, true, introspect(t, s, body["refresh_token"].(string)))
		})
	}

	t.Run("only listed clients may be confidential", func(t *testing.T) {
		httpServer2, s2 := newTestServer(t, func(c *Config) {
			enableCIMD(f)(c)
			c.ClientMetadata.Policy.ConfidentialClients = []string{}
		})
		defer httpServer2.Close()
		authURL, _ := metadataAuthURL(s2.issuerURL.String(), keyedID, cimdRedirect, "openid")
		resp, err := browserFor(t, httpServer2.Client().Transport, s2.issuerURL.String()).Get(authURL)
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode)
		require.Empty(t, resp.Header.Get("Location"))
	})
}

// TestCIMDAuthorizationRejections: failures to verify the client or its
// callback are displayed, never redirected; request errors of a verified
// client are redirected.
func TestCIMDAuthorizationRejections(t *testing.T) {
	f := newCIMDFixture(t)
	httpServer, s := newTestServer(t, enableCIMD(f))
	defer httpServer.Close()
	issuer := s.issuerURL.String()
	id := f.serveJSON(t, "/rej.json", cimdDoc(f.URL+"/rej.json", metadataGrants))
	refreshOnly := f.serveJSON(t, "/refresh-only.json", cimdDoc(f.URL+"/refresh-only.json", map[string]any{"grant_types": []string{"refresh_token"}}))
	mismatch := f.serveJSON(t, "/mismatch.json", cimdDoc("https://elsewhere.example.com/c.json", nil))
	noRedirects := f.serveJSON(t, "/no-redirects.json", map[string]any{"client_id": f.URL + "/no-redirects.json", "grant_types": []string{"refresh_token"}})
	f.set("/down.json", func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) })
	c := browserFor(t, httpServer.Client().Transport, issuer)

	request := func(clientID string, edit func(q url.Values)) *http.Response {
		authURL, _ := metadataAuthURL(issuer, clientID, cimdRedirect, "openid")
		u, err := url.Parse(authURL)
		require.NoError(t, err)
		q := u.Query()
		if edit != nil {
			edit(q)
		}
		u.RawQuery = q.Encode()
		resp, err := c.Get(u.String())
		require.NoError(t, err)
		resp.Body.Close()
		return resp
	}

	for name, tc := range map[string]struct {
		clientID string
		edit     func(q url.Values)
		status   int
	}{
		"unregistered callback":   {id, func(q url.Values) { q.Set("redirect_uri", "https://attacker.example/cb") }, http.StatusBadRequest},
		"out-of-band callback":    {id, func(q url.Values) { q.Set("redirect_uri", "urn:ietf:wg:oauth:2.0:oob") }, http.StatusBadRequest},
		"device callback":         {id, func(q url.Values) { q.Set("redirect_uri", "/device/callback") }, http.StatusBadRequest},
		"no redirect_uris":        {noRedirects, func(q url.Values) { q.Set("redirect_uri", "http://localhost:1234/cb") }, http.StatusBadRequest},
		"document names another":  {mismatch, nil, http.StatusBadRequest},
		"no document":             {f.URL + "/missing.json", nil, http.StatusBadRequest},
		"document unavailable":    {f.URL + "/down.json", nil, http.StatusServiceUnavailable},
		"non-https client id URL": {"http://127.0.0.1/c.json", nil, http.StatusBadRequest},
	} {
		t.Run("displayed: "+name, func(t *testing.T) {
			resp := request(tc.clientID, tc.edit)
			require.Equal(t, tc.status, resp.StatusCode)
			require.Empty(t, resp.Header.Get("Location"), "never redirected to an unverified callback")
		})
	}

	for name, tc := range map[string]struct {
		clientID string
		edit     func(q url.Values)
		want     string
	}{
		"no PKCE":                  {id, func(q url.Values) { q.Del("code_challenge"); q.Del("code_challenge_method") }, "invalid_request"},
		"plain PKCE":               {id, func(q url.Values) { q.Set("code_challenge_method", "plain") }, "invalid_request"},
		"grant not declared":       {refreshOnly, nil, "unauthorized_client"},
		"implicit response type":   {id, func(q url.Values) { q.Set("response_type", "id_token"); q.Set("nonce", "n") }, "unsupported_response_type"},
		"scope outside the policy": {id, func(q url.Values) { q.Set("scope", "openid unknown.scope") }, "invalid_scope"},
	} {
		t.Run("redirected: "+name, func(t *testing.T) {
			resp := request(tc.clientID, tc.edit)
			require.Equal(t, http.StatusSeeOther, resp.StatusCode)
			loc, err := url.Parse(resp.Header.Get("Location"))
			require.NoError(t, err)
			require.Equal(t, "client.example", loc.Host)
			params := loc.Query()
			require.Equal(t, tc.want, params.Get("error"), params.Get("error_description"))
			require.Equal(t, "st", params.Get("state"))
		})
	}
}

// TestCIMDLoopbackRedirect: a native metadata client registers its loopback
// redirect without a port and may use any port (RFC 8252 §7.3), nothing
// else.
func TestCIMDLoopbackRedirect(t *testing.T) {
	f := newCIMDFixture(t)
	httpServer, s := newTestServer(t, enableCIMD(f))
	defer httpServer.Close()
	issuer := s.issuerURL.String()
	id := f.serveJSON(t, "/native.json", map[string]any{
		"client_id": f.URL + "/native.json", "client_name": "CLI", "redirect_uris": []string{"http://127.0.0.1/callback"},
	})
	c := browserFor(t, httpServer.Client().Transport, issuer)

	authURL, _ := metadataAuthURL(issuer, id, "http://127.0.0.1:49152/callback", "openid")
	loc, page := consentAndAuthorize(t, c, authURL)
	// The redirect host is shown clearly, here with its scheme, and a
	// loopback redirect is warned about.
	require.Contains(t, page, "data-redirect-host>127.0.0.1:49152<")
	require.Contains(t, page, "data-redirect-scheme>http<")
	require.Contains(t, page, "data-loopback-warning")
	require.Equal(t, "127.0.0.1:49152", loc.Host)
	require.Equal(t, "/callback", loc.Path)
	require.NotEmpty(t, loc.Query().Get("code"))

	for _, bad := range []string{"http://127.0.0.1:49152/other", "http://localhost:49152/callback", "https://127.0.0.1:49152/callback", "http://127.0.0.2:49152/callback"} {
		authURL, _ := metadataAuthURL(issuer, id, bad, "openid")
		resp, err := c.Get(authURL)
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, bad)
	}
}

// TestCIMDConsentPageUnavailable: when the document of a metadata client
// becomes unavailable between /auth and the consent page, and no cached copy
// may be used, the page answers 503 with Retry-After, not 500.
func TestCIMDConsentPageUnavailable(t *testing.T) {
	f := newCIMDFixture(t)
	httpServer, s := newTestServer(t, func(c *Config) {
		enableCIMDUncached(f)(c)
		c.ClientMetadata.MaxStale = time.Nanosecond
	})
	defer httpServer.Close()
	issuer := s.issuerURL.String()
	id := f.serveJSON(t, "/flaky.json", cimdDoc(f.URL+"/flaky.json", nil))
	c := browserFor(t, httpServer.Client().Transport, issuer)
	next := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if strings.HasSuffix(req.URL.Path, "/approval") {
			return http.ErrUseLastResponse
		}
		return next(req, via)
	}
	authURL, _ := metadataAuthURL(issuer, id, cimdRedirect, "openid")
	resp, err := c.Get(authURL)
	require.NoError(t, err)
	resp.Body.Close()
	approval, err := resp.Location()
	require.NoError(t, err)
	require.True(t, strings.HasSuffix(approval.Path, "/approval"), approval.String())

	f.set("/flaky.json", func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) })
	resp, err = c.Get(approval.String())
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	require.Equal(t, "30", resp.Header.Get("Retry-After"))
}

// TestCIMDReservedTrustedServers: the identifiers of ID-JAG audiences are
// reserved (CIMD draft-03 §10.1) and never fetched.
func TestCIMDReservedTrustedServers(t *testing.T) {
	ids := trustedServerIDs(Config{IDJAG: &grants.IDJAGConfig{
		Policies: map[string]grants.IDJAGPolicy{"c": {AllowedAudiences: []string{"https://as.example.com/oauth"}}},
	}})
	require.Equal(t, []string{"https://as.example.com/oauth"}, ids)

	f := newCIMDFixture(t)
	audience := f.URL + "/as.json"
	httpServer, s := newTestServer(t, func(c *Config) {
		enableCIMD(f)(c)
		c.IDJAG = &grants.IDJAGConfig{Policies: map[string]grants.IDJAGPolicy{"c": {AllowedAudiences: []string{audience}}}}
	})
	defer httpServer.Close()
	f.serveJSON(t, "/as.json", cimdDoc(audience, nil))
	authURL, _ := metadataAuthURL(s.issuerURL.String(), audience, cimdRedirect, "openid")
	resp, err := browserFor(t, httpServer.Client().Transport, s.issuerURL.String()).Get(authURL)
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Zero(t, f.count("/as.json"), "not fetched")
}

// TestCIMDClientSourceBinding: codes and refresh tokens are bound to the
// source of the client they were issued to, so a registered client that
// takes over a metadata client's URL, or the other way round, redeems
// nothing.
func TestCIMDClientSourceBinding(t *testing.T) {
	f := newCIMDFixture(t)
	httpServer, s := newTestServer(t, enableCIMD(f))
	defer httpServer.Close()

	t.Run("a registered client does not redeem a metadata client's grants", func(t *testing.T) {
		id := f.serveJSON(t, "/taken-over.json", cimdDoc(f.URL+"/taken-over.json", metadataGrants))
		code, verifier := seedCode(t, s.storage, id)
		pending, pendingVerifier := seedCode(t, s.storage, id)
		status, body := token(t, s, codeForm(url.Values{"client_id": {id}}, code, verifier))
		require.Equal(t, http.StatusOK, status, body)
		refresh := body["refresh_token"].(string)

		require.NoError(t, s.storage.CreateClient(t.Context(), storage.Client{ID: id, Secret: "s", RedirectURIs: []string{cimdRedirect}}))
		registered := func() url.Values { return url.Values{"client_id": {id}, "client_secret": {"s"}} }
		status, body = token(t, s, codeForm(registered(), pending, pendingVerifier))
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "invalid_grant", body["error"])
		status, body = token(t, s, refreshForm(registered(), refresh))
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "invalid_grant", body["error"])
	})

	t.Run("a metadata client does not redeem a registered client's code", func(t *testing.T) {
		id := f.URL + "/was-registered.json"
		code, verifier := seedCodeFor(t, s.storage, id, "")
		f.serveJSON(t, "/was-registered.json", cimdDoc(id, metadataGrants))
		status, body := token(t, s, codeForm(url.Values{"client_id": {id}}, code, verifier))
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "invalid_grant", body["error"])
	})
}

// TestCIMDIdentityMismatch: while a client's document names another client,
// the client is refused; nothing issued before is revoked, so its grants work
// again once the document is valid again (revocation is a follow-up).
func TestCIMDIdentityMismatch(t *testing.T) {
	f := newCIMDFixture(t)
	httpServer, s := newTestServer(t, enableCIMDUncached(f))
	defer httpServer.Close()
	id := f.serveJSON(t, "/mismatch.json", cimdDoc(f.URL+"/mismatch.json", metadataGrants))
	code, verifier := seedCode(t, s.storage, id)
	status, body := token(t, s, codeForm(url.Values{"client_id": {id}}, code, verifier))
	require.Equal(t, http.StatusOK, status, body)
	refresh := body["refresh_token"].(string)

	f.serveJSON(t, "/mismatch.json", cimdDoc("https://elsewhere.example.com/agent.json", metadataGrants))
	status, body = token(t, s, refreshForm(url.Values{"client_id": {id}}, refresh))
	require.Equal(t, http.StatusUnauthorized, status)
	require.Equal(t, "invalid_client", body["error"])
	require.Equal(t, false, introspect(t, s, refresh))

	f.serveJSON(t, "/mismatch.json", cimdDoc(id, metadataGrants))
	status, body = token(t, s, refreshForm(url.Values{"client_id": {id}}, refresh))
	require.Equal(t, http.StatusOK, status, body)
}

// TestCIMDConsent: consent for a metadata client is recorded under its
// document version: a change of what the user consented to (callbacks, name)
// asks again, other changes do not, and revoking the client's consent covers
// every version.
func TestCIMDConsent(t *testing.T) {
	setSessionsEnabled(t, true)
	f := newCIMDFixture(t)
	httpServer, s := newTestServer(t, enableCIMDUncached(f))
	defer httpServer.Close()
	issuer := s.issuerURL.String()
	ctx := t.Context()
	id := f.serveJSON(t, "/consent.json", cimdDoc(f.URL+"/consent.json", nil))
	c := browserFor(t, httpServer.Client().Transport, issuer)
	start := func() *http.Response {
		authURL, _ := metadataAuthURL(issuer, id, cimdRedirect, "openid", "email")
		resp, err := c.Get(authURL)
		require.NoError(t, err)
		resp.Body.Close()
		return resp
	}
	keys := func() []string {
		ui, err := s.storage.GetUserIdentity(ctx, cimdUserID, "mock")
		require.NoError(t, err)
		var out []string
		for k := range ui.Consents {
			if strings.HasPrefix(k, id) {
				out = append(out, k)
			}
		}
		return out
	}

	authURL, _ := metadataAuthURL(issuer, id, cimdRedirect, "openid", "email")
	consentAndAuthorize(t, c, authURL)
	first := keys()
	require.Len(t, first, 1)
	require.True(t, strings.HasPrefix(first[0], id+"#"), "keyed by the document version")
	require.Equal(t, http.StatusSeeOther, start().StatusCode, "the same document reuses the consent")

	f.serveJSON(t, "/consent.json", cimdDoc(id, map[string]any{"software_version": "2.0"}))
	require.Equal(t, http.StatusSeeOther, start().StatusCode, "an unrelated change does not ask again")

	f.serveJSON(t, "/consent.json", cimdDoc(id, map[string]any{"redirect_uris": []string{cimdRedirect, "https://client.example/other"}}))
	require.Equal(t, "/approval", start().Request.URL.Path, "a new redirect URI asks again")
	authURL, _ = metadataAuthURL(issuer, id, cimdRedirect, "openid", "email")
	consentAndAuthorize(t, c, authURL)
	require.Len(t, keys(), 2)

	f.serveJSON(t, "/consent.json", cimdDoc(id, map[string]any{"client_name": "Renamed", "redirect_uris": []string{cimdRedirect, "https://client.example/other"}}))
	require.Equal(t, "/approval", start().Request.URL.Path, "a new name asks again")

	// openid alone needs no recorded scope, but a metadata client needs a
	// recorded decision: a new client is asked although the user is known.
	openidOnly := f.serveJSON(t, "/openid-only.json", cimdDoc(f.URL+"/openid-only.json", nil))
	authURL, _ = metadataAuthURL(issuer, openidOnly, cimdRedirect, "openid")
	consentAndAuthorize(t, c, authURL)
	authURL, _ = metadataAuthURL(issuer, openidOnly, cimdRedirect, "openid")
	resp0, err := c.Get(authURL)
	require.NoError(t, err)
	resp0.Body.Close()
	require.Equal(t, http.StatusSeeOther, resp0.StatusCode, "then reused")

	// A loopback callback proves no application (RFC 8252 §8.6): asked
	// every time.
	native := f.serveJSON(t, "/native-consent.json", map[string]any{
		"client_id": f.URL + "/native-consent.json", "redirect_uris": []string{"http://127.0.0.1/callback"},
	})
	for range 2 {
		authURL, _ = metadataAuthURL(issuer, native, "http://127.0.0.1:49152/callback", "openid")
		consentAndAuthorize(t, c, authURL)
	}

	t.Setenv("DEX_"+strings.ToUpper(featureflags.APISessionsIdentitiesCRUD.Name), "true")
	resp, err := apiserver.NewAPI(s.storage, s.logger, "test", nil, nil, nil).RevokeConsent(ctx, &api.RevokeConsentReq{UserId: cimdUserID, ConnectorId: "mock", ClientId: id})
	require.NoError(t, err)
	require.False(t, resp.NotFound)
	require.Empty(t, keys(), "every document version is revoked")
}

// TestCIMDConsentPinnedToShownVersion: the approval records consent only for
// the document version the page showed (CIMD draft-03 §10.5), and the
// response goes only to a redirect URI the current document lists.
func TestCIMDConsentPinnedToShownVersion(t *testing.T) {
	f := newCIMDFixture(t)
	httpServer, s := newTestServer(t, enableCIMDUncached(f))
	defer httpServer.Close()
	issuer := s.issuerURL.String()
	const second = "https://client.example/second"
	id := f.serveJSON(t, "/pinned.json", cimdDoc(f.URL+"/pinned.json", nil))
	c := browserFor(t, httpServer.Client().Transport, issuer)
	noFollow := &http.Client{Transport: c.Transport, Jar: c.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	versionRE := regexp.MustCompile(`name="client_version" value="([0-9a-f]+)"`)

	showPage := func() (*url.URL, string) {
		authURL, _ := metadataAuthURL(issuer, id, cimdRedirect, "openid")
		resp, err := c.Get(authURL)
		require.NoError(t, err)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		require.True(t, strings.HasSuffix(resp.Request.URL.Path, "/approval"), resp.Request.URL.String())
		m := versionRE.FindSubmatch(body)
		require.NotNil(t, m, "the approval form names the document version")
		return resp.Request.URL, string(m[1])
	}
	approve := func(page *url.URL, version string) *http.Response {
		resp, err := noFollow.PostForm(page.String(), url.Values{"req": {page.Query().Get("req")}, "approval": {"approve"}, "client_version": {version}})
		require.NoError(t, err)
		resp.Body.Close()
		return resp
	}

	// The document changes while the page is shown: the page is shown again.
	page, shown := showPage()
	f.serveJSON(t, "/pinned.json", cimdDoc(f.URL+"/pinned.json", map[string]any{"redirect_uris": []string{cimdRedirect, second}}))
	resp := approve(page, shown)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	loc, err := resp.Location()
	require.NoError(t, err)
	require.Equal(t, page.Path, loc.Path, "back to the approval page")

	// The shown version is approved.
	page, shown = showPage()
	resp = approve(page, shown)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	loc, err = resp.Location()
	require.NoError(t, err)
	require.NotEqual(t, page.Path, loc.Path, "on to the authorization response")

	// The document drops the request's redirect URI while the page is shown.
	page, _ = showPage()
	f.serveJSON(t, "/pinned.json", cimdDoc(f.URL+"/pinned.json", map[string]any{"redirect_uris": []string{second}}))
	resp = approve(page, "")
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// TestCIMDTransientOutageKeepsGrants: an unavailable document revokes
// nothing. A replica with the document cached uses it; one without fails the
// request with 503 and consumes nothing; introspection keeps the token
// active.
func TestCIMDTransientOutageKeepsGrants(t *testing.T) {
	f := newCIMDFixture(t)
	shared := memory.New(newLogger(t))
	sig, err := signer.NewMockSigner(testKey)
	require.NoError(t, err)
	httpA, a := newTestServer(t, func(c *Config) {
		c.Storage, c.Signer = shared, sig
		enableCIMDUncached(f)(c)
	})
	defer httpA.Close()
	id := f.serveJSON(t, "/flaky.json", cimdDoc(f.URL+"/flaky.json", metadataGrants))

	authURL, verifier := metadataAuthURL(httpA.URL, id, cimdRedirect, "openid", "offline_access")
	loc, _ := consentAndAuthorize(t, browserFor(t, httpA.Client().Transport, httpA.URL), authURL)
	status, body := token(t, a, codeForm(url.Values{"client_id": {id}}, loc.Query().Get("code"), verifier))
	require.Equal(t, http.StatusOK, status, body)
	access, refresh := body["access_token"].(string), body["refresh_token"].(string)

	f.set("/flaky.json", func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) })
	status, body = token(t, a, refreshForm(url.Values{"client_id": {id}}, refresh))
	require.Equal(t, http.StatusOK, status, "the cached document is used: %v", body)
	refresh = body["refresh_token"].(string)

	// Another replica, whose resolver has no document cached.
	httpB, b := newTestServerWith(t, nil, func(c *Config) {
		c.Storage, c.Signer, c.Issuer = shared, sig, httpA.URL
		enableCIMDUncached(f)(c)
	})
	defer httpB.Close()
	status, body = token(t, b, refreshForm(url.Values{"client_id": {id}}, refresh))
	require.Equal(t, http.StatusServiceUnavailable, status)
	require.Equal(t, "temporarily_unavailable", body["error"])
	require.Equal(t, true, introspect(t, b, access))
	require.Equal(t, true, introspect(t, b, refresh))

	f.serveJSON(t, "/flaky.json", cimdDoc(id, metadataGrants))
	status, body = token(t, b, refreshForm(url.Values{"client_id": {id}}, refresh))
	require.Equal(t, http.StatusOK, status, "the refresh token survived the outage: %v", body)
}

// TestCIMDAuthenticationDowngrade: grants of a confidential metadata client
// are bound to its being confidential: once its document makes it public,
// its refresh token is neither redeemable with client_id alone nor active.
func TestCIMDAuthenticationDowngrade(t *testing.T) {
	f := newCIMDFixture(t)
	httpServer, s := newTestServer(t, enableCIMDUncached(f))
	defer httpServer.Close()
	issuer := s.issuerURL.String()
	id := f.URL + "/downgrade.json"
	key := newKeyClient(t, id)
	f.serveJSON(t, "/downgrade-jwks.json", key.jwks(t))
	keyed := cimdDoc(id, map[string]any{
		"grant_types":                     []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_method":      "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"jwks_uri":                        f.URL + "/downgrade-jwks.json",
	})
	f.serveJSON(t, "/downgrade.json", keyed)

	authURL, verifier := metadataAuthURL(issuer, id, cimdRedirect, "openid", "offline_access")
	loc, _ := consentAndAuthorize(t, browserFor(t, httpServer.Client().Transport, issuer), authURL)
	status, body := token(t, s, codeForm(assertionParams(key.assertion(t, issuer)), loc.Query().Get("code"), verifier))
	require.Equal(t, http.StatusOK, status, body)
	refresh := body["refresh_token"].(string)
	require.Equal(t, true, introspect(t, s, refresh))

	f.serveJSON(t, "/downgrade.json", cimdDoc(id, metadataGrants))
	status, body = token(t, s, refreshForm(url.Values{"client_id": {id}}, refresh))
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invalid_grant", body["error"])
	require.Equal(t, false, introspect(t, s, refresh), "not redeemable by the public client")

	// Restored, the confidential client refreshes again.
	f.serveJSON(t, "/downgrade.json", keyed)
	status, body = token(t, s, refreshForm(assertionParams(key.assertion(t, issuer)), refresh))
	require.Equal(t, http.StatusOK, status, body)
	require.Equal(t, true, introspect(t, s, body["refresh_token"].(string)))

	// A terminally invalid document makes its refresh tokens inactive.
	f.set("/downgrade.json", func(w http.ResponseWriter) { w.WriteHeader(http.StatusNotFound) })
	require.Equal(t, false, introspect(t, s, body["refresh_token"].(string)))
}

// TestCIMDLogoutRedirect: a metadata client's post_logout_redirect_uris are
// honored at logout like a registered client's (RP-Initiated Logout §3).
func TestCIMDLogoutRedirect(t *testing.T) {
	setSessionsEnabled(t, true)
	f := newCIMDFixture(t)
	httpServer, s := newTestServer(t, enableCIMD(f))
	defer httpServer.Close()
	issuer := s.issuerURL.String()
	const bye = "https://client.example/bye"
	id := f.serveJSON(t, "/logout.json", cimdDoc(f.URL+"/logout.json", map[string]any{"post_logout_redirect_uris": []string{bye}}))
	c := browserFor(t, httpServer.Client().Transport, issuer)
	authURL, verifier := metadataAuthURL(issuer, id, cimdRedirect, "openid")
	loc, _ := consentAndAuthorize(t, c, authURL)
	status, body := token(t, s, codeForm(url.Values{"client_id": {id}}, loc.Query().Get("code"), verifier))
	require.Equal(t, http.StatusOK, status, body)
	idToken, _ := body["id_token"].(string)
	require.NotEmpty(t, idToken)

	noFollow := &http.Client{Transport: c.Transport, Jar: c.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	logout := func(redirect string) *http.Response {
		resp, err := noFollow.Get(issuer + "/logout?" + url.Values{"id_token_hint": {idToken}, "post_logout_redirect_uri": {redirect}, "state": {"s"}}.Encode())
		require.NoError(t, err)
		resp.Body.Close()
		return resp
	}
	require.Equal(t, http.StatusBadRequest, logout("https://client.example/elsewhere").StatusCode)
	resp := logout(bye)
	require.Contains(t, []int{http.StatusFound, http.StatusSeeOther}, resp.StatusCode)
	require.True(t, strings.HasPrefix(resp.Header.Get("Location"), bye), resp.Header.Get("Location"))
}
