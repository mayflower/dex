package server

// Client ID Metadata Document clients (mayflower/dex#7) through the real
// authentication consumer: documents are served over TLS by an HTTP fixture,
// resolved by the CIMD resolver and authenticated at the token endpoint.
// These tests seed authorization codes in storage; the interactive flow
// (mayflower/dex#21) is in server_cimd_flow_test.go.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/dexidp/dex/pkg/httpclient"
	"github.com/dexidp/dex/server/cimd"
	"github.com/dexidp/dex/server/clientlookup"
	"github.com/dexidp/dex/server/lifecycle"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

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

// enableCIMD turns the internal metadata hook on, trusting the fixture's
// loopback TLS server (the development exception of draft-03 §10.7).
func enableCIMD(f *cimdFixture) func(c *Config) {
	return func(c *Config) {
		pool := f.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
		c.ClientMetadata = &cimd.Resolver{
			HTTPClient: cimd.NewHTTPClient(httpclient.RestrictedOptions{RootCAs: pool, AllowLoopback: true}),
			// No grant is enabled by default (see cimd.DefaultGrantTypes).
			Policy: cimd.Policy{GrantTypes: []string{"authorization_code", "refresh_token"}},
		}
	}
}

// confidentialBinding is the binding of a private_key_jwt metadata client.
var confidentialBinding = clientlookup.Binding(clientlookup.Provenance{Source: clientlookup.SourceMetadataDocument}, false)

// seedCode stores an authorization code issued to the public metadata client
// clientID with an S256 challenge and returns the code and its verifier.
func seedCode(t *testing.T, s storage.Storage, clientID string) (string, string) {
	return seedCodeFor(t, s, clientID, string(clientlookup.SourceMetadataDocument), "mock")
}

// seedCodeFor stores an authorization code issued to clientID of the given
// source (empty: a registered client) through connector connID.
func seedCodeFor(t *testing.T, s storage.Storage, clientID, source, connID string) (string, string) {
	verifier := oauth2.GenerateVerifier()
	sum := sha256.Sum256([]byte(verifier))
	code := storage.NewID()
	require.NoError(t, s.CreateAuthCode(t.Context(), storage.AuthCode{
		ID: code, ClientID: clientID, ClientSource: source, RedirectURI: interopRedirect, Scopes: []string{"openid", "offline_access"},
		ConnectorID: connID, Claims: storage.Claims{UserID: "1", Username: "jane", Email: "jane@example.com", EmailVerified: true},
		// Issued now (ExchangeAuthCode derives the issue time from the expiry).
		Expiry: time.Now().Add(tokens.AuthCodeLifetime),
		PKCE:   storage.PKCE{CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256"},
	}))
	if source != "" {
		// As /auth does when it issues a code to a metadata client.
		require.NoError(t, lifecycle.RecordIssued(t.Context(), s, storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: clientID}, time.Now()))
	}
	return code, verifier
}

func cimdDoc(id string, extra map[string]any) map[string]any {
	doc := map[string]any{"client_id": id, "client_name": "Agent", "redirect_uris": []string{interopRedirect}}
	for k, v := range extra {
		doc[k] = v
	}
	return doc
}

func TestInteropCIMDClientAuthentication(t *testing.T) {
	f := newCIMDFixture(t)
	e := newInteropEnv(t, enableCIMD(f))
	tokenURL := e.provider.Endpoint().TokenURL

	t.Run("public client: code redemption and refresh with client_id only", func(t *testing.T) {
		id := f.serveJSON(t, "/public.json", cimdDoc(f.URL+"/public.json", map[string]any{
			"grant_types": []string{"authorization_code", "refresh_token"},
		}))
		code, verifier := seedCode(t, e.server.storage, id)
		conf := e.oauth2Config(id, "", oauth2.AuthStyleInParams, oidc.ScopeOpenID, oidc.ScopeOfflineAccess)
		tok, err := conf.Exchange(e.ctx, code, oauth2.VerifierOption(verifier))
		require.NoError(t, err)
		idToken, err := e.provider.Verifier(&oidc.Config{ClientID: id}).Verify(e.ctx, tok.Extra("id_token").(string))
		require.NoError(t, err)
		require.Equal(t, []string{id}, idToken.Audience)

		refreshed, err := conf.TokenSource(e.ctx, &oauth2.Token{RefreshToken: tok.RefreshToken}).Token()
		require.NoError(t, err)
		require.NotEqual(t, tok.RefreshToken, refreshed.RefreshToken)
		require.Equal(t, int32(1), f.count("/public.json"), "the document is cached")
	})

	t.Run("public client presenting credentials is rejected", func(t *testing.T) {
		id := f.URL + "/public.json"
		code, verifier := seedCode(t, e.server.storage, id)
		key := newKeyClient(t, id)
		form := assertionParams(key.assertion(t, e.issuer))
		form.Set("grant_type", "authorization_code")
		form.Set("code", code)
		form.Set("code_verifier", verifier)
		form.Set("redirect_uri", interopRedirect)
		status, body := postForm(t, e.client, tokenURL, form)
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
		code, verifier := seedCode(t, e.server.storage, id)
		conf := e.oauth2Config(id, "", oauth2.AuthStyleInParams, oidc.ScopeOpenID)
		_, err := conf.Exchange(e.ctx, code, oauth2.VerifierOption(verifier))
		require.Equal(t, "invalid_client", retrieveErrorCode(t, err))

		code, verifier = seedCodeFor(t, e.server.storage, id, confidentialBinding, "mock")
		opts := append(assertionOptions(key.assertion(t, e.issuer)), oauth2.VerifierOption(verifier))
		tok, err := conf.Exchange(e.ctx, code, opts...)
		require.NoError(t, err)
		require.NotEmpty(t, tok.RefreshToken)
		require.Equal(t, int32(1), f.count("/keyed-jwks.json"), "keys fetched through the metadata key resolver")
	})

	t.Run("effective restrictions survive resolution", func(t *testing.T) {
		id := f.URL + "/code-only.json"
		f.serveJSON(t, "/code-only.json", cimdDoc(id, map[string]any{
			"grant_types": []string{"authorization_code", "client_credentials"},
		}))
		code, verifier := seedCode(t, e.server.storage, id)
		conf := e.oauth2Config(id, "", oauth2.AuthStyleInParams, oidc.ScopeOpenID, oidc.ScopeOfflineAccess)
		tok, err := conf.Exchange(e.ctx, code, oauth2.VerifierOption(verifier))
		require.NoError(t, err)
		require.Empty(t, tok.RefreshToken, "no refresh token for a client that may not refresh, despite offline_access")

		// refresh_token is not declared; client_credentials is declared but
		// not supported for metadata clients.
		status, body := postForm(t, e.client, tokenURL, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}, "client_id": {id}})
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "unauthorized_client", body["error"])
		status, body = postForm(t, e.client, tokenURL, url.Values{"grant_type": {"client_credentials"}, "client_id": {id}})
		require.NotEqual(t, http.StatusOK, status)
		require.Contains(t, []string{"unauthorized_client", "invalid_client"}, body["error"])
	})

	t.Run("registered clients take precedence", func(t *testing.T) {
		id := f.URL + "/registered.json"
		require.NoError(t, e.server.storage.CreateClient(t.Context(), storage.Client{ID: id, Secret: "registered-secret", RedirectURIs: []string{interopRedirect}}))
		f.serveJSON(t, "/registered.json", cimdDoc(id, nil))
		code, verifier := seedCodeFor(t, e.server.storage, id, "", "mock")
		conf := e.oauth2Config(id, "registered-secret", oauth2.AuthStyleInHeader, oidc.ScopeOpenID)
		_, err := conf.Exchange(e.ctx, code, oauth2.VerifierOption(verifier))
		require.NoError(t, err)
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
				code, verifier := seedCode(t, e.server.storage, id)
				_, err := e.oauth2Config(id, "", oauth2.AuthStyleInParams).Exchange(e.ctx, code, oauth2.VerifierOption(verifier))
				require.Equal(t, "invalid_client", retrieveErrorCode(t, err))
			})
		}
	})

	t.Run("temporary outage without a cached document is 503", func(t *testing.T) {
		f.set("/down.json", func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) })
		status, body := postForm(t, e.client, tokenURL, url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "client_id": {f.URL + "/down.json"}})
		require.Equal(t, http.StatusServiceUnavailable, status)
		require.Equal(t, "temporarily_unavailable", body["error"])
	})
}

func TestCIMDKeyURLsAreRestricted(t *testing.T) {
	f := newCIMDFixture(t)
	httpServer, s := newTestServer(t, func(c *Config) {
		c.Now = time.Now
		enableCIMD(f)(c)
	})
	defer httpServer.Close()
	// The key URL names a link-local address: the metadata key resolver
	// refuses it, although the document resolver may reach the fixture.
	id := f.URL + "/ssrf.json"
	key := newKeyClient(t, id)
	f.serveJSON(t, "/ssrf.json", cimdDoc(id, map[string]any{
		"token_endpoint_auth_method": "private_key_jwt",
		"jwks_uri":                   "https://169.254.169.254/latest/meta-data/jwks",
	}))
	code, verifier := seedCode(t, s.storage, id)
	form := assertionParams(key.assertion(t, s.issuerURL.String()))
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("code_verifier", verifier)
	form.Set("redirect_uri", interopRedirect)
	status, body := postForm(t, httpServer.Client(), httpServer.URL+"/token", form)
	require.Equal(t, http.StatusUnauthorized, status)
	require.Equal(t, "invalid_client", body["error"])
}

func TestCIMDDisabledByDefault(t *testing.T) {
	f := newCIMDFixture(t)
	httpServer, s := newTestServer(t, func(c *Config) { c.Now = time.Now })
	defer httpServer.Close()
	id := f.serveJSON(t, "/c.json", cimdDoc(f.URL+"/c.json", nil))
	code, verifier := seedCode(t, s.storage, id)
	status, body := postForm(t, httpServer.Client(), httpServer.URL+"/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier},
		"redirect_uri": {interopRedirect}, "client_id": {id},
	})
	require.Equal(t, http.StatusUnauthorized, status)
	require.Equal(t, "invalid_client", body["error"])
	require.Zero(t, f.count("/c.json"))

	// Disabled, it is not advertised.
	resp, err := httpServer.Client().Get(httpServer.URL + "/.well-known/openid-configuration")
	require.NoError(t, err)
	defer resp.Body.Close()
	var doc map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&doc))
	require.NotContains(t, doc, "client_id_metadata_document_supported")
}

func TestAuditCIMDClient(t *testing.T) {
	f := newCIMDFixture(t)
	log := &auditLog{}
	httpServer, s := newTestServer(t, func(c *Config) {
		auditConfig(log, nil)(c)
		enableCIMD(f)(c)
	})
	defer httpServer.Close()
	id := f.serveJSON(t, "/audited.json", cimdDoc(f.URL+"/audited.json", nil))
	code, verifier := seedCode(t, s.storage, id)
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {interopRedirect}, "client_id": {id}}
	require.Equal(t, http.StatusOK, auditPostToken(s, form, "", "").Code)

	events := log.only(t, "token")
	require.Len(t, events, 1)
	client := events[0]["client"].(map[string]any)
	require.Equal(t, id, client["id"])
	require.Equal(t, "metadata_document", client["source"])
	require.Equal(t, false, client["authenticated"])
}
