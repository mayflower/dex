package cimd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/pkg/httpclient"
	"github.com/dexidp/dex/server/clientlookup"
)

func TestValidateIdentifier(t *testing.T) {
	for id, ok := range map[string]bool{
		"https://app.example.com/client.json":                                 true,
		"https://app.example.com:8443/client":                                 true,
		"https://app.example.com/a/b/c":                                       true,
		"https://app.example.com/%7Euser/client":                              true,
		"http://app.example.com/client":                                       false,
		"HTTPS://app.example.com/client":                                      false,
		"https://app.example.com":                                             false,
		"https://app.example.com/":                                            false,
		"https://user@app.example.com/client":                                 false,
		"https://user:pw@app.example.com/client":                              false,
		"https://app.example.com/client#frag":                                 false,
		"https://app.example.com/client?x=1":                                  false,
		"https://app.example.com/./client":                                    false,
		"https://app.example.com/a/../client":                                 false,
		"https://app.example.com/a/%2e%2e/client":                             false,
		"https://app.example.com/a/%2E/client":                                false,
		"https:///client":                                                     false,
		"https://app.example.com/cli ent":                                     false,
		"https://app.example.com/clïent":                                      false,
		"https://[fe80::1%25eth0]/client":                                     false,
		"https://[64:ff9b::a00:1%25x]:6379/c":                                 false,
		"https://app.example.com:65535/client":                                true,
		"https://app.example.com:99999/client":                                false,
		"https://app.example.com:0/client":                                    false,
		"https://app.example.com:/client":                                     false,
		"https://app.example.com/" + strings.Repeat("a", MaxIdentifierLength): false,
	} {
		err := ValidateIdentifier(id)
		require.Equal(t, ok, err == nil, "%s: %v", id, err)
	}
}

// fixture serves metadata documents over TLS.
type fixture struct {
	*httptest.Server
	mu      sync.Mutex
	docs    map[string]func(w http.ResponseWriter, r *http.Request)
	fetches atomic.Int32
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{docs: map[string]func(http.ResponseWriter, *http.Request){}}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.fetches.Add(1)
		f.mu.Lock()
		h := f.docs[r.URL.Path]
		f.mu.Unlock()
		if h == nil {
			http.NotFound(w, r)
			return
		}
		h(w, r)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fixture) url(path string) string { return f.URL + path }

func (f *fixture) handle(path string, h func(w http.ResponseWriter, r *http.Request)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.docs[path] = h
}

// serve publishes doc (with client_id set to the URL unless present) with
// optional headers.
func (f *fixture) serve(t *testing.T, path string, doc map[string]any, headers ...string) {
	if _, ok := doc["client_id"]; !ok {
		doc["client_id"] = f.url(path)
	}
	body, err := json.Marshal(doc)
	require.NoError(t, err)
	f.handle(path, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		for i := 0; i+1 < len(headers); i += 2 {
			w.Header().Set(headers[i], headers[i+1])
		}
		w.Write(body)
	})
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newResolver(t *testing.T, f *fixture) (*Resolver, *clock) {
	pool := f.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	c := &clock{now: time.Now()}
	return &Resolver{
		HTTPClient: NewHTTPClient(httpclient.RestrictedOptions{RootCAs: pool, AllowLoopback: true}),
		Issuer:     "https://dex.example.com",
		Policy:     Policy{GrantTypes: []string{"authorization_code", "refresh_token"}},
		Now:        c.Now,
	}, c
}

const testJWKS = `{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}`

func publicDoc() map[string]any {
	return map[string]any{"client_name": "Example", "redirect_uris": []string{"https://app.example.com/cb"}}
}

func requireTerminal(t *testing.T, err error, reason string) {
	t.Helper()
	var lerr *clientlookup.Error
	require.ErrorAs(t, err, &lerr)
	require.Equal(t, clientlookup.Terminal, lerr.Kind, lerr.Error())
	require.Equal(t, reason, lerr.Reason, lerr.Error())
}

func TestResolveDocument(t *testing.T) {
	f := newFixture(t)
	r, _ := newResolver(t, f)
	ctx := t.Context()

	t.Run("public client", func(t *testing.T) {
		f.serve(t, "/public", publicDoc())
		c, err := r.Resolve(ctx, f.url("/public"))
		require.NoError(t, err)
		require.Equal(t, f.url("/public"), c.ID)
		require.True(t, c.Public)
		require.Equal(t, "Example", c.Name)
		require.Equal(t, []string{"https://app.example.com/cb"}, c.RedirectURIs)
		require.Equal(t, []string{"none"}, c.AuthMethods())
		require.Equal(t, clientlookup.SourceMetadataDocument, c.Provenance.Source)
		require.Equal(t, f.url("/public"), c.Provenance.URL)
		require.Equal(t, []string{"authorization_code"}, c.Restrictions.GrantTypes)
		require.Equal(t, []string{"code"}, c.Restrictions.ResponseTypes)
		require.NotEmpty(t, c.Provenance.Digest)
	})

	t.Run("private_key_jwt client", func(t *testing.T) {
		doc := publicDoc()
		doc["token_endpoint_auth_methods_supported"] = []string{"none", "private_key_jwt"}
		doc["jwks"] = json.RawMessage(testJWKS)
		doc["grant_types"] = []string{"authorization_code", "refresh_token", "client_credentials", "urn:example:unknown"}
		f.serve(t, "/keyed", doc)
		c, err := r.Resolve(ctx, f.url("/keyed"))
		require.NoError(t, err)
		require.False(t, c.Public)
		require.Equal(t, []string{"private_key_jwt"}, c.AuthMethods())
		require.Equal(t, []string{"authorization_code", "refresh_token"}, c.Restrictions.GrantTypes,
			"grant types are the intersection with what Dex supports for metadata clients")
	})

	for name, tc := range map[string]struct {
		doc    func() map[string]any
		reason string
	}{
		"client_id mismatch": {func() map[string]any {
			d := publicDoc()
			d["client_id"] = "https://other.example.com/client"
			return d
		}, ReasonIdentityMismatch},
		"client_id with trailing slash": {func() map[string]any {
			d := publicDoc()
			d["client_id"] = f.url("/c") + "/"
			return d
		}, ReasonIdentityMismatch},
		"client_secret": {func() map[string]any {
			d := publicDoc()
			d["client_secret"] = "s"
			return d
		}, ReasonForbiddenProperty},
		"client_secret_expires_at": {func() map[string]any {
			d := publicDoc()
			d["client_secret_expires_at"] = 0
			return d
		}, ReasonForbiddenProperty},
		"secret auth method": {func() map[string]any {
			d := publicDoc()
			d["token_endpoint_auth_method"] = "client_secret_basic"
			return d
		}, ReasonAuthentication},
		"client_secret_jwt": {func() map[string]any {
			d := publicDoc()
			d["token_endpoint_auth_methods_supported"] = []string{"client_secret_jwt"}
			return d
		}, ReasonAuthentication},
		"private_key_jwt without keys": {func() map[string]any {
			d := publicDoc()
			d["token_endpoint_auth_methods_supported"] = []string{"private_key_jwt"}
			return d
		}, ReasonAuthentication},
		"jwks and jwks_uri": {func() map[string]any {
			d := publicDoc()
			d["token_endpoint_auth_methods_supported"] = []string{"private_key_jwt"}
			d["jwks"] = json.RawMessage(testJWKS)
			d["jwks_uri"] = "https://app.example.com/jwks"
			return d
		}, ReasonAuthentication},
		"http jwks_uri": {func() map[string]any {
			d := publicDoc()
			d["token_endpoint_auth_methods_supported"] = []string{"private_key_jwt"}
			d["jwks_uri"] = "http://127.0.0.1/jwks"
			return d
		}, ReasonAuthentication},
		"private key in jwks": {func() map[string]any {
			d := publicDoc()
			d["token_endpoint_auth_methods_supported"] = []string{"private_key_jwt"}
			d["jwks"] = json.RawMessage(`{"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}]}`)
			return d
		}, ReasonAuthentication},
		"only unsupported grant types": {func() map[string]any {
			d := publicDoc()
			d["grant_types"] = []string{"client_credentials"}
			return d
		}, ReasonUnsupportedTypes},
		"only unsupported response types": {func() map[string]any {
			d := publicDoc()
			d["response_types"] = []string{"token"}
			return d
		}, ReasonUnsupportedTypes},
		"no redirect_uris": {func() map[string]any {
			return map[string]any{"client_name": "x"}
		}, ReasonRedirectURIs},
		"redirect_uri with fragment": {func() map[string]any {
			d := publicDoc()
			d["redirect_uris"] = []string{"https://app.example.com/cb#x"}
			return d
		}, ReasonRedirectURIs},
		"relative redirect_uri": {func() map[string]any {
			d := publicDoc()
			d["redirect_uris"] = []string{"/cb"}
			return d
		}, ReasonRedirectURIs},
		"wrong type": {func() map[string]any {
			d := publicDoc()
			d["redirect_uris"] = "https://app.example.com/cb"
			return d
		}, ReasonMalformed},
	} {
		t.Run("rejects "+name, func(t *testing.T) {
			path := "/" + strings.ReplaceAll(name, " ", "-")
			doc := tc.doc()
			if id, ok := doc["client_id"].(string); ok && id == f.url("/c")+"/" {
				doc["client_id"] = f.url(path) + "/"
			}
			f.serve(t, path, doc)
			_, err := r.Resolve(ctx, f.url(path))
			requireTerminal(t, err, tc.reason)
		})
	}

	for name, h := range map[string]struct {
		handler func(w http.ResponseWriter, r *http.Request)
		reason  string
	}{
		"malformed JSON": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"client_id":`))
		}, ReasonMalformed},
		"JSON array": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`[]`))
		}, ReasonMalformed},
		"oversized": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"client_name":"` + strings.Repeat("a", int(DefaultMaxDocumentSize)) + `"}`))
		}, ReasonTooLarge},
		"HTML": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte(`{}`))
		}, ReasonContentType},
		"redirect": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/public", http.StatusFound)
		}, ReasonRedirect},
		"not found": {func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}, ReasonUnexpectedStatus},
	} {
		t.Run("rejects "+name, func(t *testing.T) {
			path := "/" + strings.ReplaceAll(name, " ", "-")
			f.handle(path, h.handler)
			_, err := r.Resolve(ctx, f.url(path))
			requireTerminal(t, err, h.reason)
		})
	}

	t.Run("the default policy allows the code flow and refresh", func(t *testing.T) {
		doc := publicDoc()
		doc["grant_types"] = []string{"authorization_code", "refresh_token"}
		f.serve(t, "/default-policy", doc)
		r2, _ := newResolver(t, f)
		r2.Policy = Policy{}
		c, err := r2.Resolve(ctx, f.url("/default-policy"))
		require.NoError(t, err)
		require.ElementsMatch(t, []string{"authorization_code", "refresh_token"}, c.Restrictions.GrantTypes)

		doc = publicDoc()
		doc["grant_types"] = []string{"client_credentials"}
		f.serve(t, "/default-policy-cc", doc)
		_, err = r2.Resolve(ctx, f.url("/default-policy-cc"))
		requireTerminal(t, err, ReasonUnsupportedTypes)
	})

	t.Run("a resolver without an HTTP client uses the restricted default", func(t *testing.T) {
		r2 := &Resolver{Issuer: "https://dex.example.com"}
		_, err := r2.Resolve(ctx, f.url("/public"))
		requireTerminal(t, err, ReasonDisallowedDestination)
	})

	t.Run("accepts application/*+json", func(t *testing.T) {
		body, _ := json.Marshal(map[string]any{"client_id": f.url("/typed"), "redirect_uris": []string{"https://a.example/cb"}})
		f.handle("/typed", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/client-metadata+json; charset=utf-8")
			w.Write(body)
		})
		_, err := r.Resolve(ctx, f.url("/typed"))
		require.NoError(t, err)
	})

	t.Run("rejects invalid and reserved identifiers without fetching", func(t *testing.T) {
		before := f.fetches.Load()
		_, err := r.Resolve(ctx, f.url("/a/../public"))
		requireTerminal(t, err, ReasonInvalidIdentifier)
		_, err = r.Resolve(ctx, f.url("/public#x"))
		requireTerminal(t, err, ReasonInvalidIdentifier)
		r2, _ := newResolver(t, f)
		r2.Issuer = f.url("/issuer")
		r2.ReservedIdentifiers = []string{f.url("/trusted-as")}
		_, err = r2.Resolve(ctx, f.url("/issuer"))
		requireTerminal(t, err, ReasonReservedIdentifier)
		_, err = r2.Resolve(ctx, f.url("/trusted-as"))
		requireTerminal(t, err, ReasonReservedIdentifier)
		require.Equal(t, before, f.fetches.Load())
	})

	t.Run("refuses special-use destinations", func(t *testing.T) {
		strict := &Resolver{HTTPClient: NewHTTPClient(httpclient.RestrictedOptions{}), Issuer: "https://dex.example.com"}
		_, err := strict.Resolve(ctx, f.url("/public"))
		requireTerminal(t, err, ReasonDisallowedDestination)
		_, err = strict.Resolve(ctx, "https://169.254.169.254/latest/meta-data")
		requireTerminal(t, err, ReasonDisallowedDestination)
		_, err = strict.Resolve(ctx, "https://[::ffff:10.0.0.1]/client")
		requireTerminal(t, err, ReasonDisallowedDestination)
	})

	t.Run("sends no cookies and only needed headers", func(t *testing.T) {
		var got http.Header
		body, _ := json.Marshal(map[string]any{"client_id": f.url("/headers"), "redirect_uris": []string{"https://a.example/cb"}})
		f.handle("/headers", func(w http.ResponseWriter, r *http.Request) {
			got = r.Header.Clone()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Set-Cookie", "tracking=1")
			w.Write(body)
		})
		_, err := r.Resolve(ctx, f.url("/headers"))
		require.NoError(t, err)
		require.Equal(t, "application/json", got.Get("Accept"))
		require.Empty(t, got.Get("Cookie"))
		require.Empty(t, got.Get("Authorization"))
	})
}

func TestResolverCache(t *testing.T) {
	ctx := context.Background()

	t.Run("cache hit, max-age, expiry", func(t *testing.T) {
		f := newFixture(t)
		r, clk := newResolver(t, f)
		f.serve(t, "/c", publicDoc(), "Cache-Control", "max-age=300")
		_, err := r.Resolve(ctx, f.url("/c"))
		require.NoError(t, err)
		_, err = r.Resolve(ctx, f.url("/c"))
		require.NoError(t, err)
		require.Equal(t, int32(1), f.fetches.Load())
		clk.add(299 * time.Second)
		_, err = r.Resolve(ctx, f.url("/c"))
		require.NoError(t, err)
		require.Equal(t, int32(1), f.fetches.Load())
		clk.add(2 * time.Second)
		c, err := r.Resolve(ctx, f.url("/c"))
		require.NoError(t, err)
		require.Equal(t, int32(2), f.fetches.Load())
		require.False(t, c.Provenance.Changed)
	})

	t.Run("lifetime bounds", func(t *testing.T) {
		f := newFixture(t)
		r, clk := newResolver(t, f)
		f.serve(t, "/nostore", publicDoc(), "Cache-Control", "no-store")
		f.serve(t, "/long", publicDoc(), "Cache-Control", "max-age=31536000")
		f.serve(t, "/none", publicDoc())
		for _, p := range []string{"/nostore", "/long", "/none"} {
			_, err := r.Resolve(ctx, f.url(p))
			require.NoError(t, err)
		}
		c, _ := r.Resolve(ctx, f.url("/nostore"))
		require.Equal(t, DefaultMinTTL, c.Provenance.ExpiresAt.Sub(c.Provenance.FetchedAt), "no-store is held for the minimum")
		c, _ = r.Resolve(ctx, f.url("/long"))
		require.Equal(t, DefaultMaxTTL, c.Provenance.ExpiresAt.Sub(c.Provenance.FetchedAt))
		c, _ = r.Resolve(ctx, f.url("/none"))
		require.Equal(t, DefaultTTL, c.Provenance.ExpiresAt.Sub(c.Provenance.FetchedAt))
		require.Equal(t, int32(3), f.fetches.Load())
		clk.add(DefaultMinTTL + time.Second)
		_, _ = r.Resolve(ctx, f.url("/nostore"))
		require.Equal(t, int32(4), f.fetches.Load())
	})

	t.Run("concurrent refresh shares one fetch", func(t *testing.T) {
		f := newFixture(t)
		r, _ := newResolver(t, f)
		release := make(chan struct{})
		body, _ := json.Marshal(map[string]any{"client_id": f.url("/slow"), "redirect_uris": []string{"https://a.example/cb"}})
		f.handle("/slow", func(w http.ResponseWriter, _ *http.Request) {
			<-release
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		})
		var wg sync.WaitGroup
		var ok atomic.Int32
		for range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := r.Resolve(ctx, f.url("/slow")); err == nil {
					ok.Add(1)
				}
			}()
		}
		time.Sleep(50 * time.Millisecond)
		close(release)
		wg.Wait()
		require.Equal(t, int32(20), ok.Load())
		require.Equal(t, int32(1), f.fetches.Load())
	})

	t.Run("a canceled caller does not abort the shared fetch", func(t *testing.T) {
		f := newFixture(t)
		r, _ := newResolver(t, f)
		release := make(chan struct{})
		body, _ := json.Marshal(map[string]any{"client_id": f.url("/slow"), "redirect_uris": []string{"https://a.example/cb"}})
		f.handle("/slow", func(w http.ResponseWriter, _ *http.Request) {
			<-release
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		})
		cctx, cancel := context.WithCancel(ctx)
		done := make(chan error)
		go func() { _, err := r.Resolve(cctx, f.url("/slow")); done <- err }()
		time.Sleep(20 * time.Millisecond)
		cancel()
		require.True(t, clientlookup.IsTransient(<-done))
		close(release)
		require.Eventually(t, func() bool {
			_, err := r.Resolve(ctx, f.url("/slow"))
			return err == nil
		}, 2*time.Second, 10*time.Millisecond)
		require.Equal(t, int32(1), f.fetches.Load())
	})

	t.Run("temporary outage keeps the last document, bounded", func(t *testing.T) {
		f := newFixture(t)
		r, clk := newResolver(t, f)
		f.serve(t, "/c", publicDoc(), "Cache-Control", "max-age=60")
		_, err := r.Resolve(ctx, f.url("/c"))
		require.NoError(t, err)

		f.handle("/c", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
		clk.add(61 * time.Second)
		c, err := r.Resolve(ctx, f.url("/c"))
		require.NoError(t, err)
		require.True(t, c.Provenance.Stale)
		require.Equal(t, int32(2), f.fetches.Load())
		// Within the retry interval no new fetch.
		_, err = r.Resolve(ctx, f.url("/c"))
		require.NoError(t, err)
		require.Equal(t, int32(2), f.fetches.Load())
		clk.add(DefaultRetryInterval)
		_, err = r.Resolve(ctx, f.url("/c"))
		require.NoError(t, err)
		require.Equal(t, int32(3), f.fetches.Load())
		// Beyond MaxStale the outage fails the client, transiently.
		clk.add(DefaultMaxStale)
		_, err = r.Resolve(ctx, f.url("/c"))
		require.True(t, clientlookup.IsTransient(err), "%v", err)
	})

	t.Run("outage without a cached document", func(t *testing.T) {
		f := newFixture(t)
		r, clk := newResolver(t, f)
		f.handle("/down", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
		_, err := r.Resolve(ctx, f.url("/down"))
		require.True(t, clientlookup.IsTransient(err))
		// The failure is remembered briefly (negative cache), then fetched
		// again.
		f.serve(t, "/down", publicDoc())
		_, err = r.Resolve(ctx, f.url("/down"))
		require.True(t, clientlookup.IsTransient(err))
		require.Equal(t, int32(1), f.fetches.Load())
		clk.add(DefaultFailureTTL)
		_, err = r.Resolve(ctx, f.url("/down"))
		require.NoError(t, err)
		require.Equal(t, int32(2), f.fetches.Load())
	})

	t.Run("terminal mismatch drops the cached document", func(t *testing.T) {
		f := newFixture(t)
		r, clk := newResolver(t, f)
		f.serve(t, "/c", publicDoc(), "Cache-Control", "max-age=60")
		_, err := r.Resolve(ctx, f.url("/c"))
		require.NoError(t, err)
		d := publicDoc()
		d["client_id"] = "https://attacker.example.com/c"
		f.serve(t, "/c", d)
		clk.add(61 * time.Second)
		_, err = r.Resolve(ctx, f.url("/c"))
		requireTerminal(t, err, ReasonIdentityMismatch)
		require.ErrorIs(t, err, clientlookup.ErrIdentityMismatch)
		// Not served from cache afterwards, also not during an outage.
		f.handle("/c", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
		clk.add(DefaultFailureTTL)
		_, err = r.Resolve(ctx, f.url("/c"))
		require.True(t, clientlookup.IsTransient(err))
	})

	t.Run("material change is reported once", func(t *testing.T) {
		f := newFixture(t)
		r, clk := newResolver(t, f)
		f.serve(t, "/c", publicDoc(), "Cache-Control", "max-age=60")
		first, err := r.Resolve(ctx, f.url("/c"))
		require.NoError(t, err)
		d := publicDoc()
		d["redirect_uris"] = []string{"https://evil.example.com/cb"}
		f.serve(t, "/c", d, "Cache-Control", "max-age=60")
		clk.add(61 * time.Second)
		changed, err := r.Resolve(ctx, f.url("/c"))
		require.NoError(t, err)
		require.True(t, changed.Provenance.Changed)
		require.Equal(t, first.Provenance.Digest, changed.Provenance.PreviousDigest)
		again, err := r.Resolve(ctx, f.url("/c"))
		require.NoError(t, err)
		require.False(t, again.Provenance.Changed)
	})

	t.Run("bounded cache", func(t *testing.T) {
		f := newFixture(t)
		r, _ := newResolver(t, f)
		r.MaxEntries = 3
		for _, p := range []string{"/a", "/b", "/c", "/d", "/e"} {
			f.serve(t, p, publicDoc())
			_, err := r.Resolve(ctx, f.url(p))
			require.NoError(t, err)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		require.Len(t, r.entries, 3)
	})

	t.Run("bounded concurrency", func(t *testing.T) {
		f := newFixture(t)
		r, _ := newResolver(t, f)
		r.MaxConcurrentFetches = 1
		r.CapacityWait = 50 * time.Millisecond
		release := make(chan struct{})
		defer close(release)
		f.handle("/hold", func(w http.ResponseWriter, _ *http.Request) { <-release })
		go func() { _, _ = r.Resolve(ctx, f.url("/hold")) }()
		require.Eventually(t, func() bool { return f.fetches.Load() == 1 }, time.Second, 5*time.Millisecond)
		_, err := r.Resolve(ctx, f.url("/other"))
		var lerr *clientlookup.Error
		require.ErrorAs(t, err, &lerr)
		require.Equal(t, ReasonCapacity, lerr.Reason)
		require.True(t, clientlookup.IsTransient(err))
	})
}
