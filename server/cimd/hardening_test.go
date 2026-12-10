package cimd

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/pkg/httpclient"
	"github.com/dexidp/dex/server/clientlookup"
)

func requireReason(t *testing.T, err error, kind clientlookup.ErrorKind, reason string) {
	t.Helper()
	var lerr *clientlookup.Error
	require.ErrorAs(t, err, &lerr)
	require.Equal(t, kind, lerr.Kind, lerr.Error())
	require.Equal(t, reason, lerr.Reason, lerr.Error())
}

// serveRaw publishes body as is.
func (f *fixture) serveRaw(path, body string) {
	f.handle(path, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, body)
	})
}

// TestRedirectURIRules: MCP authorization (2026-07-28) requires every
// redirect URI of a metadata client to be https or a loopback URI; the
// host must be ASCII so the consent page shows what the browser reaches.
func TestRedirectURIRules(t *testing.T) {
	f := newFixture(t)
	r, _ := newResolver(t, f)
	for i, tc := range []struct {
		uri string
		ok  bool
	}{
		{"https://app.example.com/cb", true},
		{"https://xn--pple-43d.com/cb", true},
		{"http://127.0.0.1/cb", true},
		{"http://127.1.2.3:8080/cb", true},
		{"http://localhost:3000/cb", true},
		{"http://[::1]/cb", true},
		{"http://evil.example/cb", false},
		{"http://127.0.0.1.evil.example/cb", false},
		{"javascript:alert(1)", false},
		{"data:text/html,hi", false},
		{"com.example.app:/oauth/cb", false},
		{"com.example.app://cb", false},
		{"ftp://app.example.com/cb", false},
		{"https:///cb", false},
		{"https://аpple.com/cb", false},
		{"https://%D0%B0pple.com/cb", false},
		{"https://%61pple.com/cb", false},
		{"https://apple.com@evil.example/cb", false},
	} {
		path := "/redirect-" + string(rune('a'+i))
		doc := publicDoc()
		doc["redirect_uris"] = []string{tc.uri}
		f.serve(t, path, doc)
		_, err := r.Resolve(t.Context(), f.url(path))
		if tc.ok {
			require.NoError(t, err, tc.uri)
		} else {
			requireTerminal(t, err, ReasonRedirectURIs)
		}
	}
}

// TestStrictDecoding: member names are matched exactly and must be unique
// (draft-03 §4 compares client_id; encoding/json alone would match
// "CLIENT_ID" and resolve duplicates last-wins).
func TestStrictDecoding(t *testing.T) {
	f := newFixture(t)
	r, _ := newResolver(t, f)
	ctx := t.Context()
	quote := func(s string) string { b, _ := json.Marshal(s); return string(b) }

	t.Run("a differently cased client_id does not stand in", func(t *testing.T) {
		f.serveRaw("/upper", `{"client_id":"https://other.example/x","CLIENT_ID":`+quote(f.url("/upper"))+`,"redirect_uris":["https://a.example/cb"]}`)
		_, err := r.Resolve(ctx, f.url("/upper"))
		requireTerminal(t, err, ReasonIdentityMismatch)
	})
	t.Run("a differently cased member is ignored", func(t *testing.T) {
		f.serveRaw("/lower", `{"client_id":`+quote(f.url("/lower"))+`,"CLIENT_ID":"https://other.example/x","redirect_uris":["https://a.example/cb"],"Redirect_URIs":["https://evil.example/cb"]}`)
		c, err := r.Resolve(ctx, f.url("/lower"))
		require.NoError(t, err)
		require.Equal(t, []string{"https://a.example/cb"}, c.RedirectURIs)
	})
	t.Run("only a differently cased redirect_uris", func(t *testing.T) {
		f.serveRaw("/cased-redirects", `{"client_id":`+quote(f.url("/cased-redirects"))+`,"Redirect_URIs":["https://a.example/cb"]}`)
		_, err := r.Resolve(ctx, f.url("/cased-redirects"))
		requireTerminal(t, err, ReasonRedirectURIs)
	})
	for name, body := range map[string]string{
		"duplicate client_id":     `{"client_id":"https://other.example/x","client_id":%s,"redirect_uris":["https://a.example/cb"]}`,
		"duplicate redirect_uris": `{"client_id":%s,"redirect_uris":["https://a.example/cb"],"redirect_uris":["https://evil.example/cb"]}`,
		"duplicate in jwks":       `{"client_id":%s,"redirect_uris":["https://a.example/cb"],"jwks":{"keys":[{"kty":"EC","kty":"oct"}]}}`,
		"trailing data":           `{"client_id":%s,"redirect_uris":["https://a.example/cb"]} {}`,
		"too deep":                `{"client_id":%s,"redirect_uris":["https://a.example/cb"],"x":` + strings.Repeat("[", maxDepth) + strings.Repeat("]", maxDepth) + `}`,
		"client_id not a string":  `{"client_id":1,"x":%s,"redirect_uris":["https://a.example/cb"]}`,
	} {
		t.Run("rejects "+name, func(t *testing.T) {
			path := "/" + strings.ReplaceAll(name, " ", "-")
			f.serveRaw(path, strings.Replace(body, "%s", quote(f.url(path)), 1))
			_, err := r.Resolve(ctx, f.url(path))
			requireTerminal(t, err, ReasonMalformed)
		})
	}
}

// TestMissingClientID: a document without client_id is malformed, not a
// document naming another client, so it does not revoke the client's
// grants (draft-03 §4, §6.1).
func TestMissingClientID(t *testing.T) {
	f := newFixture(t)
	r, _ := newResolver(t, f)
	for path, body := range map[string]string{
		"/absent": `{"redirect_uris":["https://a.example/cb"]}`,
		"/empty":  `{"client_id":"","redirect_uris":["https://a.example/cb"]}`,
		"/null":   `{"client_id":null,"redirect_uris":["https://a.example/cb"]}`,
	} {
		f.serveRaw(path, body)
		_, err := r.Resolve(t.Context(), f.url(path))
		requireTerminal(t, err, ReasonMalformed)
		require.NotErrorIs(t, err, clientlookup.ErrIdentityMismatch, path)
	}
}

// TestKeysOfPublicClients: draft-03 §4.1 forbids private key material in a
// document; it is refused also when the client authenticates with none.
func TestKeysOfPublicClients(t *testing.T) {
	f := newFixture(t)
	r, _ := newResolver(t, f)
	for name, jwks := range map[string]string{
		"private EC key": `{"keys":[{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}]}`,
		"symmetric key":  `{"keys":[{"kty":"oct","k":"c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0"}]}`,
		"no keys":        `{"keys":[]}`,
	} {
		path := "/" + strings.ReplaceAll(name, " ", "-")
		doc := publicDoc()
		doc["token_endpoint_auth_method"] = "none"
		doc["jwks"] = json.RawMessage(jwks)
		f.serve(t, path, doc)
		_, err := r.Resolve(t.Context(), f.url(path))
		requireTerminal(t, err, ReasonAuthentication)
	}
	doc := publicDoc()
	doc["jwks"] = json.RawMessage(testJWKS)
	f.serve(t, "/public-with-keys", doc)
	c, err := r.Resolve(t.Context(), f.url("/public-with-keys"))
	require.NoError(t, err, "public keys of a public client are allowed")
	require.True(t, c.Public)
}

// TestReservedLookup: draft-03 §10.1, identifiers of servers Dex trusts are
// checked on every resolution, before anything is fetched.
func TestReservedLookup(t *testing.T) {
	f := newFixture(t)
	r, _ := newResolver(t, f)
	f.serve(t, "/api", publicDoc())
	var fail atomic.Bool
	r.Reserved = func(_ context.Context, id string) (bool, error) {
		if fail.Load() {
			return false, errors.New("storage down")
		}
		return id == f.url("/api"), nil
	}
	_, err := r.Resolve(t.Context(), f.url("/api"))
	requireTerminal(t, err, ReasonReservedIdentifier)
	require.Equal(t, int32(0), f.fetches.Load())
	fail.Store(true)
	_, err = r.Resolve(t.Context(), f.url("/api"))
	requireReason(t, err, clientlookup.Transient, ReasonReservedCheck)
	require.Equal(t, int32(0), f.fetches.Load())
}

// TestCacheHeaders: RFC 9111 freshness: max-age less Age, every
// Cache-Control field line, the first max-age.
func TestCacheHeaders(t *testing.T) {
	f := newFixture(t)
	r, _ := newResolver(t, f)
	lifetime := func(path string, headers ...string) time.Duration {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"client_id": f.url(path), "redirect_uris": []string{"https://a.example/cb"}})
		f.handle(path, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			for i := 0; i+1 < len(headers); i += 2 {
				w.Header().Add(headers[i], headers[i+1])
			}
			w.Write(body)
		})
		c, err := r.Resolve(t.Context(), f.url(path))
		require.NoError(t, err)
		return c.Provenance.ExpiresAt.Sub(c.Provenance.FetchedAt)
	}
	require.Equal(t, 100*time.Second, lifetime("/aged", "Cache-Control", "max-age=300", "Age", "200"))
	require.Equal(t, DefaultMinTTL, lifetime("/stale", "Cache-Control", "max-age=300", "Age", "900"))
	require.Equal(t, DefaultMaxTTL, lifetime("/long-aged", "Cache-Control", "max-age=31536000", "Age", "60"))
	require.Equal(t, 300*time.Second, lifetime("/bad-age", "Cache-Control", "max-age=300", "Age", "soon"))
	require.Equal(t, DefaultMinTTL, lifetime("/huge-age", "Cache-Control", "max-age=300", "Age", "99999999999999999999999"))
	require.Equal(t, DefaultMinTTL, lifetime("/two-lines", "Cache-Control", "max-age=300", "Cache-Control", "no-store"))
	require.Equal(t, 300*time.Second, lifetime("/second-line", "Cache-Control", "public", "Cache-Control", "max-age=300"))
	require.Equal(t, 120*time.Second, lifetime("/first-max-age", "Cache-Control", "max-age=120", "Cache-Control", "max-age=3600"))
}

// TestFetchErrorClassification: a certificate that does not verify is a
// trust failure (terminal, the cached document is dropped); 403, which CDNs
// use for bot challenges, is transient.
func TestFetchErrorClassification(t *testing.T) {
	ctx := t.Context()

	t.Run("untrusted certificate", func(t *testing.T) {
		f := newFixture(t)
		r, clk := newResolver(t, f)
		f.serve(t, "/c", publicDoc(), "Cache-Control", "max-age=60")
		_, err := r.Resolve(ctx, f.url("/c"))
		require.NoError(t, err)
		r.HTTPClient = NewHTTPClient(httpclient.RestrictedOptions{AllowLoopback: true})
		clk.add(61 * time.Second)
		_, err = r.Resolve(ctx, f.url("/c"))
		requireTerminal(t, err, ReasonCertificate)
		_, err = r.Resolve(ctx, f.url("/other"))
		requireTerminal(t, err, ReasonCertificate)
	})

	t.Run("403 keeps the cached document", func(t *testing.T) {
		f := newFixture(t)
		r, clk := newResolver(t, f)
		f.serve(t, "/c", publicDoc(), "Cache-Control", "max-age=60")
		_, err := r.Resolve(ctx, f.url("/c"))
		require.NoError(t, err)
		f.handle("/c", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
		clk.add(61 * time.Second)
		c, err := r.Resolve(ctx, f.url("/c"))
		require.NoError(t, err)
		require.True(t, c.Provenance.Stale)

		f.handle("/new", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
		_, err = r.Resolve(ctx, f.url("/new"))
		requireReason(t, err, clientlookup.Transient, ReasonUnexpectedStatus)
	})

	t.Run("401 and 410 are terminal", func(t *testing.T) {
		f := newFixture(t)
		r, _ := newResolver(t, f)
		for _, code := range []int{http.StatusUnauthorized, http.StatusGone} {
			path := "/status-" + http.StatusText(code)
			f.handle(path, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) })
			_, err := r.Resolve(ctx, f.url(path))
			requireTerminal(t, err, ReasonUnexpectedStatus)
		}
	})
}

// TestNegativeCache: a failure without a usable document is remembered for
// FailureTTL, so requests naming a failing URL do not fetch it each time.
func TestNegativeCache(t *testing.T) {
	f := newFixture(t)
	r, clk := newResolver(t, f)
	ctx := t.Context()
	_, err := r.Resolve(ctx, f.url("/missing"))
	requireTerminal(t, err, ReasonUnexpectedStatus)
	_, err = r.Resolve(ctx, f.url("/missing"))
	requireTerminal(t, err, ReasonUnexpectedStatus)
	require.Equal(t, int32(1), f.fetches.Load())

	f.serve(t, "/missing", publicDoc())
	clk.add(DefaultFailureTTL - time.Second)
	_, err = r.Resolve(ctx, f.url("/missing"))
	require.Error(t, err)
	require.Equal(t, int32(1), f.fetches.Load())
	clk.add(time.Second)
	_, err = r.Resolve(ctx, f.url("/missing"))
	require.NoError(t, err)
	require.Equal(t, int32(2), f.fetches.Load())

	t.Run("bounded", func(t *testing.T) {
		r, _ := newResolver(t, f)
		r.MaxEntries = 2
		for _, p := range []string{"/x1", "/x2", "/x3"} {
			_, _ = r.Resolve(ctx, f.url(p))
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		require.Len(t, r.failures, 2)
	})
}

// TestEvictionKeepsActiveEntries: a full cache evicts the document used
// least recently, not the one fetched first.
func TestEvictionKeepsActiveEntries(t *testing.T) {
	f := newFixture(t)
	r, clk := newResolver(t, f)
	r.MaxEntries = 2
	ctx := t.Context()
	for _, p := range []string{"/active", "/idle", "/new"} {
		f.serve(t, p, publicDoc())
	}
	resolve := func(p string) {
		t.Helper()
		_, err := r.Resolve(ctx, f.url(p))
		require.NoError(t, err)
		clk.add(time.Second)
	}
	resolve("/active")
	resolve("/idle")
	resolve("/active")
	resolve("/new")
	require.Equal(t, int32(3), f.fetches.Load())
	resolve("/active")
	require.Equal(t, int32(3), f.fetches.Load(), "the document in use stays cached")
	resolve("/idle")
	require.Equal(t, int32(4), f.fetches.Load(), "the idle document was evicted")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestPerHostFetchLimit: a slow domain holds at most MaxFetchesPerHost
// fetch slots, across its subdomains; other clients still resolve.
func TestPerHostFetchLimit(t *testing.T) {
	release := make(chan struct{})
	var held atomic.Int32
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if strings.HasSuffix(req.URL.Hostname(), ".slow.example.net") {
			held.Add(1)
			select {
			case <-release:
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
		}
		body, _ := json.Marshal(map[string]any{"client_id": req.URL.String(), "redirect_uris": []string{"https://a.example/cb"}})
		return &http.Response{
			StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(string(body))), Request: req,
		}, nil
	})
	r := &Resolver{HTTPClient: &http.Client{Transport: rt}, Issuer: "https://dex.example.com"}
	ctx := t.Context()
	done := make(chan error, 2)
	for _, id := range []string{"https://a.slow.example.net/c", "https://b.slow.example.net/c"} {
		go func() { _, err := r.Resolve(ctx, id); done <- err }()
	}
	require.Eventually(t, func() bool { return held.Load() == 2 }, time.Second, 5*time.Millisecond)

	// A third fetch to the domain waits for a slot, up to CapacityWait.
	start := time.Now()
	_, err := r.Resolve(ctx, "https://c.slow.example.net/c")
	requireReason(t, err, clientlookup.Transient, ReasonCapacity)
	require.GreaterOrEqual(t, time.Since(start), DefaultCapacityWait, "waits for a slot before it fails")
	_, err = r.Resolve(ctx, "https://app.example.org/client")
	require.NoError(t, err, "another domain is not affected")

	// A slot freed while it waits is taken.
	waiting := make(chan error, 1)
	go func() { _, err := r.Resolve(ctx, "https://d.slow.example.net/c"); waiting <- err }()
	time.Sleep(50 * time.Millisecond)
	close(release)
	require.NoError(t, <-done)
	require.NoError(t, <-done)
	require.NoError(t, <-waiting, "the waiting fetch got the freed slot")
	_, err = r.Resolve(ctx, "https://c.slow.example.net/c")
	require.NoError(t, err, "a capacity failure is not remembered")
}
