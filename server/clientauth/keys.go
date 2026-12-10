package clientauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/dexidp/dex/storage"
)

// Defaults of the client key resolver.
const (
	defaultKeysTTL        = 10 * time.Minute
	defaultKeysMinRefresh = 30 * time.Second
	// keysMaxStaleTTLs bounds how long a key set is used while refetches
	// fail, in multiples of TTL: a client that withdraws a key (for example
	// by taking its key endpoint down) stops being accepted with it.
	keysMaxStaleTTLs              = 3
	defaultKeysMaxEntries         = 1024
	defaultKeysFetchTimeout       = 5 * time.Second
	maxJWKSResponseSize     int64 = 64 * 1024
)

var (
	errNoMatchingKey   = errors.New("no registered key verifies the assertion")
	errKeysUnavailable = errors.New("client keys unavailable")
)

// ErrKeysUnavailable reports that the keys could not be obtained (the key
// endpoint is down or answers badly, and no usable cached keys verify the
// signature), as opposed to keys that do not verify it.
var ErrKeysUnavailable = errKeysUnavailable

// KeyResolver resolves the public keys a client registered for
// private_key_jwt: an inline JWKS, or a jwks_uri fetched under controlled
// conditions. Fetched key sets are cached per URI. An assertion signed with
// an unknown key triggers at most one refetch per URI and MinRefresh, so key
// rotation works without letting assertions drive traffic to the client's
// key endpoint. Only registered or validated metadata names a URI; key
// discovery headers of an assertion are never followed.
type KeyResolver struct {
	// HTTPClient fetches jwks_uri. Nil uses http.DefaultTransport. Requests
	// never follow redirects and time out after five seconds, whichever
	// client is used.
	HTTPClient *http.Client
	Logger     *slog.Logger
	// Now is the clock; nil uses time.Now.
	Now func() time.Time
	// TTL is how long a fetched key set is used before it is refetched.
	TTL time.Duration
	// MinRefresh is the minimum time between two fetches of one URI.
	MinRefresh time.Duration
	// MaxEntries bounds the number of cached URIs.
	MaxEntries int
	// MaxConcurrentFetches bounds simultaneous key fetches; 0 means no
	// bound. A fetch beyond it fails (the keys are unavailable).
	MaxConcurrentFetches int

	mu      sync.Mutex
	entries map[string]*keyEntry
	sem     chan struct{}
}

type keyEntry struct {
	mu        sync.Mutex
	keys      []jose.JSONWebKey
	fetched   time.Time // last successful fetch
	attempted time.Time // last fetch attempt
}

func (k *KeyResolver) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

func (k *KeyResolver) ttl() time.Duration {
	if k.TTL > 0 {
		return k.TTL
	}
	return defaultKeysTTL
}

func (k *KeyResolver) minRefresh() time.Duration {
	if k.MinRefresh > 0 {
		return k.MinRefresh
	}
	return defaultKeysMinRefresh
}

func (k *KeyResolver) httpClient() *http.Client {
	c := &http.Client{}
	if k.HTTPClient != nil {
		*c = *k.HTTPClient
	}
	c.Timeout = defaultKeysFetchTimeout
	c.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return c
}

// Verify verifies jws with the client's registered keys and returns its
// payload.
func (k *KeyResolver) Verify(ctx context.Context, auth *storage.ClientAuthentication, jws *jose.JSONWebSignature) ([]byte, error) {
	if auth == nil {
		return nil, errNoMatchingKey
	}
	if len(auth.JWKS) > 0 {
		set, err := storage.ParseClientJWKS(auth.JWKS)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errKeysUnavailable, err)
		}
		return VerifyWithKeys(set.Keys, jws)
	}
	return k.VerifyURI(ctx, auth.JWKSURI, jws)
}

// VerifyURI verifies jws with the key set published at uri, an https URL
// (http only for loopback), under the same fetch rules as a client's
// jwks_uri: cached per URI, refetched after TTL or for an unknown key at most
// once per MinRefresh, used while refetches fail up to the maximum
// staleness. An error wrapping ErrKeysUnavailable means the keys could not be
// obtained, or a key the cached set lacks could not be looked up because the
// last fetch failed.
func (k *KeyResolver) VerifyURI(ctx context.Context, uri string, jws *jose.JSONWebSignature) ([]byte, error) {
	if uri == "" || !storage.ValidJWKSURI(uri) {
		return nil, errKeysUnavailable
	}

	e := k.entry(uri)
	e.mu.Lock()
	defer e.mu.Unlock()
	now := k.now()
	if (e.keys == nil || now.Sub(e.fetched) > k.ttl()) && now.Sub(e.attempted) >= k.minRefresh() {
		k.fetch(ctx, uri, e)
	}
	if e.keys != nil && k.now().Sub(e.fetched) > keysMaxStaleTTLs*k.ttl() {
		e.keys = nil // refetches kept failing: fail closed
	}
	if e.keys == nil {
		return nil, errKeysUnavailable
	}
	payload, err := VerifyWithKeys(e.keys, jws)
	if err == nil {
		return payload, nil
	}
	// The keys may have been rotated: refetch once, rate-limited.
	if k.now().Sub(e.attempted) >= k.minRefresh() {
		k.fetch(ctx, uri, e)
		payload, err = VerifyWithKeys(e.keys, jws)
	}
	if err != nil && e.fetched != e.attempted {
		// The last fetch failed: the cached keys may be outdated, so the
		// key may exist and could not be looked up.
		return nil, fmt.Errorf("%w: %v", errKeysUnavailable, err)
	}
	return payload, err
}

func (k *KeyResolver) semaphore() chan struct{} {
	if k.MaxConcurrentFetches <= 0 {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.sem == nil {
		k.sem = make(chan struct{}, k.MaxConcurrentFetches)
	}
	return k.sem
}

func (k *KeyResolver) entry(uri string) *keyEntry {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.entries == nil {
		k.entries = map[string]*keyEntry{}
	}
	if e, ok := k.entries[uri]; ok {
		return e
	}
	maxEntries := k.MaxEntries
	if maxEntries <= 0 {
		maxEntries = defaultKeysMaxEntries
	}
	if len(k.entries) >= maxEntries {
		for u := range k.entries { // evict an arbitrary entry
			delete(k.entries, u)
			break
		}
	}
	e := &keyEntry{}
	k.entries[uri] = e
	return e
}

// fetch replaces the cached keys of e. On failure the previous keys stay in
// use, up to the maximum staleness; the attempt still counts against
// MinRefresh. The download does not depend on the triggering request: a
// caller that disconnects cannot make the attempt fail and so block key
// refresh for everyone.
func (k *KeyResolver) fetch(ctx context.Context, uri string, e *keyEntry) {
	if sem := k.semaphore(); sem != nil {
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			// No fetch happened, so none counts against MinRefresh: the next
			// request for this URI tries again instead of failing for the
			// whole refresh interval because other URIs held every slot.
			if k.Logger != nil {
				k.Logger.WarnContext(ctx, "too many concurrent client jwks fetches", "jwks_uri", uri)
			}
			return
		}
	}
	e.attempted = k.now()
	keys, err := k.download(context.WithoutCancel(ctx), uri)
	if err != nil {
		if k.Logger != nil {
			k.Logger.WarnContext(ctx, "failed to fetch client jwks", "jwks_uri", uri, "err", err)
		}
		return
	}
	e.keys, e.fetched = keys, e.attempted
}

func (k *KeyResolver) download(ctx context.Context, uri string) ([]jose.JSONWebKey, error) {
	ctx, cancel := context.WithTimeout(ctx, defaultKeysFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	resp, err := k.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSResponseSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxJWKSResponseSize {
		return nil, errors.New("jwks response too large")
	}
	set, err := storage.ParseClientJWKS(body)
	if err != nil {
		return nil, err
	}
	return set.Keys, nil
}

// verifyWith tries the candidate keys: those with the header's kid, or all
// keys when the header names none. A key restricted to another algorithm or
// use is skipped.
// VerifyWithKeys verifies jws with the first of keys that may sign it: a key
// that declares a kid only for a header with that kid (or none); a key that
// declares an alg only for that algorithm; a key that declares a use only
// for "sig" (RFC 7517 §4.2, §4.4, §4.5; RFC 8725 §3.1).
func VerifyWithKeys(keys []jose.JSONWebKey, jws *jose.JSONWebSignature) ([]byte, error) {
	header := jws.Signatures[0].Header
	for _, key := range keys {
		if header.KeyID != "" && key.KeyID != "" && key.KeyID != header.KeyID {
			continue
		}
		if key.Algorithm != "" && key.Algorithm != header.Algorithm {
			continue
		}
		if key.Use != "" && key.Use != "sig" {
			continue
		}
		if payload, err := jws.Verify(key.Key); err == nil {
			return payload, nil
		}
	}
	return nil, errNoMatchingKey
}
