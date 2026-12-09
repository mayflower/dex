package cimd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/dexidp/dex/pkg/httpclient"
	"github.com/dexidp/dex/server/clientauth"
	"github.com/dexidp/dex/server/clientlookup"
)

// Defaults of the resolver. draft-03 leaves the numbers to the authorization
// server except the recommended 5 KB read limit (§10.11).
const (
	DefaultMaxDocumentSize      int64 = 5 * 1024
	DefaultFetchTimeout               = 5 * time.Second
	DefaultTTL                        = 10 * time.Minute
	DefaultMinTTL                     = time.Minute
	DefaultMaxTTL                     = 24 * time.Hour
	DefaultMaxStale                   = 24 * time.Hour
	DefaultRetryInterval              = 30 * time.Second
	DefaultMaxEntries                 = 1024
	DefaultMaxConcurrentFetches       = 16
	DefaultCapacityWait               = time.Second
)

// DefaultGrantTypes are the grants a metadata client may use unless the
// resolver's Policy says otherwise: the interactive code flow and refresh.
// Codes and refresh tokens record the source of the client they were issued
// to, so a metadata client never redeems those of a registered client with the
// same identifier, or the other way round.
var (
	DefaultGrantTypes    = []string{"authorization_code", "refresh_token"}
	DefaultResponseTypes = []string{"code"}
)

// Resolver resolves Client ID Metadata Document URLs. It implements
// clientlookup.MetadataSource. The zero value is not usable; set at least
// Issuer and HTTPClient (see NewHTTPClient).
//
// Caching (draft-03 §6.2): a valid document is cached for its Cache-Control
// max-age, clamped to [MinTTL, MaxTTL], or DefaultTTL without one. Errors and
// invalid documents are never cached; a terminal failure also drops the
// cached document. After a transient failure the last valid document stays in
// use (draft-03 §6.1) for up to MaxStale after it was fetched, with a new
// attempt at most every RetryInterval. Concurrent resolutions of one URL
// share one fetch; at most MaxConcurrentFetches fetches run at once.
type Resolver struct {
	// HTTPClient fetches documents. It must refuse special-use addresses
	// and redirects. Nil uses NewHTTPClient with its defaults.
	HTTPClient *http.Client
	// Issuer is Dex's issuer identifier; a client ID equal to it, or to a
	// ReservedIdentifiers entry, is rejected (draft-03 §10.1).
	Issuer              string
	ReservedIdentifiers []string
	// Policy limits grant types, response types and authentication methods
	// of resolved clients; zero fields use the defaults.
	Policy Policy

	MaxDocumentSize      int64
	FetchTimeout         time.Duration
	DefaultTTL           time.Duration
	MinTTL               time.Duration
	MaxTTL               time.Duration
	MaxStale             time.Duration
	RetryInterval        time.Duration
	MaxEntries           int
	MaxConcurrentFetches int
	// CapacityWait is how long a fetch waits for a free slot before it
	// fails transiently.
	CapacityWait time.Duration

	Logger *slog.Logger
	Now    func() time.Time

	initOnce sync.Once
	sem      chan struct{}
	group    singleflight.Group
	mu       sync.Mutex
	entries  map[string]*entry
}

type entry struct {
	client     clientlookup.Client
	digest     string
	fetchedAt  time.Time
	expiresAt  time.Time
	retryAfter time.Time
}

// NewHTTPClient returns the restricted HTTP client documents and their key
// URLs are fetched with (draft-03 §10.7, §11.1).
func NewHTTPClient(opts httpclient.RestrictedOptions) *http.Client {
	if opts.Timeout == 0 {
		opts.Timeout = DefaultFetchTimeout
	}
	return httpclient.NewRestrictedClient(opts)
}

func or[T comparable](v, def T) T {
	var zero T
	if v == zero {
		return def
	}
	return v
}

func (r *Resolver) init() {
	r.initOnce.Do(func() {
		r.sem = make(chan struct{}, or(r.MaxConcurrentFetches, DefaultMaxConcurrentFetches))
		r.entries = map[string]*entry{}
		if r.Logger == nil {
			r.Logger = slog.New(slog.DiscardHandler)
		}
		if r.HTTPClient == nil {
			r.HTTPClient = NewHTTPClient(httpclient.RestrictedOptions{})
		}
	})
}

func (r *Resolver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Resolver) policy() Policy {
	p := r.Policy
	if p.GrantTypes == nil {
		p.GrantTypes = DefaultGrantTypes
	}
	if p.ResponseTypes == nil {
		p.ResponseTypes = DefaultResponseTypes
	}
	if p.AuthMethods == nil {
		p.AuthMethods = clientauth.MetadataAuthMethods
	}
	return p
}

// Handles implements clientlookup.MetadataSource.
func (r *Resolver) Handles(clientID string) bool {
	return IsIdentifier(clientID)
}

// Resolve implements clientlookup.MetadataSource.
func (r *Resolver) Resolve(ctx context.Context, clientID string) (clientlookup.Client, error) {
	r.init()
	if err := ValidateIdentifier(clientID); err != nil {
		return clientlookup.Client{}, terminal(ReasonInvalidIdentifier, err)
	}
	if clientID == r.Issuer {
		return clientlookup.Client{}, terminal(ReasonReservedIdentifier, errors.New("client ID equals the issuer"))
	}
	for _, id := range r.ReservedIdentifiers {
		if clientID == id {
			return clientlookup.Client{}, terminal(ReasonReservedIdentifier, errors.New("client ID is reserved"))
		}
	}

	now := r.now()
	r.mu.Lock()
	if e, ok := r.entries[clientID]; ok {
		if now.Before(e.expiresAt) {
			c := e.cached(false)
			r.mu.Unlock()
			return c, nil
		}
		if now.Before(e.retryAfter) {
			c := e.cached(true)
			r.mu.Unlock()
			return c, nil
		}
	}
	r.mu.Unlock()

	ch := r.group.DoChan(clientID, func() (c any, err error) {
		// singleflight re-panics in a new goroutine, which nothing could
		// recover: turn a panic into a failure of this resolution.
		defer func() {
			if p := recover(); p != nil {
				r.Logger.ErrorContext(ctx, "client metadata resolution panicked", "client_id", clientID, "panic", p)
				c, err = nil, terminal(ReasonFetchFailed, fmt.Errorf("internal error"))
			}
		}()
		return r.refresh(context.WithoutCancel(ctx), clientID)
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			return clientlookup.Client{}, res.Err
		}
		return res.Val.(clientlookup.Client), nil
	case <-ctx.Done():
		return clientlookup.Client{}, transient(ReasonFetchFailed, ctx.Err())
	}
}

func (e *entry) cached(stale bool) clientlookup.Client {
	c := e.client
	c.Provenance.Changed = false
	c.Provenance.PreviousDigest = ""
	c.Provenance.Stale = stale
	return c
}

// refresh fetches clientID and updates the cache.
func (r *Resolver) refresh(ctx context.Context, clientID string) (clientlookup.Client, error) {
	client, dig, ttl, err := r.fetch(ctx, clientID)
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	prev := r.entries[clientID]
	if err != nil {
		var lerr *clientlookup.Error
		if errors.As(err, &lerr) && lerr.Kind == clientlookup.Transient && prev != nil &&
			now.Sub(prev.fetchedAt) <= or(r.MaxStale, DefaultMaxStale) {
			r.Logger.WarnContext(ctx, "client metadata refresh failed, using the cached document",
				"client_id", clientID, "reason", lerr.Reason, "err", lerr.Err)
			prev.retryAfter = now.Add(or(r.RetryInterval, DefaultRetryInterval))
			return prev.cached(true), nil
		}
		delete(r.entries, clientID)
		if prev != nil && errors.As(err, &lerr) {
			changed := *lerr
			changed.Changed = true
			return clientlookup.Client{}, &changed
		}
		return clientlookup.Client{}, err
	}

	client.Provenance = clientlookup.Provenance{
		Source:        clientlookup.SourceMetadataDocument,
		URL:           clientID,
		FetchedAt:     now,
		ExpiresAt:     now.Add(ttl),
		Digest:        dig,
		ConsentDigest: client.Provenance.ConsentDigest,
	}
	if prev != nil && prev.digest != dig {
		client.Provenance.Changed = true
		client.Provenance.PreviousDigest = prev.digest
		r.Logger.InfoContext(ctx, "client metadata changed", "client_id", clientID)
	}
	if prev == nil && len(r.entries) >= or(r.MaxEntries, DefaultMaxEntries) {
		r.evictLocked(now)
	}
	r.entries[clientID] = &entry{client: client, digest: dig, fetchedAt: now, expiresAt: now.Add(ttl)}
	return client, nil
}

// evictLocked frees one cache slot: an expired entry if there is one, else
// the entry fetched longest ago.
func (r *Resolver) evictLocked(now time.Time) {
	var oldest string
	var oldestAt time.Time
	for id, e := range r.entries {
		if !now.Before(e.expiresAt) && !now.Before(e.retryAfter) {
			delete(r.entries, id)
			return
		}
		if oldest == "" || e.fetchedAt.Before(oldestAt) {
			oldest, oldestAt = id, e.fetchedAt
		}
	}
	delete(r.entries, oldest)
}

// fetch retrieves and validates the document at clientID (draft-03 §6).
func (r *Resolver) fetch(ctx context.Context, clientID string) (clientlookup.Client, string, time.Duration, error) {
	timeout := or(r.FetchTimeout, DefaultFetchTimeout)
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	case <-time.After(or(r.CapacityWait, DefaultCapacityWait)):
		return clientlookup.Client{}, "", 0, transient(ReasonCapacity, errors.New("too many concurrent metadata fetches"))
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return clientlookup.Client{}, "", 0, terminal(ReasonInvalidIdentifier, err)
	}
	// Only the headers the fetch needs: no cookies, no user data (§11.1).
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "dex")
	resp, err := r.HTTPClient.Do(req)
	if err != nil {
		return clientlookup.Client{}, "", 0, classifyFetchError(err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return clientlookup.Client{}, "", 0, terminal(ReasonRedirect, fmt.Errorf("status %d", resp.StatusCode))
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout:
		return clientlookup.Client{}, "", 0, transient(ReasonUnexpectedStatus, fmt.Errorf("status %d", resp.StatusCode))
	default:
		return clientlookup.Client{}, "", 0, terminal(ReasonUnexpectedStatus, fmt.Errorf("status %d", resp.StatusCode))
	}
	if !jsonContentType(resp.Header.Get("Content-Type")) {
		return clientlookup.Client{}, "", 0, terminal(ReasonContentType, fmt.Errorf("content type %q", resp.Header.Get("Content-Type")))
	}
	maxSize := or(r.MaxDocumentSize, DefaultMaxDocumentSize)
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return clientlookup.Client{}, "", 0, classifyFetchError(err)
	}
	if int64(len(body)) > maxSize {
		return clientlookup.Client{}, "", 0, terminal(ReasonTooLarge, fmt.Errorf("document exceeds %d bytes", maxSize))
	}
	client, dig, err := parseDocument(clientID, body, r.policy())
	if err != nil {
		return clientlookup.Client{}, "", 0, err
	}
	return client, dig, r.ttl(resp.Header), nil
}

func classifyFetchError(err error) error {
	if errors.Is(err, httpclient.ErrDisallowedDestination) {
		return terminal(ReasonDisallowedDestination, err)
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return terminal(ReasonFetchFailed, err)
	}
	return transient(ReasonFetchFailed, err)
}

// jsonContentType accepts application/json and application/*+json.
func jsonContentType(v string) bool {
	mt, _, err := mime.ParseMediaType(v)
	if err != nil {
		return false
	}
	return mt == "application/json" || (strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+json"))
}

// ttl derives the cache lifetime from Cache-Control (RFC 9111). Expires is
// not honored (draft-03 §6.2).
func (r *Resolver) ttl(h http.Header) time.Duration {
	minTTL, maxTTL := or(r.MinTTL, DefaultMinTTL), or(r.MaxTTL, DefaultMaxTTL)
	noStore, maxAge := false, int64(-1)
	for _, directive := range strings.Split(h.Get("Cache-Control"), ",") {
		name, value, _ := strings.Cut(strings.ToLower(strings.TrimSpace(directive)), "=")
		switch name {
		case "no-store", "no-cache":
			noStore = true
		case "max-age":
			if s, err := strconv.ParseInt(strings.Trim(value, `"`), 10, 64); err == nil && s >= 0 {
				maxAge = s
			}
		}
	}
	ttl := or(r.DefaultTTL, DefaultTTL)
	switch {
	case noStore:
		ttl = 0
	case maxAge >= 0:
		ttl = time.Duration(min(maxAge, int64(maxTTL/time.Second))) * time.Second
	}
	// The minimum also rate-limits fetches of one URL (draft-03 §6.2 allows
	// fetching less often than the headers ask).
	return max(minTTL, min(ttl, maxTTL))
}
