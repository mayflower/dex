// Package clientlookup resolves OAuth client identifiers for Dex's protocol
// endpoints. Registered clients (static configuration, storage, the gRPC API)
// take precedence; an optional metadata source resolves the remaining
// identifiers, such as Client ID Metadata Document URLs. Resolved metadata
// clients are never persisted.
package clientlookup

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/dexidp/dex/storage"
)

// Source is where a client's registration came from.
type Source string

const (
	// SourceRegistered is a client in Dex's storage.
	SourceRegistered Source = "registered"
	// SourceMetadataDocument is a client resolved from a Client ID Metadata
	// Document (draft-ietf-oauth-client-id-metadata-document-03).
	SourceMetadataDocument Source = "metadata_document"
)

// Provenance records how a client was resolved.
type Provenance struct {
	Source Source
	// The remaining fields describe a metadata document: the URL fetched,
	// when the document in use was fetched and until when it is fresh, and a
	// digest of its security-relevant properties.
	URL       string
	FetchedAt time.Time
	ExpiresAt time.Time
	Digest    string
	// ConsentDigest covers the properties a user's consent depends on: the
	// security-relevant ones without key material, so that key rotation
	// does not ask users again.
	ConsentDigest string
	// Stale is set when the document could not be refreshed because of a
	// transient failure and the last valid document is used.
	Stale bool
	// Changed is set on the resolution that first observed a change of the
	// security-relevant properties (CIMD draft-03 §10.5); PreviousDigest is
	// the digest before it. Acting on the change (revoking grants,
	// requiring fresh consent) is left to the consumer.
	Changed        bool
	PreviousDigest string
}

// Restrictions are the effective limits a metadata source derived for a
// client. A registered client has none (nil): its operator configuration
// applies as before.
type Restrictions struct {
	// GrantTypes and ResponseTypes are the client's declared values
	// intersected with those Dex supports for such clients.
	GrantTypes    []string
	ResponseTypes []string
}

// AllowsGrant reports whether the restrictions permit grantType. Nil
// restrictions permit everything.
func (r *Restrictions) AllowsGrant(grantType string) bool {
	return r == nil || slices.Contains(r.GrantTypes, grantType)
}

// AllowsResponseType reports whether the restrictions permit responseType.
func (r *Restrictions) AllowsResponseType(responseType string) bool {
	return r == nil || slices.Contains(r.ResponseTypes, responseType)
}

// Client is a resolved client: the registration in Dex's client model and
// its provenance and restrictions, which travel with it.
type Client struct {
	storage.Client
	Provenance   Provenance
	Restrictions *Restrictions
}

// ErrorKind classifies a metadata resolution failure.
type ErrorKind int

const (
	// Terminal failures (an invalid identifier or document, a disallowed
	// destination, an error status) reject the client: invalid_client.
	Terminal ErrorKind = iota + 1
	// Transient failures (network errors, timeouts, server errors) are
	// temporary: a token request fails with 503.
	Transient
)

// Error is a metadata resolution failure. Reason is a fixed token for logs
// and audit events; Err carries detail for logs only.
type Error struct {
	Kind   ErrorKind
	Reason string
	Err    error
	// Changed reports a terminal failure of a client whose document was
	// valid when last resolved: the client's document changed into an
	// invalid one, rather than never having been valid.
	Changed bool
}

func (e *Error) Error() string {
	if e.Err != nil {
		return e.Reason + ": " + e.Err.Error()
	}
	return e.Reason
}

func (e *Error) Unwrap() error { return e.Err }

// ErrIdentityMismatch is the terminal failure of a document whose client_id
// differs from the URL it was fetched from (CIMD draft-03 §4). Draft-03
// §6.1 says the client's refresh tokens should then be invalidated; the
// flow integration acts on it.
var ErrIdentityMismatch = errors.New("client_id does not match the document URL")

// IsTransient reports whether err is a transient metadata failure.
func IsTransient(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Kind == Transient
}

// MetadataSource resolves client identifiers that are not registered.
type MetadataSource interface {
	// Handles reports whether clientID is an identifier this source
	// resolves (for CIMD, an https URL). Other identifiers stay unknown.
	Handles(clientID string) bool
	// Resolve returns the client for clientID or an *Error.
	Resolve(ctx context.Context, clientID string) (Client, error)
}

// Lookup is the shared client lookup.
type Lookup struct {
	Storage storage.Storage
	// Metadata is optional; nil resolves registered clients only.
	Metadata MetadataSource
	// OnIdentityMismatch, if set, is called when the metadata source reports
	// that the document at a client ID names another client
	// (ErrIdentityMismatch), whether or not this process saw a valid document
	// before: what was issued may have been issued by another replica. The
	// server retires the client's outstanding grants there (CIMD draft-03
	// §6.1).
	OnIdentityMismatch func(ctx context.Context, clientID string)
}

// Get resolves clientID. A registered client always wins, also when its
// identifier is an https URL. An identifier that is neither registered nor
// handled by the metadata source returns storage.ErrNotFound; other storage
// errors are returned as they are.
func (l *Lookup) Get(ctx context.Context, clientID string) (Client, error) {
	c, err := l.Storage.GetClient(ctx, clientID)
	if err == nil {
		return Client{Client: c, Provenance: Provenance{Source: SourceRegistered}}, nil
	}
	if !errors.Is(err, storage.ErrNotFound) {
		return Client{}, err
	}
	if l.Metadata == nil || !l.Metadata.Handles(clientID) {
		return Client{}, storage.ErrNotFound
	}
	resolved, err := l.Metadata.Resolve(ctx, clientID)
	if err != nil && errors.Is(err, ErrIdentityMismatch) && l.OnIdentityMismatch != nil {
		l.OnIdentityMismatch(ctx, clientID)
	}
	return resolved, err
}

// StoredSource is the client's source, empty for a registered client.
func (p Provenance) StoredSource() string {
	if p.Source == "" || p.Source == SourceRegistered {
		return ""
	}
	return string(p.Source)
}

// bindingConfidential marks a binding of a metadata client that
// authenticates (private_key_jwt).
const bindingConfidential = ":confidential"

// Binding is what is stored with what is issued to a client
// (storage.AuthCode.ClientSource and friends), and what a client must match
// to redeem it: empty for a registered client; for a metadata client its
// source, marked when the client is confidential. A metadata client whose
// document switches between public and confidential redeems nothing issued
// before, so dropping its keys does not let its grants through without
// client authentication.
func Binding(p Provenance, public bool) string {
	source := p.StoredSource()
	if source == "" || public {
		return source
	}
	return source + bindingConfidential
}

// SourceOf is the source recorded in a binding, for audit.
func SourceOf(binding string) string {
	return strings.TrimSuffix(binding, bindingConfidential)
}
