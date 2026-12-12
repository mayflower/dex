// Package clientauth parses, resolves and verifies the credentials an OAuth 2.0
// client presents at Dex's endpoints (RFC 6749 §2.3). It is the single
// component every endpoint uses for client authentication, so a grant or
// endpoint never re-implements credential parsing or verification.
//
// The result distinguishes an identified public client (it supplied only its
// client_id) from an authenticated client (it proved possession of a
// credential). Operations that require a confidential client must treat only
// the latter as proof.
package clientauth

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/clientlookup"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/replay"
	"github.com/dexidp/dex/storage"
)

// Method is a client authentication method, named as in the OAuth 2.0
// Dynamic Client Registration "token_endpoint_auth_method" registry.
type Method string

const (
	// MethodNone means the client presented only its client_id. It identifies a
	// public client; it never authenticates one.
	MethodNone Method = "none"
	// MethodSecretBasic is a client secret in the HTTP Basic Authorization header.
	MethodSecretBasic Method = "client_secret_basic"
	// MethodSecretPost is a client secret in the request body.
	MethodSecretPost Method = "client_secret_post"
	// MethodPrivateKeyJWT is a JWT signed with the client's private key
	// (RFC 7523 §2.2, as updated by RFC 10070 §4).
	MethodPrivateKeyJWT Method = "private_key_jwt"
	// MethodBoundAssertion identifies, without authenticating, the client a
	// verified sender-constrained grant assertion names; the proof of the
	// assertion's bound key stands in for the client's credential where the
	// policy allows it (ID-JAG draft-06 §4.4).
	MethodBoundAssertion Method = "dpop_bound_assertion"
)

// AssertionTypeJWTBearer is the client_assertion_type of a JWT client
// assertion (RFC 7523 §2.2).
const AssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// Requirement is what an operation demands of the presenting client.
type Requirement int

const (
	// PublicAllowed accepts an authenticated client or an identified public
	// client. A confidential client must still authenticate.
	PublicAllowed Requirement = iota
	// Required accepts only an authenticated client.
	Required
)

// Credentials are the client credentials parsed from one request.
type Credentials struct {
	ClientID string
	Secret   string
	Method   Method
	// Assertion is the unverified client assertion of a private_key_jwt
	// request. ClientID is then read from it and is unverified as well.
	Assertion string
}

// Result is the outcome of a successful client authentication.
type Result struct {
	// Client is the resolved client registration.
	Client storage.Client
	// Method is the method the client used.
	Method Method
	// Authenticated reports whether a confidential client proved possession of
	// its credential. It is false for every public client.
	Authenticated bool
	// Provenance records where the client registration came from, and
	// Restrictions the limits a metadata source derived for it (nil for a
	// registered client).
	Provenance   clientlookup.Provenance
	Restrictions *clientlookup.Restrictions

	// replay is the pending replay state of a verified client assertion. It
	// is consumed by Finalize.
	replay *pendingReplay
}

// AuditClient describes the authenticated client for an audit event.
func (r Result) AuditClient() *audit.Client {
	c := &audit.Client{ID: r.Client.ID, Authenticated: r.Authenticated, Method: string(r.Method)}
	if r.Provenance.Source == clientlookup.SourceMetadataDocument {
		c.Source = string(r.Provenance.Source)
	}
	return c
}

// Finalize completes a successful authentication at the final boundary of
// the protected operation: after the operation's own authorization succeeded
// and before its response is written. For private_key_jwt it atomically
// consumes the assertion's replay state, so an assertion authenticates one
// operation only, on any replica. Every endpoint that authenticates a client
// must call it before returning a successful response; it is a no-op for the
// other methods.
//
// A replayed or expired assertion fails with invalid_client; unavailable
// replay protection fails closed with server_error.
func (r Result) Finalize(ctx context.Context) *oauth2.Error {
	if r.replay == nil {
		return nil
	}
	return r.replay.consume(ctx)
}

// Parameters that carry a client assertion (RFC 7521 §4.2).
const (
	paramClientAssertion     = "client_assertion"
	paramClientAssertionType = "client_assertion_type"
)

func invalidRequest(desc string) *oauth2.Error {
	return &oauth2.Error{Type: oauth2.InvalidRequest, Description: desc, Status: http.StatusBadRequest}
}

// invalidClient is the single answer to every failed client authentication:
// an unknown client, a wrong credential, a disallowed method and a public
// client where authentication is required are indistinguishable, so the
// response reveals neither whether a client exists nor how it is registered.
func invalidClient() *oauth2.Error {
	return &oauth2.Error{Type: oauth2.InvalidClient, Description: "Invalid client credentials.", Status: http.StatusUnauthorized}
}

// Realm is the realm of the Basic challenge sent with invalid_client.
const Realm = "dex"

// Challenge sets the WWW-Authenticate header an invalid_client response with
// status 401 must carry (RFC 6749 §5.2; RFC 9110 §15.5.2). The challenge
// names the Basic scheme, the only Authorization scheme a client
// authenticates with. Every endpoint that authenticates clients calls it
// before it writes an error response; it does nothing for other errors.
func Challenge(w http.ResponseWriter, typ string, status int) {
	if typ == oauth2.InvalidClient && status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="`+Realm+`"`)
	}
}

// Parse reads the client credentials of a request: from the HTTP Basic
// Authorization header or from form, the parsed form the endpoint reads its
// other parameters from. A request that uses more than one method, names two
// different clients, repeats a credential parameter or encodes a credential
// improperly is rejected rather than resolved by precedence (RFC 6749 §2.3).
// A parameter sent without a value counts as omitted (RFC 6749 §3.1, §3.2).
// A malformed Basic header is a failed authentication: invalid_client with
// status 401 (RFC 6749 §5.2).
func Parse(r *http.Request, form url.Values) (Credentials, *oauth2.Error) {
	for _, p := range []string{"client_id", "client_secret", paramClientAssertion, paramClientAssertionType} {
		if len(form[p]) > 1 {
			return Credentials{}, invalidRequest("Parameter " + p + " must not be repeated.")
		}
	}
	formID := form.Get("client_id")
	if form.Get(paramClientAssertion) != "" || form.Get(paramClientAssertionType) != "" {
		return parseAssertion(r, form, formID)
	}

	formSecret := form.Get("client_secret")

	if authz := r.Header.Get("Authorization"); authz != "" && hasScheme(authz, "Basic") {
		basicID, basicSecret, ok := r.BasicAuth()
		if !ok {
			return Credentials{}, invalidClient()
		}
		id, err := url.QueryUnescape(basicID)
		if err != nil {
			return Credentials{}, invalidClient()
		}
		secret, err := url.QueryUnescape(basicSecret)
		if err != nil {
			return Credentials{}, invalidClient()
		}
		if id == "" {
			return Credentials{}, invalidClient()
		}
		if formSecret != "" {
			return Credentials{}, invalidRequest("Multiple client authentication methods are not allowed.")
		}
		if formID != "" && formID != id {
			return Credentials{}, invalidRequest("Conflicting client_id values.")
		}
		return Credentials{ClientID: id, Secret: secret, Method: MethodSecretBasic}, nil
	}

	if formSecret != "" {
		return Credentials{ClientID: formID, Secret: formSecret, Method: MethodSecretPost}, nil
	}
	return Credentials{ClientID: formID, Method: MethodNone}, nil
}

// AttemptedClientID returns the client identifier a request names, without
// verifying it. It is meant only for audit records of failed requests, where
// it is kept apart from authenticated identities; it never fails.
func AttemptedClientID(r *http.Request, form url.Values) string {
	if id, _, ok := r.BasicAuth(); ok {
		if unescaped, err := url.QueryUnescape(id); err == nil {
			return unescaped
		}
		return id
	}
	if id := form.Get("client_id"); id != "" {
		return id
	}
	if id, ok := unverifiedAssertionClient(form.Get(paramClientAssertion)); ok {
		return id
	}
	return ""
}

func hasScheme(header, scheme string) bool {
	return len(header) > len(scheme) && strings.EqualFold(header[:len(scheme)], scheme) && header[len(scheme)] == ' '
}

// Authenticator resolves and verifies client credentials against storage.
type Authenticator struct {
	Storage storage.Storage
	Logger  *slog.Logger
	// Clients resolves client identifiers. Nil resolves registered clients
	// from Storage only.
	Clients *clientlookup.Lookup
	// MetadataKeys resolves the keys of metadata-resolved clients. Their
	// key URLs are untrusted, so it must use a restricted HTTP client.
	// private_key_jwt fails closed for such clients without it.
	MetadataKeys *KeyResolver

	// Issuer is Dex's issuer identifier, the sole audience a client
	// assertion may carry (RFC 10070 §4). Keys resolves client keys and
	// Replay holds the assertion replay state. private_key_jwt fails closed
	// unless all three are set.
	Issuer string
	Keys   *KeyResolver
	Replay *replay.Guard
	// Now is the clock for assertion validation; nil uses time.Now.
	Now func() time.Time
}

// Authenticate resolves the client named by creds and verifies its credential.
//
// A secret is verified in constant time against the registered secret; a
// client without a registered secret cannot authenticate with one, so an
// empty registered secret never matches. A request without a credential
// identifies the client only when it is registered as public and req permits
// public clients; a confidential client must always authenticate. A public
// client is never authenticated, even when it presents a matching secret.
func (a *Authenticator) Authenticate(ctx context.Context, creds Credentials, req Requirement) (Result, *oauth2.Error) {
	if creds.ClientID == "" {
		return Result{}, invalidClient()
	}
	resolved, oerr := a.lookup(ctx, creds.ClientID)
	if oerr != nil {
		return Result{}, oerr
	}
	res, oerr := a.authenticate(ctx, resolved, creds, req)
	if oerr != nil {
		return Result{}, oerr
	}
	res.Provenance, res.Restrictions = resolved.Provenance, resolved.Restrictions
	return res, nil
}

// lookup resolves a client through the shared lookup. An unknown client and
// a terminal metadata failure are invalid_client; a transient metadata
// failure is 503 (CIMD draft-03 §6.1); a storage failure is server_error.
func (a *Authenticator) lookup(ctx context.Context, clientID string) (clientlookup.Client, *oauth2.Error) {
	l := a.Clients
	if l == nil {
		l = &clientlookup.Lookup{Storage: a.Storage}
	}
	c, err := l.Get(ctx, clientID)
	if err == nil {
		return c, nil
	}
	var lerr *clientlookup.Error
	switch {
	case errors.Is(err, storage.ErrNotFound):
		a.Logger.InfoContext(ctx, "unknown client", "client_id", clientID)
		return clientlookup.Client{}, invalidClient()
	case errors.As(err, &lerr) && lerr.Kind == clientlookup.Transient:
		a.Logger.WarnContext(ctx, "client metadata temporarily unavailable", "client_id", clientID, "reason", lerr.Reason, "err", lerr.Err)
		return clientlookup.Client{}, &oauth2.Error{Type: oauth2.TemporarilyUnavailable, Description: "Client metadata is temporarily unavailable.", Status: http.StatusServiceUnavailable}
	case errors.As(err, &lerr):
		a.Logger.InfoContext(ctx, "client metadata rejected", "client_id", clientID, "reason", lerr.Reason, "err", lerr.Err)
		return clientlookup.Client{}, invalidClient()
	default:
		a.Logger.ErrorContext(ctx, "failed to get client", "err", err)
		return clientlookup.Client{}, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
}

func (a *Authenticator) authenticate(ctx context.Context, resolved clientlookup.Client, creds Credentials, req Requirement) (Result, *oauth2.Error) {
	client := resolved.Client

	// Basic with an empty password names a public client, as clients send it
	// whose library always uses the header (golang.org/x/oauth2 with
	// AuthStyleInHeader and no secret). Dex accepted it before; it proves
	// nothing, like client_id alone, so it counts as method none, also for a
	// policy listing none (every public metadata client has one).
	if creds.Method == MethodSecretBasic && creds.Secret == "" && client.Secret == "" && client.Public {
		creds.Method = MethodNone
	}

	// A client with an explicit authentication policy uses only the methods
	// it lists: a credential of another kind fails, with no fallback. Public
	// clients without a policy keep the tolerant default below.
	if client.Authentication != nil && len(client.Authentication.Methods) > 0 && !client.AcceptsAuthMethod(string(creds.Method)) {
		a.Logger.InfoContext(ctx, "client authentication method not allowed for client", "client_id", client.ID, "method", creds.Method)
		return Result{}, invalidClient()
	}

	switch creds.Method {
	case MethodPrivateKeyJWT:
		keys := a.Keys
		if resolved.Provenance.Source == clientlookup.SourceMetadataDocument {
			keys = a.MetadataKeys
		}
		return a.authenticateAssertion(ctx, client, keys, creds.Assertion)
	case MethodSecretBasic, MethodSecretPost:
		if client.Secret == "" {
			a.Logger.InfoContext(ctx, "client_secret presented for a client without a registered secret", "client_id", client.ID)
			return Result{}, invalidClient()
		}
		if subtle.ConstantTimeCompare([]byte(client.Secret), []byte(creds.Secret)) != 1 {
			a.Logger.InfoContext(ctx, "invalid client_secret", "client_id", client.ID)
			return Result{}, invalidClient()
		}
		if client.Public {
			// A public client cannot keep a secret confidential, so a matching
			// secret identifies it but proves nothing.
			return a.identifyPublic(ctx, client, creds.Method, req)
		}
		if !client.AcceptsAuthMethod(string(creds.Method)) {
			a.Logger.InfoContext(ctx, "client authentication method not allowed for client", "client_id", client.ID, "method", creds.Method)
			return Result{}, invalidClient()
		}
		return Result{Client: client, Method: creds.Method, Authenticated: true}, nil
	case MethodNone:
		if !client.Public {
			a.Logger.InfoContext(ctx, "missing client credentials for a confidential client", "client_id", client.ID)
			return Result{}, invalidClient()
		}
		return a.identifyPublic(ctx, client, MethodNone, req)
	case MethodBoundAssertion:
		// Never a credential a request presents: only a grant that verified
		// a sender-constrained assertion identifies a client this way.
		return Result{}, invalidClient()
	default:
		return Result{}, invalidClient()
	}
}

func (a *Authenticator) identifyPublic(ctx context.Context, client storage.Client, method Method, req Requirement) (Result, *oauth2.Error) {
	if req == Required {
		a.Logger.InfoContext(ctx, "client authentication required, but the client is public", "client_id", client.ID)
		return Result{}, invalidClient()
	}
	return Result{Client: client, Method: method}, nil
}

// Binding is what grants issued to the client are bound to (see
// clientlookup.Binding).
func (r Result) Binding() string {
	return clientlookup.Binding(r.Provenance, r.Client.Public)
}
