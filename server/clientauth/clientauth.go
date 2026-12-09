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
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/dexidp/dex/server/oauth2"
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
)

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
}

// Parameters that carry a client assertion (RFC 7521 §4.2). They are not
// accepted until a method that verifies them is configured.
const (
	paramClientAssertion     = "client_assertion"
	paramClientAssertionType = "client_assertion_type"
)

func invalidRequest(desc string) *oauth2.Error {
	return &oauth2.Error{Type: oauth2.InvalidRequest, Description: desc, Status: http.StatusBadRequest}
}

func invalidClient() *oauth2.Error {
	return &oauth2.Error{Type: oauth2.InvalidClient, Description: "Invalid client credentials.", Status: http.StatusUnauthorized}
}

// Parse reads the client credentials of a request: from the HTTP Basic
// Authorization header or from form, the parsed form the endpoint reads its
// other parameters from. A request that uses more than one method, names two
// different clients, repeats a credential parameter or encodes a credential
// improperly is rejected rather than resolved by precedence (RFC 6749 §2.3).
func Parse(r *http.Request, form url.Values) (Credentials, *oauth2.Error) {
	for _, p := range []string{"client_id", "client_secret", paramClientAssertion, paramClientAssertionType} {
		if len(form[p]) > 1 {
			return Credentials{}, invalidRequest("Parameter " + p + " must not be repeated.")
		}
	}
	if form.Has(paramClientAssertion) || form.Has(paramClientAssertionType) {
		return Credentials{}, &oauth2.Error{Type: oauth2.InvalidClient, Description: "Unsupported client authentication method.", Status: http.StatusUnauthorized}
	}

	formID := form.Get("client_id")
	formSecret := form.Get("client_secret")

	if authz := r.Header.Get("Authorization"); authz != "" && hasScheme(authz, "Basic") {
		basicID, basicSecret, ok := r.BasicAuth()
		if !ok {
			return Credentials{}, invalidRequest("Malformed Basic authorization header.")
		}
		id, err := url.QueryUnescape(basicID)
		if err != nil {
			return Credentials{}, invalidRequest("client_id improperly encoded")
		}
		secret, err := url.QueryUnescape(basicSecret)
		if err != nil {
			return Credentials{}, invalidRequest("client_secret improperly encoded")
		}
		if id == "" {
			return Credentials{}, invalidClient()
		}
		if form.Has("client_secret") {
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
	return form.Get("client_id")
}

// FromStored rebuilds credentials that an earlier request presented and an
// endpoint stored, for an endpoint that completes the request later (the
// device callback).
func FromStored(clientID, secret string) Credentials {
	if secret == "" {
		return Credentials{ClientID: clientID, Method: MethodNone}
	}
	return Credentials{ClientID: clientID, Secret: secret, Method: MethodSecretPost}
}

func hasScheme(header, scheme string) bool {
	return len(header) > len(scheme) && strings.EqualFold(header[:len(scheme)], scheme) && header[len(scheme)] == ' '
}

// Authenticator resolves and verifies client credentials against storage.
type Authenticator struct {
	Storage storage.Storage
	Logger  *slog.Logger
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
	client, err := a.Storage.GetClient(ctx, creds.ClientID)
	if err != nil {
		if err != storage.ErrNotFound {
			a.Logger.ErrorContext(ctx, "failed to get client", "err", err)
			return Result{}, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
		}
		a.Logger.InfoContext(ctx, "unknown client", "client_id", creds.ClientID)
		return Result{}, invalidClient()
	}

	switch creds.Method {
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
		return Result{Client: client, Method: creds.Method, Authenticated: true}, nil
	case MethodNone:
		if !client.Public {
			a.Logger.InfoContext(ctx, "missing client credentials for a confidential client", "client_id", client.ID)
			return Result{}, invalidClient()
		}
		return a.identifyPublic(ctx, client, MethodNone, req)
	default:
		return Result{}, invalidClient()
	}
}

func (a *Authenticator) identifyPublic(ctx context.Context, client storage.Client, method Method, req Requirement) (Result, *oauth2.Error) {
	if req == Required {
		a.Logger.InfoContext(ctx, "client authentication required, but the client is public", "client_id", client.ID)
		return Result{}, &oauth2.Error{Type: oauth2.InvalidClient, Description: "Client authentication is required.", Status: http.StatusUnauthorized}
	}
	return Result{Client: client, Method: method}, nil
}
