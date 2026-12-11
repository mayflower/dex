package grants

import (
	"context"
	"crypto/subtle"
	"log/slog"
	"net/http"
	"net/url"

	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
)

// ClientCredentials returns the client credentials of a request: from the
// Authorization header when present, otherwise from form, the parsed form the
// endpoint reads its other parameters from.
func ClientCredentials(r *http.Request, form url.Values) (id, secret string, oerr *oauth2.Error) {
	basicID, basicSecret, ok := r.BasicAuth()
	if !ok {
		return form.Get("client_id"), form.Get("client_secret"), nil
	}

	var err error
	if id, err = url.QueryUnescape(basicID); err != nil {
		return "", "", &oauth2.Error{Type: oauth2.InvalidRequest, Description: "client_id improperly encoded", Status: http.StatusBadRequest}
	}
	if secret, err = url.QueryUnescape(basicSecret); err != nil {
		return "", "", &oauth2.Error{Type: oauth2.InvalidRequest, Description: "client_secret improperly encoded", Status: http.StatusBadRequest}
	}
	return id, secret, nil
}

// Client authentication methods (RFC 7591 §2) as audit events record them.
const (
	AuthMethodSecretBasic = "client_secret_basic"
	AuthMethodSecretPost  = "client_secret_post"
	AuthMethodNone        = "none"
)

// ClientAuthMethod names how a request presented its client credentials: in
// the Authorization header, as a client_secret form parameter, or not at all
// (a public client or one without a secret). It reads only what
// ClientCredentials reads and is meant for audit records.
func ClientAuthMethod(r *http.Request, secret string) string {
	if _, _, ok := r.BasicAuth(); ok {
		return AuthMethodSecretBasic
	}
	if secret != "" {
		return AuthMethodSecretPost
	}
	return AuthMethodNone
}

// AuditClient describes a client that AuthenticateClient verified, for an
// audit event.
func AuditClient(client storage.Client, method string) *audit.Client {
	return &audit.Client{ID: client.ID, Authenticated: true, Method: method}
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

// AuthenticateClient looks the client up and checks its secret in constant time.
// A client with an empty secret authenticates without one.
func AuthenticateClient(ctx context.Context, s storage.Storage, logger *slog.Logger, id, secret string) (storage.Client, *oauth2.Error) {
	client, err := s.GetClient(ctx, id)
	if err != nil {
		if err != storage.ErrNotFound {
			logger.ErrorContext(ctx, "failed to get client", "err", err)
			return storage.Client{}, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
		}
		return storage.Client{}, &oauth2.Error{Type: oauth2.InvalidClient, Description: "Invalid client credentials.", Status: http.StatusUnauthorized}
	}

	if subtle.ConstantTimeCompare([]byte(client.Secret), []byte(secret)) != 1 {
		if secret == "" {
			logger.InfoContext(ctx, "missing client_secret", "client_id", client.ID)
		} else {
			logger.InfoContext(ctx, "invalid client_secret", "client_id", client.ID)
		}
		return storage.Client{}, &oauth2.Error{Type: oauth2.InvalidClient, Description: "Invalid client credentials.", Status: http.StatusUnauthorized}
	}

	return client, nil
}
