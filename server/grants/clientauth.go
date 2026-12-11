package grants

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

// Realm is the realm of the Basic challenge sent with invalid_client.
const Realm = "dex"

// hasBasicAuthorization reports whether the request carries an Authorization
// header with the Basic scheme, well-formed or not.
func hasBasicAuthorization(r *http.Request) bool {
	scheme, _, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	return strings.EqualFold(scheme, "Basic")
}

// ClientCredentials returns the client credentials of a request: from the
// Authorization header when it uses the Basic scheme, otherwise from form, the
// parsed form the endpoint reads its other parameters from. A malformed Basic
// header is a failed client authentication (RFC 6749 §5.2): invalid_client
// with status 401, not a fallback to the form.
func ClientCredentials(r *http.Request, form url.Values) (id, secret string, oerr *oauth2.Error) {
	if !hasBasicAuthorization(r) {
		return form.Get("client_id"), form.Get("client_secret"), nil
	}

	basicID, basicSecret, ok := r.BasicAuth()
	if !ok {
		return "", "", &oauth2.Error{Type: oauth2.InvalidClient, Description: "Malformed Basic authorization header.", Status: http.StatusUnauthorized}
	}
	var err error
	if id, err = url.QueryUnescape(basicID); err != nil {
		return "", "", &oauth2.Error{Type: oauth2.InvalidClient, Description: "client_id improperly encoded", Status: http.StatusUnauthorized}
	}
	if secret, err = url.QueryUnescape(basicSecret); err != nil {
		return "", "", &oauth2.Error{Type: oauth2.InvalidClient, Description: "client_secret improperly encoded", Status: http.StatusUnauthorized}
	}
	return id, secret, nil
}

// Challenge sets the WWW-Authenticate header on a 401 invalid_client answer to
// a request that authenticated, or tried to, through the Authorization header
// with the Basic scheme (RFC 6749 §5.2). It does nothing for other errors or
// requests. Call it before the error response is written.
func Challenge(w http.ResponseWriter, r *http.Request, typ string, status int) {
	if typ == oauth2.InvalidClient && status == http.StatusUnauthorized && hasBasicAuthorization(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="`+Realm+`"`)
	}
}

// AuthenticateClient looks the client up and checks its secret in constant time.
// A public client registered without a secret is identified by its client_id
// alone. A confidential client must present its secret (RFC 6749 §2.3.1,
// §3.2.1), so one registered without a secret cannot authenticate at all: an
// empty secret never matches.
func AuthenticateClient(ctx context.Context, s storage.Storage, logger *slog.Logger, id, secret string) (storage.Client, *oauth2.Error) {
	client, err := s.GetClient(ctx, id)
	if err != nil {
		if err != storage.ErrNotFound {
			logger.ErrorContext(ctx, "failed to get client", "err", err)
			return storage.Client{}, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
		}
		return storage.Client{}, &oauth2.Error{Type: oauth2.InvalidClient, Description: "Invalid client credentials.", Status: http.StatusUnauthorized}
	}

	if !client.Public && client.Secret == "" {
		logger.InfoContext(ctx, "confidential client has no client_secret registered", "client_id", client.ID)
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
