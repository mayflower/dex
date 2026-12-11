package tokens

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/dexidp/dex/storage"
)

// Authorization is the result of any grant: an authenticated subject and the
// permission it grants a client. The issuer turns an Authorization into a TokenSet.
type Authorization struct {
	Client        storage.Client
	Claims        storage.Claims
	Scopes        []string
	ConnectorID   string
	Nonce         string
	AuthTime      time.Time
	ConnectorData []byte

	// ACR and AMR are the verified authentication context class and
	// methods (RFC 9470), emitted as the acr and amr claims; empty when
	// nothing is evidenced or authenticationContext is not configured.
	ACR string
	AMR []string
	// Evidenced reports that AuthTime is verified evidence of when the
	// user authenticated (storage.AuthContext.Evidenced). Only then does a
	// refresh token created from this authorization keep AuthTime, with ACR
	// and AMR, for refreshes to reissue.
	Evidenced bool

	// SessionID is the browser session this authorization belongs to, emitted as
	// the "sid" claim. Only the flows that actually pass through a browser set it.
	// Resolving it from the user's identity instead would attach whatever session
	// that user happens to have open to tokens minted by the password, token
	// exchange and client credentials grants — none of which joined it.
	SessionID string
}

// TokenSet is what the /token endpoint returns for an Authorization.
type TokenSet struct {
	AccessToken  string
	IDToken      string
	RefreshToken string
	Expiry       time.Time
}

type Response struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type,omitempty"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int    `json:"expires_in,omitempty"`
	RefreshToken    string `json:"refresh_token,omitempty"`
	IDToken         string `json:"id_token,omitempty"`
	Scope           string `json:"scope,omitempty"`
}

// Response renders the token set as an OAuth2 token response as of now, filling
// in the bearer token type and the relative expiry. Grant-specific fields
// (IssuedTokenType, Scope) are left to the caller.
func (ts TokenSet) Response(now time.Time) Response {
	return Response{
		AccessToken:  ts.AccessToken,
		TokenType:    "bearer",
		ExpiresIn:    int(ts.Expiry.Sub(now).Seconds()),
		RefreshToken: ts.RefreshToken,
		IDToken:      ts.IDToken,
	}
}

// Write marshals the response and writes it with the required OAuth2 cache
// headers (https://tools.ietf.org/html/rfc6749#section-5.1).
func (r Response) Write(w http.ResponseWriter) error {
	data, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("marshal token response: %w", err)
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Write(data)
	return nil
}

// RefreshContext is the authentication context a refresh token keeps for
// the authorization: the acr and amr, and the auth_time if it is evidence.
// With authenticationContext configured, refreshes reissue it instead of a
// later login time (see grants.refreshAuthContext).
func RefreshContext(auth Authorization) storage.AuthContext {
	c := storage.AuthContext{ACR: auth.ACR, AMR: auth.AMR}
	if auth.Evidenced && !auth.AuthTime.IsZero() {
		c.AuthTime, c.Evidenced = auth.AuthTime, true
	}
	return c
}
