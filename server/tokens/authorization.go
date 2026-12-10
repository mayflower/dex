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

	// AuthTime above is when the end user authenticated, as far as Dex can
	// vouch for it (mayflower/dex#17): every token states it as auth_time,
	// and a refresh token created from this authorization keeps it. Zero
	// when nothing evidences an authentication time.
	//
	// IDTokenAuthTime is the auth_time an ID token states when AuthTime is
	// zero: the time of the Dex login, for a request with max_age, which
	// OIDC Core 1.0 §2 requires ID tokens to answer with an auth_time.
	// Access tokens and refresh tokens never carry it.
	IDTokenAuthTime time.Time

	// ACR and AMR are the verified authentication context class and
	// methods (mayflower/dex#17), emitted as the acr and amr claims; empty
	// when nothing is evidenced. A refresh token created from this
	// authorization keeps them with AuthTime.
	ACR string
	AMR []string

	// SessionID is the browser session this authorization belongs to, emitted as
	// the "sid" claim. Only the flows that actually pass through a browser set it.
	// Resolving it from the user's identity instead would attach whatever session
	// that user happens to have open to tokens minted by the password, token
	// exchange and client credentials grants — none of which joined it.
	SessionID string

	// Resource is the RFC 8707 resource a refresh token created from this
	// authorization is bound to, or empty. Scopes then include the approved
	// resource scopes, which become the refresh token's ceiling.
	Resource string

	// ClientSource is where the client was resolved from (empty: a
	// registered client); a refresh token created from this authorization
	// keeps it, and only a client of the same source may redeem it.
	ClientSource string

	// ResourceGrantType is the grant type that approved Resource (empty:
	// authorization_code); its resource grant governs later refreshes.
	ResourceGrantType string

	// DPoPJKT is the thumbprint of the DPoP key (RFC 9449) the access token
	// is bound to (cnf.jkt), and a refresh token created from this
	// authorization; empty for bearer tokens.
	DPoPJKT string

	// AuthorizationDetails are the approved RFC 9396 authorization details
	// for Resource, stored with a refresh token created from this
	// authorization as the ceiling of its refreshes.
	AuthorizationDetails []storage.AuthorizationDetail

	// RefreshID is the ID to give a refresh token created from this
	// authorization; empty generates a random one. The authorization code
	// grant derives it from the code (RefreshIDForCode).
	RefreshID string
}

// TokenSet is what the /token endpoint returns for an Authorization.
type TokenSet struct {
	AccessToken  string
	IDToken      string
	RefreshToken string
	Expiry       time.Time
	// DPoPJKT is the DPoP key the access token is bound to, empty for a
	// bearer token.
	DPoPJKT string
}

type Response struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type,omitempty"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int    `json:"expires_in,omitempty"`
	RefreshToken    string `json:"refresh_token,omitempty"`
	IDToken         string `json:"id_token,omitempty"`
	Scope           string `json:"scope,omitempty"`
	// AuthorizationDetails are the granted RFC 9396 authorization details
	// (RFC 9396 §7).
	AuthorizationDetails []storage.AuthorizationDetail `json:"authorization_details,omitempty"`
}

// Response renders the token set as an OAuth2 token response as of now, filling
// in the bearer token type and the relative expiry. Grant-specific fields
// (IssuedTokenType, Scope) are left to the caller.
func (ts TokenSet) Response(now time.Time) Response {
	return Response{
		AccessToken:  ts.AccessToken,
		TokenType:    tokenType(ts.DPoPJKT),
		ExpiresIn:    int(ts.Expiry.Sub(now).Seconds()),
		RefreshToken: ts.RefreshToken,
		IDToken:      ts.IDToken,
	}
}

// tokenType keeps the historical lower-case "bearer" of the standard
// response and reports DPoP for a bound token.
func tokenType(jkt string) string {
	if jkt != "" {
		return TokenTypeFor(jkt)
	}
	return "bearer"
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

// AuthCodeLifetime is how long an authorization code is valid: the maximum
// RFC 6749 §4.1.2 recommends. A code's issue time is its expiry minus this
// lifetime.
const AuthCodeLifetime = 10 * time.Minute

// RefreshContext is the authentication context a refresh token keeps for
// the authorization: refreshes reissue it instead of a later login time.
// Evidenced marks a stored AuthTime as verified; a refresh reissues no
// other (see grants.refreshAuthContext).
func RefreshContext(auth Authorization) storage.AuthContext {
	return storage.AuthContext{ACR: auth.ACR, AMR: auth.AMR, AuthTime: auth.AuthTime, Evidenced: !auth.AuthTime.IsZero()}
}
