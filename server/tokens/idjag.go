package tokens

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/storage"
)

// IDJAGClaims is the payload of an Identity Assertion JWT Authorization Grant
// (draft-ietf-oauth-identity-assertion-authz-grant §3.1). The draft allows
// exactly one audience, so aud is a string.
type IDJAGClaims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	Audience string `json:"aud"`
	ClientID string `json:"client_id"`
	JWTID    string `json:"jti"`
	Expiry   int64  `json:"exp"`
	IssuedAt int64  `json:"iat"`

	Resource string `json:"resource,omitempty"`
	// Resources, when more than one, replace Resource: the claim is then a
	// JSON array (draft-06 §3.1).
	Resources []string `json:"-"`
	Scope     string   `json:"scope,omitempty"`
	AudTenant string   `json:"aud_tenant,omitempty"`
	Email     string   `json:"email,omitempty"`
	AuthTime  int64    `json:"auth_time,omitempty"`
	// ACR and AMR are the subject's verified authentication context at
	// this IdP. A recipient does not trust them (they are another IdP's
	// values) unless it maps them explicitly; Dex as a recipient drops them.
	ACR string   `json:"acr,omitempty"`
	AMR []string `json:"amr,omitempty"`

	// Identity claims a target receives only when its policy lists them.
	Name              string   `json:"name,omitempty"`
	PreferredUsername string   `json:"preferred_username,omitempty"`
	Groups            []string `json:"groups,omitempty"`

	// Confirmation binds the ID-JAG to a DPoP key (draft-06 §9.11.1): only
	// the holder of the key can redeem it, through the JWT-DPoP grant.
	Confirmation *Confirmation `json:"cnf,omitempty"`

	// AuthorizationDetails are the granted RFC 9396 authorization details
	// (draft-06 §3.1), each naming the ID-JAG's resource.
	AuthorizationDetails []storage.AuthorizationDetail `json:"authorization_details,omitempty"`
}

// MarshalJSON encodes the resource claim as a string for one resource and as
// an array of unique strings for several (draft-06 §3.1).
func (c IDJAGClaims) MarshalJSON() ([]byte, error) {
	type plain IDJAGClaims
	if len(c.Resources) < 2 {
		return json.Marshal(plain(c))
	}
	return json.Marshal(struct {
		plain
		Resource []string `json:"resource"`
	}{plain(c), c.Resources})
}

// typedIDToken reports whether a compact JWS carries exactly the typ of Dex
// ID tokens.
func typedIDToken(raw string) bool {
	jws, err := jose.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.ES256, jose.ES384, jose.ES512})
	if err != nil || len(jws.Signatures) != 1 {
		return false
	}
	typ, _ := jws.Signatures[0].Protected.ExtraHeaders[jose.HeaderType].(string)
	return typ == TypeIDToken
}

// SignIDJAG fills in iss, jti, iat and exp and signs the claims as an ID-JAG.
func (i *Issuer) SignIDJAG(ctx context.Context, claims IDJAGClaims, validFor time.Duration) (string, IDJAGClaims, error) {
	issuedAt := i.now()
	claims.Issuer = i.issuerURL.String()
	claims.JWTID = uuid.New().String()
	claims.IssuedAt = issuedAt.Unix()
	claims.Expiry = issuedAt.Add(validFor).Unix()

	payload, err := json.Marshal(claims)
	if err != nil {
		return "", claims, fmt.Errorf("could not serialize claims: %v", err)
	}
	token, err := i.signer.SignWithType(ctx, payload, oauth2.JWTTypeIDJAG)
	if err != nil {
		return "", claims, fmt.Errorf("failed to sign payload: %v", err)
	}
	return token, claims, nil
}

// VerifyIDToken verifies an ID token this issuer signed and issued to clientID,
// for use as an identity assertion. Only tokens typed "JWT" are accepted:
// SignIDToken types every ID token so, while access tokens and back-channel
// logout tokens are untyped, dex-access+jwt or at+jwt and ID-JAGs have their
// own type. An access token therefore never passes, whenever it was issued and whatever
// its claims, and neither does an ID token signed before ID tokens were
// typed.
func (i *Issuer) VerifyIDToken(ctx context.Context, rawIDToken, clientID string) (*oidc.IDToken, error) {
	if !typedIDToken(rawIDToken) {
		return nil, fmt.Errorf("token is not typed as an ID token")
	}
	verifier := oidc.NewVerifier(i.issuerURL.String(), &signer.KeySet{Signer: i.signer}, &oidc.Config{
		ClientID:             clientID,
		Now:                  i.now,
		SupportedSigningAlgs: []string{oidc.RS256, oidc.RS384, oidc.RS512, oidc.ES256, oidc.ES384, oidc.ES512},
	})
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, err
	}
	var claims struct {
		AuthorizingParty string          `json:"azp"`
		Events           json.RawMessage `json:"events"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return nil, err
	}
	if claims.Events != nil {
		return nil, fmt.Errorf("token is a logout token")
	}
	// A token with several audiences was issued to its azp, not to every audience.
	if issuedTo, _ := GetClientID(idToken.Audience, claims.AuthorizingParty); issuedTo != clientID {
		return nil, fmt.Errorf("id token was issued to %q", issuedTo)
	}
	return idToken, nil
}
