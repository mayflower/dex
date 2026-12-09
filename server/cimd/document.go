// Package cimd resolves OAuth clients from Client ID Metadata Documents
// (draft-ietf-oauth-client-id-metadata-document-03): a client identifier that
// is an https URL names a JSON document holding the client's metadata.
//
// The package validates identifiers and documents, fetches documents over a
// restricted HTTP client and caches them. It produces the same client model
// registered clients use (clientlookup.Client) with the effective restrictions
// and provenance attached. It grants no privileges of its own: operator
// configuration stays authoritative.
package cimd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/dexidp/dex/server/clientauth"
	"github.com/dexidp/dex/server/clientlookup"
	"github.com/dexidp/dex/storage"
)

// Failure reasons, for logs and audit events.
const (
	ReasonInvalidIdentifier     = "invalid_client_id_url"
	ReasonReservedIdentifier    = "reserved_client_id_url"
	ReasonFetchFailed           = "metadata_fetch_failed"
	ReasonDisallowedDestination = "metadata_disallowed_destination"
	ReasonUnexpectedStatus      = "metadata_unexpected_status"
	ReasonRedirect              = "metadata_redirect"
	ReasonContentType           = "metadata_content_type"
	ReasonTooLarge              = "metadata_too_large"
	ReasonMalformed             = "metadata_malformed"
	ReasonIdentityMismatch      = "metadata_client_id_mismatch"
	ReasonForbiddenProperty     = "metadata_forbidden_property"
	ReasonRedirectURIs          = "metadata_invalid_redirect_uris"
	ReasonUnsupportedTypes      = "metadata_unsupported_grant_or_response_types"
	ReasonAuthentication        = "metadata_unusable_authentication"
	ReasonCapacity              = "metadata_fetch_capacity"
)

// MaxIdentifierLength bounds a client identifier URL (local limit).
const MaxIdentifierLength = 2048

func terminal(reason string, err error) *clientlookup.Error {
	return &clientlookup.Error{Kind: clientlookup.Terminal, Reason: reason, Err: err}
}

func transient(reason string, err error) *clientlookup.Error {
	return &clientlookup.Error{Kind: clientlookup.Transient, Reason: reason, Err: err}
}

// IsIdentifier reports whether clientID is meant as a Client ID Metadata
// Document URL: it starts with "https://" (draft-03 §9.1 asks servers not to
// generate other client IDs of that form). Whether it is a valid one is
// ValidateIdentifier's decision.
func IsIdentifier(clientID string) bool {
	return strings.HasPrefix(clientID, "https://")
}

// ValidateIdentifier applies draft-03 §3: https scheme, a host, a path other
// than "/", no userinfo, no fragment, no "." or ".." path segments. A query
// component, which §3 says clients SHOULD NOT use, is rejected as a local
// requirement. The identifier is never normalized: it is compared and
// fetched exactly as given.
func ValidateIdentifier(clientID string) error {
	if len(clientID) > MaxIdentifierLength {
		return errors.New("identifier too long")
	}
	if !IsIdentifier(clientID) {
		return errors.New("scheme must be https")
	}
	if strings.ContainsAny(clientID, "#?") {
		return errors.New("fragment and query components are not allowed")
	}
	for _, r := range clientID {
		if r <= 0x20 || r == 0x7f || r > 0x7e {
			return errors.New("invalid character")
		}
	}
	u, err := url.Parse(clientID)
	if err != nil {
		return err
	}
	if u.User != nil {
		return errors.New("userinfo is not allowed")
	}
	if u.Hostname() == "" {
		return errors.New("host is required")
	}
	if strings.Contains(u.Host, "%") {
		return errors.New("zone identifiers are not allowed")
	}
	if u.Opaque != "" || u.EscapedPath() == "" || u.EscapedPath() == "/" {
		return errors.New("a path other than / is required")
	}
	for _, seg := range strings.Split(u.EscapedPath(), "/")[1:] {
		switch strings.ToLower(seg) {
		case ".", "..", "%2e", "%2e%2e", ".%2e", "%2e.":
			return errors.New("dot path segments are not allowed")
		}
	}
	return nil
}

// Document is the part of a Client ID Metadata Document Dex uses. Other
// properties are ignored.
type Document struct {
	ClientID                          string          `json:"client_id"`
	ClientName                        string          `json:"client_name,omitempty"`
	ClientURI                         string          `json:"client_uri,omitempty"`
	LogoURI                           string          `json:"logo_uri,omitempty"`
	RedirectURIs                      []string        `json:"redirect_uris,omitempty"`
	GrantTypes                        []string        `json:"grant_types,omitempty"`
	ResponseTypes                     []string        `json:"response_types,omitempty"`
	Scope                             string          `json:"scope,omitempty"`
	TokenEndpointAuthMethod           string          `json:"token_endpoint_auth_method,omitempty"`
	TokenEndpointAuthMethodsSupported []string        `json:"token_endpoint_auth_methods_supported"`
	TokenEndpointAuthSigningAlg       string          `json:"token_endpoint_auth_signing_alg,omitempty"`
	JWKS                              json.RawMessage `json:"jwks,omitempty"`
	JWKSURI                           string          `json:"jwks_uri,omitempty"`
}

// forbiddenProperties must not appear in a document (draft-03 §4.1).
var forbiddenProperties = []string{"client_secret", "client_secret_expires_at"}

// Policy is what Dex supports for metadata-resolved clients.
type Policy struct {
	GrantTypes    []string
	ResponseTypes []string
	AuthMethods   []string
	// ConfidentialClients, when not nil, are the only client IDs that may
	// authenticate with private_key_jwt; every other metadata client must
	// be public. Nil places no limit on AuthMethods.
	ConfidentialClients []string
}

// authMethods are the methods policy permits for clientID.
func (p Policy) authMethods(clientID string) []string {
	methods := p.AuthMethods
	if methods == nil {
		methods = clientauth.MetadataAuthMethods
	}
	if p.ConfidentialClients == nil || slices.Contains(p.ConfidentialClients, clientID) {
		return methods
	}
	return slices.DeleteFunc(slices.Clone(methods), func(m string) bool { return m == storage.AuthMethodPrivateKeyJWT })
}

// parseDocument decodes and validates a document fetched from clientID and
// converts it into Dex's client model.
func parseDocument(clientID string, body []byte, policy Policy) (clientlookup.Client, string, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil || raw == nil {
		return clientlookup.Client{}, "", terminal(ReasonMalformed, errors.New("document is not a JSON object"))
	}
	for _, p := range forbiddenProperties {
		if _, ok := raw[p]; ok {
			return clientlookup.Client{}, "", terminal(ReasonForbiddenProperty, fmt.Errorf("property %q is not allowed", p))
		}
	}
	var doc Document
	d := json.NewDecoder(bytes.NewReader(body))
	if err := d.Decode(&doc); err != nil {
		return clientlookup.Client{}, "", terminal(ReasonMalformed, err)
	}
	// draft-03 §4: client_id is required and equals the URL the document
	// was fetched from, by simple string comparison.
	if doc.ClientID != clientID {
		return clientlookup.Client{}, "", terminal(ReasonIdentityMismatch, clientlookup.ErrIdentityMismatch)
	}

	// draft-03 §6: the declared grant and response types, intersected with
	// what Dex supports for such clients. RFC 7591 defaults apply when
	// they are absent.
	grantTypes := doc.GrantTypes
	if grantTypes == nil {
		grantTypes = []string{"authorization_code"}
	}
	responseTypes := doc.ResponseTypes
	if responseTypes == nil {
		responseTypes = []string{"code"}
	}
	grantTypes = intersect(grantTypes, policy.GrantTypes)
	responseTypes = intersect(responseTypes, policy.ResponseTypes)
	if len(grantTypes) == 0 || len(responseTypes) == 0 {
		return clientlookup.Client{}, "", terminal(ReasonUnsupportedTypes, errors.New("no supported grant or response type"))
	}

	// draft-03 §4.2: redirect URIs must be registered for redirect-based
	// grants and are matched exactly later.
	for _, u := range doc.RedirectURIs {
		if err := validRedirectURI(u); err != nil {
			return clientlookup.Client{}, "", terminal(ReasonRedirectURIs, err)
		}
	}
	if slices.Contains(grantTypes, "authorization_code") && len(doc.RedirectURIs) == 0 {
		return clientlookup.Client{}, "", terminal(ReasonRedirectURIs, errors.New("redirect_uris are required for authorization_code"))
	}

	// draft-03 §5 via the shared authentication adapter. A key URL is
	// fetched like the document itself and must be https.
	if doc.JWKSURI != "" && !strings.HasPrefix(doc.JWKSURI, "https://") {
		return clientlookup.Client{}, "", terminal(ReasonAuthentication, errors.New("jwks_uri must be https"))
	}
	auth, public, err := clientauth.AuthenticationFromMetadata(clientauth.Metadata{
		TokenEndpointAuthMethod:           doc.TokenEndpointAuthMethod,
		TokenEndpointAuthMethodsSupported: doc.TokenEndpointAuthMethodsSupported,
		TokenEndpointAuthSigningAlg:       doc.TokenEndpointAuthSigningAlg,
		JWKS:                              doc.JWKS,
		JWKSURI:                           doc.JWKSURI,
	}, policy.authMethods(clientID))
	if err != nil {
		return clientlookup.Client{}, "", terminal(ReasonAuthentication, err)
	}

	client := storage.Client{
		ID:             clientID,
		Name:           doc.ClientName,
		RedirectURIs:   doc.RedirectURIs,
		Public:         public,
		Authentication: auth,
	}
	if err := client.ValidateAuthentication(); err != nil {
		return clientlookup.Client{}, "", terminal(ReasonAuthentication, err)
	}
	return clientlookup.Client{
		Client:       client,
		Provenance:   clientlookup.Provenance{ConsentDigest: consentDigest(doc)},
		Restrictions: &clientlookup.Restrictions{GrantTypes: grantTypes, ResponseTypes: responseTypes},
	}, digest(doc), nil
}

// consentDigest covers what a user's consent was given to: where results go,
// what the client may do and how it presents itself. Key material is left
// out, so the client rotates its keys without asking its users again.
func consentDigest(doc Document) string {
	b, _ := json.Marshal(struct {
		RedirectURIs  []string `json:"r"`
		GrantTypes    []string `json:"g"`
		ResponseTypes []string `json:"rt"`
		Scope         string   `json:"s"`
		Method        string   `json:"m"`
		Methods       []string `json:"ms"`
		ClientName    string   `json:"n"`
		ClientURI     string   `json:"u"`
		LogoURI       string   `json:"l"`
	}{
		doc.RedirectURIs, doc.GrantTypes, doc.ResponseTypes, doc.Scope, doc.TokenEndpointAuthMethod,
		doc.TokenEndpointAuthMethodsSupported, doc.ClientName, doc.ClientURI, doc.LogoURI,
	})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func validRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("redirect_uri %q: %v", raw, err)
	}
	if !u.IsAbs() || u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("redirect_uri %q must be absolute and without fragment", raw)
	}
	return nil
}

func intersect(declared, supported []string) []string {
	var out []string
	for _, v := range declared {
		if slices.Contains(supported, v) && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// digest covers the properties whose change draft-03 §10.5 calls security
// relevant.
func digest(doc Document) string {
	var jwks bytes.Buffer
	if len(doc.JWKS) > 0 {
		_ = json.Compact(&jwks, doc.JWKS)
	}
	b, _ := json.Marshal(struct {
		RedirectURIs  []string `json:"r"`
		GrantTypes    []string `json:"g"`
		ResponseTypes []string `json:"rt"`
		Scope         string   `json:"s"`
		Method        string   `json:"m"`
		Methods       []string `json:"ms"`
		SigningAlg    string   `json:"a"`
		JWKS          string   `json:"k"`
		JWKSURI       string   `json:"ku"`
		ClientName    string   `json:"n"`
		LogoURI       string   `json:"l"`
	}{
		doc.RedirectURIs, doc.GrantTypes, doc.ResponseTypes, doc.Scope, doc.TokenEndpointAuthMethod,
		doc.TokenEndpointAuthMethodsSupported, doc.TokenEndpointAuthSigningAlg, jwks.String(), doc.JWKSURI,
		doc.ClientName, doc.LogoURI,
	})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
