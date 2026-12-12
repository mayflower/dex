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
	"io"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/publicsuffix"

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
	ReasonCertificate           = "metadata_untrusted_certificate"
	ReasonReservedCheck         = "reserved_client_id_check_failed"
	ReasonNotAllowed            = "metadata_client_not_allowed"
)

// MaxIdentifierLength bounds a client identifier URL (local limit). The
// identifier is stored as the client ID of auth requests, codes and refresh
// tokens, which MySQL holds in varchar(384) columns (storage/sql, ent), so a
// longer one could not be stored there.
const MaxIdentifierLength = 384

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
	if strings.HasSuffix(u.Host, ":") {
		return errors.New("empty port")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return errors.New("port out of range")
		}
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
	PostLogoutRedirectURIs            []string        `json:"post_logout_redirect_uris,omitempty"`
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
	// AllowedClients and AllowedDomains limit which client IDs resolve at
	// all (draft-03 §6.4: the server's trust policy). A client ID passes if
	// it equals an AllowedClients entry or its host matches an
	// AllowedDomains entry (see HostMatches). Both empty: every client ID
	// that passes the other checks resolves.
	AllowedClients []string
	AllowedDomains []string
	// AllowedConnectors, when not empty, are the connectors resolved
	// clients may log users in with, like a registered client's
	// allowedConnectors. Empty: all connectors.
	AllowedConnectors []string
}

// allowed reports whether the trust policy admits clientID.
func (p Policy) Allows(clientID string) bool {
	if len(p.AllowedClients) == 0 && len(p.AllowedDomains) == 0 {
		return true
	}
	if slices.Contains(p.AllowedClients, clientID) {
		return true
	}
	u, err := url.Parse(clientID)
	if err != nil {
		return false
	}
	// A domain entry names a host's https service, not every port on it: a
	// client ID on another port needs an AllowedClients entry.
	if port := u.Port(); port != "" && port != "443" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for _, d := range p.AllowedDomains {
		if HostMatches(d, host) {
			return true
		}
	}
	return false
}

// HostMatches reports whether host matches pattern: the same host name, or
// for "*.example.com" any host below example.com (not example.com itself)
// whose registrable domain is not below example.com. A host under a public
// suffix within the pattern (evil.s3.amazonaws.com for "*.amazonaws.com")
// belongs to another owner and does not match. Matching ignores case. host
// carries no port.
func HostMatches(pattern, host string) bool {
	pattern, host = strings.ToLower(pattern), strings.ToLower(host)
	name, ok := strings.CutPrefix(pattern, "*.")
	if !ok {
		return host == pattern
	}
	if !strings.HasSuffix(host, "."+name) {
		return false
	}
	suffix, _ := publicsuffix.PublicSuffix(host)
	return suffix != name && !strings.HasSuffix(suffix, "."+name)
}

// ValidateDomainPattern checks an AllowedDomains entry: a host name, or
// "*." followed by a host name that is not a public suffix (such as "com",
// "co.uk" or "github.io"), so a pattern never covers the sites of
// unrelated owners.
func ValidateDomainPattern(pattern string) error {
	name, wildcard := strings.CutPrefix(pattern, "*.")
	if name == "" || strings.ContainsAny(name, "*/:@?# ") {
		return fmt.Errorf("%q is not a host name or *.host pattern", pattern)
	}
	for _, r := range name {
		if r > unicode.MaxASCII {
			// Client ID URLs carry ASCII hosts only (ValidateIdentifier).
			return fmt.Errorf("%q is not ASCII: write an internationalized domain name in punycode (xn--...)", pattern)
		}
	}
	labels := strings.Split(name, ".")
	for _, l := range labels {
		if l == "" {
			return fmt.Errorf("%q has an empty label", pattern)
		}
	}
	if wildcard {
		if len(labels) < 2 {
			return fmt.Errorf("%q would cover a whole top-level domain", pattern)
		}
		if suffix, _ := publicsuffix.PublicSuffix(strings.ToLower(name)); suffix == strings.ToLower(name) {
			return fmt.Errorf("%q would cover every site under the public suffix %q", pattern, suffix)
		}
	}
	return nil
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

// maxDepth bounds the nesting of a document. Every property Dex reads is at
// most four levels deep (jwks.keys[i].x5c[j]).
const maxDepth = 16

// checkShape walks the JSON tokens of a document: one top-level object, no
// duplicate member names in any object (parsers resolve them differently, so
// two readers of one document could see two clients), bounded nesting and
// no trailing data.
func checkShape(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errors.New("not an object")
	}
	type frame struct {
		object bool
		names  map[string]bool
		key    bool // the next token of an object is a member name
	}
	stack := []frame{{object: true, names: map[string]bool{}, key: true}}
	for len(stack) > 0 {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		top := &stack[len(stack)-1]
		if top.object && top.key {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				continue
			}
			name, ok := tok.(string)
			if !ok {
				return errors.New("invalid member name")
			}
			if top.names[name] {
				return fmt.Errorf("duplicate member %q", name)
			}
			top.names[name] = true
			top.key = false
			continue
		}
		if top.object {
			top.key = true
		}
		switch d, _ := tok.(json.Delim); d {
		case '{', '[':
			if len(stack) >= maxDepth {
				return errors.New("too deeply nested")
			}
			stack = append(stack, frame{object: d == '{', names: map[string]bool{}, key: d == '{'})
		case ']', '}':
			stack = stack[:len(stack)-1]
		}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

// decodeDocument decodes a document strictly. Member names are matched
// exactly, as JSON defines them: encoding/json would match struct fields
// case-insensitively, so a "CLIENT_ID" member could stand in for client_id
// or a "Redirect_URIs" member for redirect_uris. Members Dex does not use,
// in any spelling, are ignored.
func decodeDocument(body []byte) (Document, map[string]json.RawMessage, error) {
	var doc Document
	if err := checkShape(body); err != nil {
		return doc, nil, err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return doc, nil, err
	}
	for name, dst := range map[string]any{
		"client_id":                             &doc.ClientID,
		"client_name":                           &doc.ClientName,
		"client_uri":                            &doc.ClientURI,
		"logo_uri":                              &doc.LogoURI,
		"redirect_uris":                         &doc.RedirectURIs,
		"post_logout_redirect_uris":             &doc.PostLogoutRedirectURIs,
		"grant_types":                           &doc.GrantTypes,
		"response_types":                        &doc.ResponseTypes,
		"scope":                                 &doc.Scope,
		"token_endpoint_auth_method":            &doc.TokenEndpointAuthMethod,
		"token_endpoint_auth_methods_supported": &doc.TokenEndpointAuthMethodsSupported,
		"token_endpoint_auth_signing_alg":       &doc.TokenEndpointAuthSigningAlg,
		"jwks_uri":                              &doc.JWKSURI,
	} {
		if v, ok := raw[name]; ok {
			if err := json.Unmarshal(v, dst); err != nil {
				return doc, nil, fmt.Errorf("%s: %v", name, err)
			}
		}
	}
	// A null jwks is an absent one.
	if v, ok := raw["jwks"]; ok && string(v) != "null" {
		doc.JWKS = v
	}
	return doc, raw, nil
}

// parseDocument decodes and validates a document fetched from clientID and
// converts it into Dex's client model.
func parseDocument(clientID string, body []byte, policy Policy) (clientlookup.Client, string, error) {
	doc, raw, err := decodeDocument(body)
	if err != nil {
		return clientlookup.Client{}, "", terminal(ReasonMalformed, err)
	}
	for _, p := range forbiddenProperties {
		if _, ok := raw[p]; ok {
			return clientlookup.Client{}, "", terminal(ReasonForbiddenProperty, fmt.Errorf("property %q is not allowed", p))
		}
	}
	// draft-03 §4: client_id is required and equals the URL the document
	// was fetched from, by simple string comparison. A document without one
	// is malformed; only a document naming another client is a mismatch
	// (which revokes the client's grants, §6.1).
	if doc.ClientID == "" {
		return clientlookup.Client{}, "", terminal(ReasonMalformed, errors.New("client_id is required"))
	}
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
	// Post-logout redirect URIs (OpenID Connect RP-Initiated Logout §3.1)
	// follow the same rules.
	for _, u := range slices.Concat(doc.RedirectURIs, doc.PostLogoutRedirectURIs) {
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
		ID:                     clientID,
		Name:                   doc.ClientName,
		RedirectURIs:           doc.RedirectURIs,
		PostLogoutRedirectURIs: doc.PostLogoutRedirectURIs,
		Public:                 public,
		Authentication:         auth,
		AllowedConnectors:      slices.Clone(policy.AllowedConnectors),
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

// validRedirectURI applies the MCP authorization profile: every redirect
// URI is https, or http on a loopback host (localhost, 127.0.0.0/8, [::1];
// RFC 8252 §7.3). Custom schemes and other http hosts are refused. The host
// must be ASCII without percent-encoding, so the consent page shows it as the
// browser will reach it (an internationalized host is registered in its
// A-label form, xn--…), and must carry no userinfo, which could make the
// URI look as if it went to another host.
func validRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("redirect_uri %q: %v", raw, err)
	}
	if !u.IsAbs() || u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("redirect_uri %q must be absolute and without fragment", raw)
	}
	if u.Opaque != "" || u.Host == "" || u.User != nil {
		return fmt.Errorf("redirect_uri %q must have a host and no userinfo", raw)
	}
	authority, _, _ := strings.Cut(raw[len(u.Scheme)+len("://"):], "/")
	authority, _, _ = strings.Cut(authority, "?")
	if strings.ContainsFunc(authority, func(r rune) bool { return r <= 0x20 || r >= 0x7f || r == '%' }) {
		return fmt.Errorf("redirect_uri %q: the host must be ASCII without percent-encoding", raw)
	}
	switch {
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && isLoopbackHost(u.Hostname()):
		return nil
	}
	return fmt.Errorf("redirect_uri %q must be https, or http on a loopback host", raw)
}

// isLoopbackHost reports whether host (without port or brackets) is
// localhost or a loopback address (127.0.0.0/8, ::1).
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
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
