package clientauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/dexidp/dex/storage"
)

// Metadata is the authentication part of validated client metadata, such as
// a Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document-03).
// Retrieving and validating the document is the metadata source's job; this
// package only derives the authentication policy from it.
type Metadata struct {
	TokenEndpointAuthMethod           string          `json:"token_endpoint_auth_method,omitempty"`
	TokenEndpointAuthMethodsSupported []string        `json:"token_endpoint_auth_methods_supported,omitempty"`
	TokenEndpointAuthSigningAlg       string          `json:"token_endpoint_auth_signing_alg,omitempty"`
	JWKS                              json.RawMessage `json:"jwks,omitempty"`
	JWKSURI                           string          `json:"jwks_uri,omitempty"`
}

// MetadataAuthMethods are the methods Dex supports for metadata-resolved
// clients, in order of preference. Shared-secret methods cannot be used by
// such clients.
var MetadataAuthMethods = []string{storage.AuthMethodPrivateKeyJWT, storage.AuthMethodNone}

// ErrMetadataAuthentication rejects metadata whose authentication cannot be
// used. The request it belongs to fails with invalid_client.
var ErrMetadataAuthentication = errors.New("client metadata: unusable authentication")

func metadataError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMetadataAuthentication, fmt.Sprintf(format, args...))
}

// AuthenticationFromMetadata derives a client's authentication policy from
// its metadata, following draft-ietf-oauth-client-id-metadata-document-03 §5:
//
//   - The plural token_endpoint_auth_methods_supported takes precedence. The
//     singular token_endpoint_auth_method is read only without it, and when
//     both are present the singular value must be one of the plural ones.
//     Without either, the method is none; the RFC 7591 default
//     client_secret_basic is not applied.
//   - Shared-secret methods must not appear, nor both jwks and jwks_uri.
//     A jwks must hold only public asymmetric keys, whatever the method.
//   - The declared methods are intersected with supported, in Dex's order of
//     preference. When the client declares private_key_jwt and Dex supports
//     it, it is required; the client must then publish jwks or jwks_uri.
//     An empty intersection is an error.
//
// It returns the policy and whether the client is public (method none).
// supported nil means MetadataAuthMethods.
//
// The jwks_uri of untrusted metadata is copied as is. The KeyResolver does not
// restrict the addresses a URI resolves to; a caller serving untrusted
// metadata must give it an HTTP client that refuses internal addresses.
func AuthenticationFromMetadata(md Metadata, supported []string) (*storage.ClientAuthentication, bool, error) {
	if supported == nil {
		supported = MetadataAuthMethods
	}
	declared := md.TokenEndpointAuthMethodsSupported
	switch {
	case md.TokenEndpointAuthMethodsSupported != nil && md.TokenEndpointAuthMethod != "":
		if !slices.Contains(md.TokenEndpointAuthMethodsSupported, md.TokenEndpointAuthMethod) {
			return nil, false, metadataError("token_endpoint_auth_method %q is not in token_endpoint_auth_methods_supported", md.TokenEndpointAuthMethod)
		}
	case md.TokenEndpointAuthMethodsSupported == nil && md.TokenEndpointAuthMethod != "":
		declared = []string{md.TokenEndpointAuthMethod}
	case md.TokenEndpointAuthMethodsSupported == nil:
		declared = []string{storage.AuthMethodNone}
	}
	if len(declared) == 0 {
		return nil, false, metadataError("token_endpoint_auth_methods_supported is empty")
	}
	for _, m := range append(slices.Clone(declared), md.TokenEndpointAuthMethod) {
		if strings.HasPrefix(m, "client_secret_") {
			return nil, false, metadataError("shared-secret method %q cannot be used", m)
		}
	}
	if len(md.JWKS) > 0 && md.JWKSURI != "" {
		return nil, false, metadataError("jwks and jwks_uri must not both be present")
	}
	// draft-03 §4.1: a document must not hold private or symmetric keys.
	// The keys are checked whenever they are published, also when the
	// client authenticates with none and never uses them.
	if len(md.JWKS) > 0 {
		if _, err := storage.ParseClientJWKS(md.JWKS); err != nil {
			return nil, false, metadataError("%v", err)
		}
	}

	var method string
	for _, m := range MetadataAuthMethods {
		if slices.Contains(supported, m) && slices.Contains(declared, m) {
			method = m
			break
		}
	}
	switch method {
	case "":
		return nil, false, metadataError("none of the declared methods %q is supported", declared)
	case storage.AuthMethodNone:
		return &storage.ClientAuthentication{Methods: []string{storage.AuthMethodNone}}, true, nil
	}

	auth := &storage.ClientAuthentication{Methods: []string{storage.AuthMethodPrivateKeyJWT}, JWKS: md.JWKS, JWKSURI: md.JWKSURI}
	if md.TokenEndpointAuthSigningAlg != "" {
		auth.SigningAlgs = []string{md.TokenEndpointAuthSigningAlg}
	}
	if err := (storage.Client{Authentication: auth}).ValidateAuthentication(); err != nil {
		return nil, false, metadataError("%v", err)
	}
	return auth, false, nil
}
