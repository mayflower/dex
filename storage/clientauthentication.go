package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"

	"github.com/go-jose/go-jose/v4"
)

// Client authentication methods, named as in the OAuth 2.0 "Token Endpoint
// Authentication Method" registry.
const (
	AuthMethodNone              = "none"
	AuthMethodClientSecretBasic = "client_secret_basic"
	AuthMethodClientSecretPost  = "client_secret_post"
	AuthMethodPrivateKeyJWT     = "private_key_jwt"
)

// ClientAuthSigningAlgorithms is the server-wide allowlist of private_key_jwt
// signature algorithms: asymmetric algorithms only. A client may narrow it.
var ClientAuthSigningAlgorithms = []string{
	string(jose.RS256), string(jose.RS384), string(jose.RS512),
	string(jose.PS256), string(jose.PS384), string(jose.PS512),
	string(jose.ES256), string(jose.ES384), string(jose.ES512),
	string(jose.EdDSA),
}

// MaxClientJWKSKeys bounds a client's key set, inline or fetched.
const MaxClientJWKSKeys = 16

// ClientAuthentication is a client's authentication policy. The registration
// source, redirect behavior and grant permissions are configured elsewhere.
type ClientAuthentication struct {
	// Methods lists the token endpoint authentication methods the client may
	// use. A request with any other method fails; there is no fallback.
	// Empty keeps the default (see Client.AuthMethods).
	Methods []string `json:"methods,omitempty"`
	// JWKS is an inline JSON Web Key Set of the client's public keys for
	// private_key_jwt. Exactly one of JWKS and JWKSURI is required for it.
	JWKS json.RawMessage `json:"jwks,omitempty"`
	// JWKSURI is where Dex fetches the client's public keys (https, or http
	// for loopback hosts).
	JWKSURI string `json:"jwksURI,omitempty"`
	// SigningAlgs narrows the accepted assertion signature algorithms.
	// Empty accepts every algorithm in ClientAuthSigningAlgorithms.
	SigningAlgs []string `json:"signingAlgs,omitempty"`
}

// AuthMethods returns the client's effective authentication methods. Without
// an explicit list, a public client uses none and a confidential client the
// secret methods if it has a secret; a confidential client without a secret
// has no method.
func (c Client) AuthMethods() []string {
	if c.Authentication != nil && len(c.Authentication.Methods) > 0 {
		return c.Authentication.Methods
	}
	switch {
	case c.Public:
		return []string{AuthMethodNone}
	case c.Secret != "":
		return []string{AuthMethodClientSecretBasic, AuthMethodClientSecretPost}
	default:
		return nil
	}
}

// NeedsSecret reports whether a confidential client needs a secret: unless
// its explicit methods exclude both secret methods (a private_key_jwt-only
// client), it does.
func (c Client) NeedsSecret() bool {
	if c.Authentication == nil || len(c.Authentication.Methods) == 0 {
		return true
	}
	return slices.Contains(c.Authentication.Methods, AuthMethodClientSecretBasic) ||
		slices.Contains(c.Authentication.Methods, AuthMethodClientSecretPost)
}

// AcceptsAuthMethod reports whether the client may authenticate with method.
func (c Client) AcceptsAuthMethod(method string) bool {
	return slices.Contains(c.AuthMethods(), method)
}

// SigningAlgorithms returns the private_key_jwt algorithms the client may
// use.
func (a *ClientAuthentication) SigningAlgorithms() []string {
	if a == nil || len(a.SigningAlgs) == 0 {
		return ClientAuthSigningAlgorithms
	}
	return a.SigningAlgs
}

// ParseClientJWKS parses an inline client key set: 1 to MaxClientJWKSKeys
// valid public keys.
func ParseClientJWKS(raw []byte) (jose.JSONWebKeySet, error) {
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(raw, &set); err != nil {
		return set, fmt.Errorf("invalid jwks: %v", err)
	}
	if len(set.Keys) == 0 || len(set.Keys) > MaxClientJWKSKeys {
		return set, fmt.Errorf("jwks must hold 1 to %d keys", MaxClientJWKSKeys)
	}
	for _, k := range set.Keys {
		if !k.Valid() || !k.IsPublic() {
			return set, errors.New("jwks may hold only valid public keys")
		}
	}
	return set, nil
}

// ValidJWKSURI reports whether u may be fetched for client keys: an absolute
// https URL, or http for a loopback host.
func ValidJWKSURI(u string) bool {
	parsed, err := url.Parse(u)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" || parsed.Fragment != "" {
		return false
	}
	if parsed.Scheme == "https" {
		return true
	}
	if parsed.Scheme != "http" {
		return false
	}
	host := parsed.Hostname()
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ValidateAuthentication rejects an inconsistent authentication policy, so a
// mistake fails at configuration time instead of locking a client out or
// admitting an unintended method.
func (c Client) ValidateAuthentication() error {
	// An ID-JAG asserts the user's identity to another authorization server
	// on the client's word; draft-ietf-oauth-identity-assertion-authz-grant
	// requires the client to authenticate.
	if c.Public && c.Authorization != nil && c.Authorization.IDJAG != nil {
		return errors.New("authorization.idJAG: a public client cannot obtain ID-JAGs; client authentication is required")
	}
	a := c.Authentication
	if a == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, m := range a.Methods {
		switch m {
		case AuthMethodNone:
			if !c.Public {
				return errors.New("authentication.methods: none is only valid for a public client")
			}
		case AuthMethodClientSecretBasic, AuthMethodClientSecretPost:
			if c.Public {
				return fmt.Errorf("authentication.methods: a public client cannot use %s", m)
			}
			if c.Secret == "" {
				return fmt.Errorf("authentication.methods: %s requires a client secret", m)
			}
		case AuthMethodPrivateKeyJWT:
			if c.Public {
				return errors.New("authentication.methods: a public client cannot use private_key_jwt")
			}
		default:
			return fmt.Errorf("authentication.methods: unsupported method %q", m)
		}
		if seen[m] {
			return fmt.Errorf("authentication.methods: duplicate method %q", m)
		}
		seen[m] = true
	}
	keyAuth := seen[AuthMethodPrivateKeyJWT]
	hasKeys := len(a.JWKS) > 0 || a.JWKSURI != ""
	switch {
	case keyAuth && len(a.JWKS) > 0 && a.JWKSURI != "":
		return errors.New("authentication: configure either jwks or jwksURI, not both")
	case keyAuth && !hasKeys:
		return errors.New("authentication: private_key_jwt requires jwks or jwksURI")
	case !keyAuth && (hasKeys || len(a.SigningAlgs) > 0):
		return errors.New("authentication: jwks, jwksURI and signingAlgs apply only to private_key_jwt")
	}
	if len(a.JWKS) > 0 {
		if _, err := ParseClientJWKS(a.JWKS); err != nil {
			return fmt.Errorf("authentication.%w", err)
		}
	}
	if a.JWKSURI != "" && !ValidJWKSURI(a.JWKSURI) {
		return errors.New("authentication.jwksURI must be an https URL (http only for loopback hosts)")
	}
	algs := map[string]bool{}
	for _, alg := range a.SigningAlgs {
		if !slices.Contains(ClientAuthSigningAlgorithms, alg) {
			return fmt.Errorf("authentication.signingAlgs: %q is not an allowed asymmetric algorithm", alg)
		}
		if algs[alg] {
			return fmt.Errorf("authentication.signingAlgs: duplicate algorithm %q", alg)
		}
		algs[alg] = true
	}
	return nil
}
