package signer

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"

	jose "github.com/go-jose/go-jose/v4"
)

// TypeAccessToken is the JWT "typ" header of RFC 9068 access tokens: the
// resource-bound access tokens Dex issues.
const TypeAccessToken = "at+jwt"

// ErrKeysUnavailable wraps a failure to read the signer's validation keys,
// such as a storage outage. It says nothing about the token: callers answer
// it with a server error, never as an invalid token.
var ErrKeysUnavailable = errors.New("signing keys unavailable")

// TypeDexAccessToken is the JWT "typ" header of the ordinary access tokens
// Dex issues to clients with a legacy ID-JAG policy. They carry ID token
// claims (aud is the client, no client_id), so they do not claim RFC 9068;
// the type still keeps them from passing where an ID token is required.
const TypeDexAccessToken = "dex-access+jwt"

// KeySet implements the oidc.KeySet interface backed by a Dex Signer,
// verifying a JWT's signature against the signer's current validation keys.
type KeySet struct {
	Signer Signer
	// AcceptAccessTokens also accepts tokens typed as access tokens. Only
	// verifiers that take an access token, such as userinfo and introspection,
	// set it, so a typed access token is refused where an ID token is required.
	AcceptAccessTokens bool

	// keysFailed records that a verification failed because the validation
	// keys could not be read. Verifiers that do not wrap the KeySet's error,
	// such as go-oidc's, lose ErrKeysUnavailable; KeysUnavailable reports it.
	keysFailed atomic.Bool
}

// KeysUnavailable reports whether a verification through k failed because
// the signer's validation keys could not be read (ErrKeysUnavailable).
func (k *KeySet) KeysUnavailable() bool {
	return k.keysFailed.Load()
}

func (k *KeySet) VerifySignature(ctx context.Context, jwt string) (payload []byte, err error) {
	jws, err := jose.ParseSigned(jwt, []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.ES256, jose.ES384, jose.ES512})
	if err != nil {
		return nil, err
	}

	// ID tokens and untyped access tokens carry no typ or "JWT". Typed access
	// tokens carry "at+jwt" (or, issued to a client with a legacy ID-JAG
	// policy, "dex-access+jwt"; earlier versions typed those "at+jwt" too)
	// and pass only when AcceptAccessTokens is set. Other typed tokens, such
	// as ID-JAGs, never pass, because Dex does not verify them itself.
	if typ, ok := jws.Signatures[0].Protected.ExtraHeaders[jose.HeaderType]; ok {
		s, _ := typ.(string)
		s = strings.TrimPrefix(strings.ToLower(s), "application/")
		accessToken := s == TypeAccessToken || s == TypeDexAccessToken
		if !strings.EqualFold(s, "JWT") && !(k.AcceptAccessTokens && accessToken) {
			return nil, fmt.Errorf("JWT typ %v is not accepted", typ)
		}
	}

	keyID := ""
	for _, sig := range jws.Signatures {
		keyID = sig.Header.KeyID
		break
	}

	keys, err := k.Signer.ValidationKeys(ctx)
	if err != nil {
		k.keysFailed.Store(true)
		return nil, fmt.Errorf("%w: %w", ErrKeysUnavailable, err)
	}

	for _, key := range keys {
		if keyID == "" || key.KeyID == keyID {
			if payload, err := jws.Verify(key); err == nil {
				return payload, nil
			}
		}
	}

	return nil, errors.New("failed to verify id token signature")
}
