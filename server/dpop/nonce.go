package dpop

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/dexidp/dex/server/signer"
)

// NonceType is the JOSE typ of a Dex DPoP nonce. No other Dex token carries
// it, so a nonce is never accepted as a token, nor a token as a nonce.
const NonceType = "dpop-nonce+jwt"

// Nonces issues and checks server-provided DPoP nonces (RFC 9449 §8). A
// nonce is a short JWS signed with Dex's signing key: every replica sharing
// the keys accepts the nonces of the others without shared nonce state, and
// a client cannot predict one. Each replica signs a new nonce at most once
// per refresh interval, so challenges cost no signature per request.
type Nonces struct {
	Signer   signer.Signer
	Issuer   string
	Lifetime time.Duration
	Now      func() time.Time

	mu      sync.Mutex
	current string
	renew   time.Time
}

// nonceAlgorithms are the algorithms Dex's signers sign with.
var nonceAlgorithms = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.ES256, jose.ES384, jose.ES512,
	jose.MLDSA44, jose.MLDSA65, jose.MLDSA87,
}

type nonceClaims struct {
	Issuer   string `json:"iss"`
	IssuedAt int64  `json:"iat"`
	Expiry   int64  `json:"exp"`
	Random   string `json:"n"`
}

func (n *Nonces) now() time.Time {
	if n.Now != nil {
		return n.Now()
	}
	return time.Now()
}

func (n *Nonces) lifetime() time.Duration {
	if n.Lifetime > 0 {
		return n.Lifetime
	}
	return DefaultNonceLifetime
}

// Current returns a nonce valid for at least 80% of the nonce lifetime.
func (n *Nonces) Current(ctx context.Context) (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now()
	if n.current != "" && now.Before(n.renew) {
		return n.current, nil
	}
	r := make([]byte, 16)
	if _, err := rand.Read(r); err != nil {
		return "", err
	}
	payload, err := json.Marshal(nonceClaims{
		Issuer: n.Issuer, IssuedAt: now.Unix(), Expiry: now.Add(n.lifetime()).Unix(),
		Random: base64.RawURLEncoding.EncodeToString(r),
	})
	if err != nil {
		return "", err
	}
	nonce, err := n.Signer.SignWithType(ctx, payload, NonceType)
	if err != nil {
		return "", fmt.Errorf("sign DPoP nonce: %w", err)
	}
	n.current, n.renew = nonce, now.Add(n.lifetime()/5)
	return nonce, nil
}

// Valid reports whether nonce is a current nonce of this issuer. An error
// means the signing keys could not be read: the nonce was not judged, and
// the caller answers a server error, not a nonce challenge.
func (n *Nonces) Valid(ctx context.Context, nonce string) (bool, error) {
	if nonce == "" || len(nonce) > maxProofLength {
		return false, nil
	}
	jws, err := jose.ParseSignedCompact(nonce, nonceAlgorithms)
	if err != nil || len(jws.Signatures) != 1 {
		return false, nil
	}
	if typ, _ := jws.Signatures[0].Protected.ExtraHeaders[jose.HeaderType].(string); !strings.EqualFold(typ, NonceType) {
		return false, nil
	}
	keys, err := n.Signer.ValidationKeys(ctx)
	if err != nil {
		return false, fmt.Errorf("read DPoP nonce validation keys: %w", err)
	}
	kid := jws.Signatures[0].Protected.KeyID
	for _, key := range keys {
		if kid != "" && key.KeyID != kid {
			continue
		}
		payload, err := jws.Verify(key)
		if err != nil {
			continue
		}
		var c nonceClaims
		if json.Unmarshal(payload, &c) != nil || c.Issuer != n.Issuer {
			return false, nil
		}
		now := n.now()
		iat, exp := time.Unix(c.IssuedAt, 0), time.Unix(c.Expiry, 0)
		return !iat.After(now.Add(clockSkew)) && now.Before(exp) && exp.Sub(iat) <= n.lifetime(), nil
	}
	return false, nil
}
