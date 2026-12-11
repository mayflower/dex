package assertion

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
)

// TestStaticKeySetHonorsKeyParameters: an inline jwks key signs only for
// its own kid, alg and use, as a jwksURI's keys do (RFC 8725 §3.1).
func TestStaticKeySetHonorsKeyParameters(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: priv, KeyID: "k1"}}, nil)
	require.NoError(t, err)
	jws, err := signer.Sign([]byte(`{}`))
	require.NoError(t, err)
	raw, err := jws.CompactSerialize()
	require.NoError(t, err)

	pub := &priv.PublicKey
	for name, tc := range map[string]struct {
		key jose.JSONWebKey
		ok  bool
	}{
		"matching key":           {jose.JSONWebKey{Key: pub, KeyID: "k1", Algorithm: "ES256", Use: "sig"}, true},
		"no declared parameters": {jose.JSONWebKey{Key: pub}, true},
		"another kid":            {jose.JSONWebKey{Key: pub, KeyID: "k2"}, false},
		"another algorithm":      {jose.JSONWebKey{Key: pub, KeyID: "k1", Algorithm: "ES384"}, false},
		"an encryption key":      {jose.JSONWebKey{Key: pub, KeyID: "k1", Use: "enc"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := staticKeySet{tc.key}.VerifySignature(t.Context(), raw)
			if tc.ok {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}
