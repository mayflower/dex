package server

// Signing-key rotation across replicas (mayflower/dex#15): two replicas with
// their own local signers share the key set through storage. One rotates;
// both then sign with the new key and publish the old one for verification
// until it expires. Resource servers that verify with a cached key set (go-
// oidc) or fetch the JWKS of either replica (golang-jwt) accept tokens from
// before and after the rotation, and refresh tokens issued before it keep
// working.

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/dexidp/dex/server/signer"
)

// testClock is a clock the test advances.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// After moves the clock just past t, unless it is already later.
func (c *testClock) After(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if t.Add(time.Minute).After(c.now) {
		c.now = t.Add(time.Minute)
	}
}

// kidOf returns the key ID in a JWT's header.
func kidOf(t *testing.T, token string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[0])
	require.NoError(t, err)
	var h struct {
		Kid string `json:"kid"`
	}
	require.NoError(t, json.Unmarshal(raw, &h))
	require.NotEmpty(t, h.Kid)
	return h.Kid
}

func TestInteropKeyRotationAcrossReplicas(t *testing.T) {
	logClientVersions(t)
	const validFor = 6 * time.Hour
	for name, open := range replicaBackends(t) {
		t.Run(name, func(t *testing.T) {
			clock := &testClock{now: time.Now()}
			var signers []signer.Signer
			r := newReplicaPair(t, open, func(c *Config) {
				// Each replica has its own local signer on its own storage
				// connection, as separate Dex processes do.
				sig, err := (&signer.LocalConfig{KeysRotationPeriod: "1h", Algorithm: jose.ES256}).Open(t.Context(), c.Storage, validFor, clock.Now, newLogger(t))
				require.NoError(t, err)
				c.Signer = sig
				c.IDTokensValidFor = validFor
				signers = append(signers, sig)
			})
			require.Len(t, signers, 2)
			replica := func(i int) *http.Client {
				return &http.Client{Transport: &replicaTransport{replicas: []http.Handler{r.replicas[i]}}}
			}
			// published returns the key IDs replica i publishes.
			published := func(i int) map[string]any {
				return jwksKeys(t, replica(i), r.issuer+"/keys")
			}
			// verify checks an access token with golang-jwt against the JWKS
			// replica i publishes now.
			verify := func(i int, token string) error {
				keys := published(i)
				_, err := jwt.Parse(token, func(tok *jwt.Token) (any, error) {
					return keys[tok.Header["kid"].(string)], nil
				}, jwt.WithIssuer(r.issuer), jwt.WithAudience(r.resource), jwt.WithValidMethods([]string{"ES256"}))
				return err
			}
			// A resource server that cached the key set before the rotation.
			cached := oidc.NewRemoteKeySet(r.ctx, r.issuer+"/keys")
			provider, err := oidc.NewProvider(r.ctx, r.issuer)
			require.NoError(t, err)
			idVerifier := provider.Verifier(&oidc.Config{ClientID: r.clientID})

			// obtain runs the code flow through the balancer and redeems the
			// code on replica i, which signs the tokens.
			obtain := func(i int) *oauth2.Token {
				conf := r.conf(oidc.ScopeOpenID, oidc.ScopeOfflineAccess, "crm.read")
				verifier := oauth2.GenerateVerifier()
				params := authorize(t, browser(r.balancer), conf.AuthCodeURL("st", oauth2.S256ChallengeOption(verifier),
					oauth2.SetAuthURLParam("connector_id", r.connID), oauth2.SetAuthURLParam("resource", r.resource)))
				tok, err := conf.Exchange(oidc.ClientContext(t.Context(), replica(i)), params.Get("code"), oauth2.VerifierOption(verifier))
				require.NoError(t, err)
				return tok
			}

			before := obtain(0)
			kid1 := kidOf(t, before.AccessToken)
			for i := range 2 {
				require.Contains(t, published(i), kid1)
				require.NoError(t, verify(i, before.AccessToken))
			}
			_, err = cached.VerifySignature(t.Context(), before.AccessToken)
			require.NoError(t, err)

			// Replica A rotates once the period has passed. The clock follows
			// the stored keys: shared databases keep them between runs.
			keys, err := r.storage.GetKeys(t.Context())
			require.NoError(t, err)
			require.Equal(t, kid1, keys.SigningKeyPub.KeyID)
			clock.After(keys.NextRotation)
			signers[0].Start(t.Context())

			// A refresh token issued before the rotation works after
			// it (a new login of the same user and client would replace it);
			// the new tokens carry the new key.
			src := r.conf().TokenSource(oidc.ClientContext(t.Context(), replica(1)), &oauth2.Token{RefreshToken: before.RefreshToken, Expiry: time.Now().Add(-time.Second)})
			refreshed, err := src.Token()
			require.NoError(t, err)
			kid2 := kidOf(t, refreshed.AccessToken)
			require.NotEqual(t, kid1, kid2, "replica B signs with the key replica A rotated to")

			after := obtain(0)
			require.Equal(t, kid2, kidOf(t, after.AccessToken), "replica A signs with the new key")
			idToken, _ := after.Extra("id_token").(string)
			require.Equal(t, kid2, kidOf(t, idToken))
			_, err = idVerifier.Verify(t.Context(), idToken)
			require.NoError(t, err, "go-oidc fetches the new key")
			for i := range 2 {
				keys := published(i)
				require.Contains(t, keys, kid1, "replica %d still publishes the old key", i)
				require.Contains(t, keys, kid2, "replica %d publishes the new key", i)
				require.NoError(t, verify(i, before.AccessToken), "token from before the rotation")
				require.NoError(t, verify(i, after.AccessToken))
				require.NoError(t, verify(i, refreshed.AccessToken))
			}
			_, err = cached.VerifySignature(t.Context(), after.AccessToken)
			require.NoError(t, err, "a cached key set refetches for an unknown kid")

			// Once its verification window has passed, the next rotation
			// (by the other replica) retires the old key everywhere.
			keys, err = r.storage.GetKeys(t.Context())
			require.NoError(t, err)
			clock.After(keys.NextRotation)
			for _, k := range keys.VerificationKeys {
				if k.PublicKey.KeyID == kid1 {
					clock.After(k.Expiry)
				}
			}
			signers[1].Start(t.Context())
			for i := range 2 {
				keys := published(i)
				require.NotContains(t, keys, kid1, "replica %d retired the expired key", i)
				require.Contains(t, keys, kid2)
				require.Error(t, verify(i, before.AccessToken))
			}
			for i := range 2 {
				third := obtain(i)
				require.NotEqual(t, kid2, kidOf(t, third.AccessToken), "replica %d signs with the newest key", i)
				require.NoError(t, verify(1-i, third.AccessToken))
			}
		})
	}
}
