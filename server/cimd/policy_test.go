package cimd

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestConsentDigest: the consent digest follows what a user consented to
// (callbacks, name), not the client's keys, so key rotation does not ask
// users again while the full digest still records it.
func TestConsentDigest(t *testing.T) {
	f := newFixture(t)
	r, clk := newResolver(t, f)
	ctx := t.Context()
	keyed := func(jwks string, extra map[string]any) map[string]any {
		doc := publicDoc()
		doc["token_endpoint_auth_method"] = "private_key_jwt"
		doc["jwks"] = json.RawMessage(jwks)
		for k, v := range extra {
			doc[k] = v
		}
		return doc
	}
	resolve := func(doc map[string]any) (digest, consent string) {
		t.Helper()
		f.serve(t, "/rotating", doc)
		clk.add(time.Hour)
		c, err := r.Resolve(ctx, f.url("/rotating"))
		require.NoError(t, err)
		require.NotEmpty(t, c.Provenance.ConsentDigest)
		return c.Provenance.Digest, c.Provenance.ConsentDigest
	}

	d1, c1 := resolve(keyed(testJWKS, nil))
	rotated := strings.Replace(testJWKS, `"kid":"k1"`, `"kid":"k2"`, 1)
	d2, c2 := resolve(keyed(rotated, nil))
	require.NotEqual(t, d1, d2, "the key change is security relevant")
	require.Equal(t, c1, c2, "key rotation keeps the consent")

	_, c3 := resolve(keyed(rotated, map[string]any{"redirect_uris": []string{"https://app.example.com/cb", "https://app.example.com/other"}}))
	require.NotEqual(t, c2, c3, "a new callback needs new consent")
	_, c4 := resolve(keyed(rotated, map[string]any{"redirect_uris": []string{"https://app.example.com/cb", "https://app.example.com/other"}, "client_name": "Other"}))
	require.NotEqual(t, c3, c4, "a new name needs new consent")
}

// TestConfidentialClients: with ConfidentialClients set, private_key_jwt is
// available to the listed clients only.
func TestConfidentialClients(t *testing.T) {
	f := newFixture(t)
	r, _ := newResolver(t, f)
	ctx := t.Context()
	doc := func() map[string]any {
		d := publicDoc()
		d["token_endpoint_auth_method"] = "private_key_jwt"
		d["jwks"] = json.RawMessage(testJWKS)
		return d
	}
	f.serve(t, "/listed", doc())
	f.serve(t, "/unlisted", doc())
	f.serve(t, "/public", publicDoc())
	r.Policy.ConfidentialClients = []string{f.url("/listed")}

	c, err := r.Resolve(ctx, f.url("/listed"))
	require.NoError(t, err)
	require.False(t, c.Public)
	_, err = r.Resolve(ctx, f.url("/unlisted"))
	requireTerminal(t, err, ReasonAuthentication)
	c, err = r.Resolve(ctx, f.url("/public"))
	require.NoError(t, err)
	require.True(t, c.Public, "public clients need no listing")
}
