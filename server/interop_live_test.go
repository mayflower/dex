package server

// Live vendor integrations (mayflower/dex#15). These tests run only when
// explicitly invoked with real beta access; without it they are skipped and
// the integration stays untested in docs/agent-identity/interop.md. They
// talk to a deployed Dex over HTTPS and never print tokens.

import (
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestInteropLiveWAG redeems a workload authorization grant issued by a real
// workload identity provider (for example Anthropic managed agents) at a
// deployed Dex that trusts it (docs/agent-identity/wag.md):
//
//	DEX_LIVE_ISSUER     the deployed Dex issuer (the WAG's audience)
//	DEX_LIVE_WAG        a fresh WAG, at most 45 seconds old
//	DEX_LIVE_RESOURCE   the resource whose workload grant admits the agent
//	DEX_LIVE_RS_ID, DEX_LIVE_RS_SECRET  optional: an introspection client
func TestInteropLiveWAG(t *testing.T) {
	issuer, wag, resource := os.Getenv("DEX_LIVE_ISSUER"), os.Getenv("DEX_LIVE_WAG"), os.Getenv("DEX_LIVE_RESOURCE")
	if issuer == "" || wag == "" || resource == "" {
		t.Skip("live WAG integration not invoked: set DEX_LIVE_ISSUER, DEX_LIVE_WAG and DEX_LIVE_RESOURCE")
	}
	// Record the provider's shape, never the grant itself.
	parts := strings.Split(wag, ".")
	require.Len(t, parts, 3)
	var header, claims map[string]any
	for i, v := range []*map[string]any{&header, &claims} {
		raw, err := base64.RawURLEncoding.DecodeString(parts[i])
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(raw, v))
	}
	exp, okExp := claims["exp"].(float64)
	iat, okIat := claims["iat"].(float64)
	require.True(t, okExp && okIat, "the WAG has numeric exp and iat")
	t.Logf("provider: iss=%v typ=%v alg=%v lifetime=%vs claims=%v", claims["iss"], header["typ"], header["alg"],
		exp-iat, slices.Sorted(maps.Keys(claims)))

	resp, err := http.PostForm(issuer+"/token", url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {wag}, "resource": {resource},
	})
	require.NoError(t, err)
	defer resp.Body.Close()
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	require.Equal(t, http.StatusOK, resp.StatusCode, "error=%v %v", body["error"], body["error_description"])
	t.Logf("redeemed: token_type=%v expires_in=%v scope=%v", body["token_type"], body["expires_in"], body["scope"])

	// The same WAG is single use.
	again, err := http.PostForm(issuer+"/token", url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {wag}, "resource": {resource},
	})
	require.NoError(t, err)
	again.Body.Close()
	require.Equal(t, http.StatusBadRequest, again.StatusCode, "replay refused")

	if id := os.Getenv("DEX_LIVE_RS_ID"); id != "" {
		token, ok := body["access_token"].(string)
		require.True(t, ok, "access_token in the response")
		req, err := http.NewRequest(http.MethodPost, issuer+"/token/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(id, os.Getenv("DEX_LIVE_RS_SECRET"))
		r, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer r.Body.Close()
		var in map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&in))
		require.Equal(t, true, in["active"])
		t.Logf("introspection: active, aud=%v, assertion=%v", in["aud"], in["assertion"])
	}
}
