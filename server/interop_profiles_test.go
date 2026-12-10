package server

// Provider profiles (mayflower/dex#15): the documented shapes of ChatGPT's
// and Claude Code's Client ID Metadata Documents and of Anthropic's
// managed-agent WAGs, kept as sanitized fixtures in
// testdata/agent-identity. These are fixture runs, not live integrations.

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// loadProfile reads a fixture and substitutes {{name}} placeholders.
func loadProfile(t *testing.T, name string, vars map[string]string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("testdata/agent-identity/" + name)
	require.NoError(t, err)
	s := string(raw)
	for k, v := range vars {
		s = strings.ReplaceAll(s, "{{"+k+"}}", v)
	}
	require.NotContains(t, s, "{{", "unreplaced placeholder")
	var doc map[string]any
	require.NoError(t, json.Unmarshal([]byte(s), &doc))
	return doc
}

func TestInteropProviderProfiles(t *testing.T) {
	t.Run("authorization server metadata the clients require", func(t *testing.T) {
		f := newCIMDFixture(t)
		e := newInteropEnv(t, enableCIMD(f))
		var meta struct {
			CIMD          bool     `json:"client_id_metadata_document_supported"`
			Iss           bool     `json:"authorization_response_iss_parameter_supported"`
			PKCE          []string `json:"code_challenge_methods_supported"`
			AuthMethods   []string `json:"token_endpoint_auth_methods_supported"`
			Scopes        []string `json:"scopes_supported"`
			Issuer        string   `json:"issuer"`
			TokenEndpoint string   `json:"token_endpoint"`
		}
		require.NoError(t, e.provider.Claims(&meta))
		// Both: CIMD advertised, S256.
		require.True(t, meta.CIMD)
		require.Contains(t, meta.PKCE, "S256")
		// ChatGPT: RFC 9207 iss for the stable client URL; private_key_jwt.
		require.True(t, meta.Iss)
		require.Contains(t, meta.AuthMethods, "private_key_jwt")
		// Claude: "none" for CIMD; offline_access is requested when listed.
		require.Contains(t, meta.AuthMethods, "none")
		require.Contains(t, meta.Scopes, oidc.ScopeOfflineAccess)
		require.Equal(t, e.issuer, meta.Issuer)
	})

	t.Run("ChatGPT-shaped CIMD client with private_key_jwt", func(t *testing.T) {
		f := newCIMDFixture(t)
		e := newInteropEnv(t, enableCIMD(f))
		ctx := t.Context()
		doc := loadProfile(t, "chatgpt-cimd.json", map[string]string{"origin": f.URL})
		id := doc["client_id"].(string)
		require.True(t, strings.HasSuffix(id, "/oauth/client.json"))
		key := newKeyClient(t, id)
		f.serveJSON(t, "/oauth/jwks.json", key.jwks(t))
		f.serveJSON(t, "/oauth/client.json", doc)
		redirect := doc["redirect_uris"].([]any)[0].(string)
		require.NoError(t, e.server.storage.CreateResource(ctx, metadataResource(crmResource, id)))
		require.NoError(t, e.server.storage.CreateClient(ctx, introspector("rs-crm", crmResource)))

		authURL, verifier := metadataAuthURL(e.issuer, id, redirect, "mock", crmResource, "crm.read")
		loc, page := consentAndAuthorize(t, browserFor(e.client.Transport, e.issuer), authURL)
		require.Equal(t, "chatgpt.com", loc.Host)
		require.Equal(t, "/connector_platform_oauth_redirect", loc.Path)
		require.Equal(t, e.issuer, loc.Query().Get("iss"), "iss in the authorization response")
		require.Contains(t, page, "data-declared-name>ChatGPT<")

		// ChatGPT sends resource on the token request as well.
		form := assertionParams(key.assertion(t, e.issuer))
		form.Set("grant_type", "authorization_code")
		form.Set("code", loc.Query().Get("code"))
		form.Set("code_verifier", verifier)
		form.Set("redirect_uri", redirect)
		form.Set("resource", crmResource)
		status, body := postForm(t, e.client, e.issuer+"/token", form)
		require.Equal(t, http.StatusOK, status, body)
		in := introspectWith(t, e.client, e.issuer, body["access_token"].(string), "rs-crm")
		require.Equal(t, true, in["active"])
		require.Equal(t, crmResource, in["aud"])
		require.Equal(t, id, in["client_id"])

		// The document lists "none" too, but declared private_key_jwt: a
		// redemption without an assertion is refused.
		authURL, verifier = metadataAuthURL(e.issuer, id, redirect, "mock", crmResource, "crm.read")
		loc, _ = consentAndAuthorize(t, browserFor(e.client.Transport, e.issuer), authURL)
		status, body = postForm(t, e.client, e.issuer+"/token", url.Values{
			"grant_type": {"authorization_code"}, "client_id": {id}, "code": {loc.Query().Get("code")},
			"code_verifier": {verifier}, "redirect_uri": {redirect}, "resource": {crmResource},
		})
		require.Equal(t, http.StatusUnauthorized, status, body)
		require.Equal(t, "invalid_client", body["error"])
	})

	t.Run("Claude Code-shaped CIMD client on a loopback port", func(t *testing.T) {
		f := newCIMDFixture(t)
		e := newInteropEnv(t, enableCIMD(f))
		ctx := t.Context()
		doc := loadProfile(t, "claude-code-cimd.json", map[string]string{"origin": f.URL})
		id := doc["client_id"].(string)
		f.serveJSON(t, "/oauth/claude-code-client-metadata", doc)
		require.NoError(t, e.server.storage.CreateResource(ctx, metadataResource(crmResource, id)))
		require.NoError(t, e.server.storage.CreateClient(ctx, introspector("rs-crm", crmResource)))

		// An ephemeral port, as Claude Code listens on.
		redirect := "http://localhost:3118/callback"
		authURL, verifier := metadataAuthURL(e.issuer, id, redirect, "mock", crmResource, "crm.read", oidc.ScopeOfflineAccess)
		loc, _ := consentAndAuthorize(t, browserFor(e.client.Transport, e.issuer), authURL)
		require.Equal(t, "localhost:3118", loc.Host)
		status, body := postForm(t, e.client, e.issuer+"/token", url.Values{
			"grant_type": {"authorization_code"}, "client_id": {id}, "code": {loc.Query().Get("code")},
			"code_verifier": {verifier}, "redirect_uri": {redirect},
		})
		require.Equal(t, http.StatusOK, status, body)
		refresh := body["refresh_token"].(string)
		require.NotEmpty(t, refresh)

		// Public clients: refresh tokens rotate, the old one is invalid_grant.
		status, body = postForm(t, e.client, e.issuer+"/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh}})
		require.Equal(t, http.StatusOK, status, body)
		require.NotEqual(t, refresh, body["refresh_token"])
		status, body = postForm(t, e.client, e.issuer+"/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {refresh}})
		require.Equal(t, http.StatusBadRequest, status, body)
		require.Equal(t, "invalid_grant", body["error"])

		// Another loopback path is not a registered callback.
		authURL, _ = metadataAuthURL(e.issuer, id, "http://localhost:3118/other", "mock", crmResource, "crm.read")
		resp, err := browserFor(e.client.Transport, e.issuer).Get(authURL)
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	})

	t.Run("Anthropic-shaped managed-agent WAG", func(t *testing.T) {
		e := newWAGEnv(t)
		profile := loadProfile(t, "anthropic-wag-claims.json", map[string]string{"issuer": remoteWIP, "audience": e.url})
		header := profile["header"].(map[string]any)
		require.Equal(t, "ES256", header["alg"])
		claims := profile["claims"].(map[string]any)
		now := time.Now()
		claims["iat"] = now.Unix()
		claims["nbf"] = now.Add(-time.Duration(profile["notBeforeSkewSeconds"].(float64)) * time.Second).Unix()
		claims["exp"] = now.Add(time.Duration(profile["lifetimeSeconds"].(float64)) * time.Second).Unix()
		claims["jti"] = strings.ToUpper(strings.ReplaceAll(uuid.NewString(), "-", ""))[:26]
		wag := e.remote.sign(t, header["typ"].(string), claims, nil)

		r := e.redeem(wag, resource(ordersAPI))
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, "Bearer", r.str("token_type"))
		require.Equal(t, "orders.read", r.str("scope"))
		_, hasRefresh := r.body["refresh_token"]
		require.False(t, hasRefresh)
		in := e.introspect(r.str("access_token"))
		require.Equal(t, true, in["active"])

		// The receiver rejects a repeated jti.
		again := e.redeem(wag, resource(ordersAPI))
		require.Equal(t, http.StatusBadRequest, again.status, again.body)
		require.Equal(t, "invalid_grant", again.str("error"))

		// A longer lifetime than the configured bound is refused.
		claims["jti"] = uuid.NewString()
		claims["exp"] = now.Add(10 * time.Minute).Unix()
		long := e.redeem(e.remote.sign(t, "oauth-wag+jwt", claims, nil), resource(ordersAPI))
		require.Equal(t, http.StatusBadRequest, long.status, long.body)
		require.Equal(t, "invalid_grant", long.str("error"))
	})
}
