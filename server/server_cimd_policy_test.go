package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/storage"
)

// TestCIMDTrustPolicy: with allowedClients set, a metadata client outside
// the list is refused at /auth like an unknown client and its document is
// never fetched; a listed client logs users in only through
// allowedConnectors.
func TestCIMDTrustPolicy(t *testing.T) {
	f := newCIMDFixture(t)
	listed := f.URL + "/listed.json"
	httpServer, _ := newTestServerWith(t, []storage.Connector{mockConnector("mock"), mockConnector("other")}, func(c *Config) {
		enableCIMD(f)(c)
		c.ClientMetadata.Policy.AllowedClients = []string{listed}
		c.ClientMetadata.Policy.AllowedConnectors = []string{"mock"}
	})
	t.Cleanup(httpServer.Close)
	f.serveJSON(t, "/listed.json", cimdDoc(listed, metadataGrants))
	unlisted := f.serveJSON(t, "/unlisted.json", cimdDoc(f.URL+"/unlisted.json", metadataGrants))
	c := browserFor(httpServer.Client().Transport, httpServer.URL)

	get := func(clientID, connID string) *http.Response {
		t.Helper()
		authURL, _ := metadataAuthURL(httpServer.URL, clientID, interopRedirect, connID, "", oidc.ScopeOpenID)
		resp, err := c.Get(authURL)
		require.NoError(t, err)
		resp.Body.Close()
		return resp
	}

	t.Run("unlisted client", func(t *testing.T) {
		resp := get(unlisted, "mock")
		require.Equal(t, http.StatusBadRequest, resp.StatusCode)
		require.Empty(t, resp.Header.Get("Location"), "never redirected to an unverified callback")
		require.Zero(t, f.count("/unlisted.json"), "the document of an unlisted client is not fetched")
	})

	t.Run("listed client, allowed connector", func(t *testing.T) {
		loc, _ := consentAndAuthorize(t, c, mustAuthURL(httpServer.URL, listed, "mock"))
		require.NotEmpty(t, loc.Query().Get("code"))
	})

	t.Run("listed client, other connector", func(t *testing.T) {
		resp := get(listed, "other")
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "refused like a registered client's disallowed connector")
		require.Empty(t, resp.Header.Get("Location"), "no code")
	})

	t.Run("listed client, connector choice", func(t *testing.T) {
		// Without connector_id only the allowed connector is offered, so Dex
		// goes to it directly instead of showing a choice.
		resp := get(listed, "")
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.True(t, strings.HasSuffix(resp.Request.URL.Path, "/approval"), "the only allowed connector is used, got %s", resp.Request.URL)
	})
}

func mustAuthURL(issuer, clientID, connID string) string {
	u, _ := metadataAuthURL(issuer, clientID, interopRedirect, connID, "", oidc.ScopeOpenID)
	return u
}
