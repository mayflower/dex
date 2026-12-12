package server

// The interactive Client ID Metadata Document flow (mayflower/dex#21): a
// client identified by an https URL, unknown to Dex's storage, authorizes
// through /auth with S256 PKCE and consent, redeems its code for API access,
// refreshes and is introspected, on one replica or across several, with its
// document fetched by each replica's own resolver.

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/pkg/featureflags"
	"github.com/dexidp/dex/server/apiserver"
	"github.com/dexidp/dex/server/assertion"
	"github.com/dexidp/dex/server/grants"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

const rsSecret = "rs-secret"

var metadataGrants = map[string]any{"grant_types": []string{"authorization_code", "refresh_token"}}

// enableCIMDUncached enables CIMD with documents that expire at once, so
// every lookup fetches the document again.
func enableCIMDUncached(f *cimdFixture) func(c *Config) {
	return func(c *Config) {
		enableCIMD(f)(c)
		m := c.ClientMetadata
		m.MinTTL, m.DefaultTTL, m.RetryInterval, m.FailureTTL = time.Nanosecond, time.Nanosecond, time.Nanosecond, time.Nanosecond
	}
}

// browserFor follows redirects like a user agent while they stay on the
// issuer's host, and stops at the first redirect anywhere else.
func browserFor(base http.RoundTripper, issuer string) *http.Client {
	iss, _ := url.Parse(issuer)
	return &http.Client{Transport: base, CheckRedirect: func(req *http.Request, _ []*http.Request) error {
		if req.URL.Host != iss.Host {
			return http.ErrUseLastResponse
		}
		return nil
	}}
}

// consentAndAuthorize runs the front channel of a metadata client, which
// always ends at the approval page: it approves and returns where the
// authorization response is sent, and the approval page.
func consentAndAuthorize(t *testing.T, c *http.Client, authURL string) (*url.URL, string) {
	t.Helper()
	resp, err := c.Get(authURL)
	require.NoError(t, err)
	page, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(page))
	require.True(t, strings.HasSuffix(resp.Request.URL.Path, "/approval"), "the approval page is shown, got %s", resp.Request.URL)
	approve, err := c.PostForm(resp.Request.URL.String(), approvalForm(resp.Request.URL, string(page), "approve"))
	require.NoError(t, err)
	approve.Body.Close()
	require.Equal(t, http.StatusSeeOther, approve.StatusCode)
	loc, err := url.Parse(approve.Header.Get("Location"))
	require.NoError(t, err)
	return loc, string(page)
}

var clientVersionInput = regexp.MustCompile(`name="client_version" value="([^"]*)"`)

// approvalForm is what the approval page at pageURL posts for decision,
// including the metadata document version the page showed, as a browser
// submitting the default template does.
func approvalForm(pageURL *url.URL, page, decision string) url.Values {
	form := url.Values{"req": {pageURL.Query().Get("req")}, "approval": {decision}}
	if m := clientVersionInput.FindStringSubmatch(page); m != nil {
		form.Set("client_version", html.UnescapeString(m[1]))
	}
	return form
}

// metadataAuthURL is an authorization request with S256 PKCE.
func metadataAuthURL(issuer, clientID, redirectURI, connID, resource string, scopes ...string) (string, string) {
	verifier := oauth2.GenerateVerifier()
	conf := &oauth2.Config{ClientID: clientID, Endpoint: oauth2.Endpoint{AuthURL: issuer + "/auth"}, RedirectURL: redirectURI, Scopes: scopes}
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("connector_id", connID)}
	if resource != "" {
		opts = append(opts, oauth2.SetAuthURLParam("resource", resource))
	}
	return conf.AuthCodeURL("st", opts...), verifier
}

func metadataResource(id string, clientIDs ...string) storage.Resource {
	r := storage.Resource{ID: id, Name: "CRM", Scopes: []string{"crm.read", "crm.write"}}
	for _, c := range clientIDs {
		r.Grants = append(r.Grants, storage.ResourceGrant{ClientID: c, GrantTypes: []string{"authorization_code"}, Scopes: []string{"crm.read"}})
	}
	return r
}

func introspector(id, resource string) storage.Client {
	return storage.Client{ID: id, Secret: rsSecret, Authorization: &storage.ClientAuthorization{
		Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{resource}},
	}}
}

func introspectWith(t *testing.T, c *http.Client, issuer, token, id string) map[string]any {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, issuer+"/token/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(id, rsSecret)
	resp, err := c.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	return body
}

func codeForm(auth url.Values, code, verifier string) url.Values {
	auth.Set("grant_type", "authorization_code")
	auth.Set("code", code)
	auth.Set("code_verifier", verifier)
	auth.Set("redirect_uri", interopRedirect)
	return auth
}

func refreshForm(auth url.Values, refresh string) url.Values {
	auth.Set("grant_type", "refresh_token")
	auth.Set("refresh_token", refresh)
	return auth
}

// TestInteropCIMDAuthorizationCode: a public and an authorized
// private_key_jwt metadata client each run the code flow with S256 PKCE for
// API access, refresh, and are introspected without a stored client record.
func TestInteropCIMDAuthorizationCode(t *testing.T) {
	f := newCIMDFixture(t)
	e := newInteropEnv(t, enableCIMD(f))
	ctx := t.Context()

	publicID := f.serveJSON(t, "/mcp-public.json", cimdDoc(f.URL+"/mcp-public.json", metadataGrants))
	keyedID := f.URL + "/mcp-keyed.json"
	key := newKeyClient(t, keyedID)
	f.serveJSON(t, "/mcp-keyed-jwks.json", key.jwks(t))
	f.serveJSON(t, "/mcp-keyed.json", cimdDoc(keyedID, map[string]any{
		"grant_types":                     []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_method":      "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"jwks_uri":                        f.URL + "/mcp-keyed-jwks.json",
	}))
	require.NoError(t, e.server.storage.CreateResource(ctx, metadataResource(crmResource, publicID, keyedID)))
	require.NoError(t, e.server.storage.CreateClient(ctx, introspector("rs-crm", crmResource)))
	wantSub, err := tokens.GenSubject(mockUserID, "mock")
	require.NoError(t, err)
	fixtureHost := strings.TrimPrefix(f.URL, "https://")
	var meta struct {
		JWKSURI string `json:"jwks_uri"`
	}
	require.NoError(t, e.provider.Claims(&meta))
	validator := &tokens.APIAccessTokenValidator{Issuer: e.issuer, Keys: oidc.NewRemoteKeySet(e.ctx, meta.JWKSURI)}

	for _, tc := range []struct {
		name    string
		id      string
		binding string
		auth    func() url.Values
	}{
		{"public client", publicID, "metadata_document", func() url.Values { return url.Values{"client_id": {publicID}} }},
		{"private_key_jwt client", keyedID, "metadata_document:confidential", func() url.Values { return assertionParams(key.assertion(t, e.issuer)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authURL, verifier := metadataAuthURL(e.issuer, tc.id, interopRedirect, "mock", crmResource, "crm.read", oidc.ScopeOfflineAccess)
			// The server-wide skipApprovalScreen of the test server does not
			// apply to metadata clients.
			loc, page := consentAndAuthorize(t, browserFor(e.client.Transport, e.issuer), authURL)
			require.Equal(t, "client.example", loc.Host)
			params := loc.Query()
			require.Equal(t, "st", params.Get("state"))
			require.Equal(t, e.issuer, params.Get("iss"), "RFC 9207 issuer identification")
			require.NotEmpty(t, params.Get("code"))

			// The approval page names the client by its identifier's host and
			// shows where the result goes; the declared name is marked as such.
			require.Contains(t, page, "data-client-host>"+fixtureHost+"<")
			require.Contains(t, page, "data-redirect-host>client.example<")
			require.Contains(t, page, "data-declared-name>Agent<")
			require.Contains(t, page, "crm.read")
			require.NotContains(t, page, "data-redirect-scheme")
			require.NotContains(t, page, "data-loopback-warning")

			status, body := postForm(t, e.client, e.issuer+"/token", codeForm(tc.auth(), params.Get("code"), verifier))
			require.Equal(t, http.StatusOK, status, body)
			access, _ := body["access_token"].(string)
			refresh, _ := body["refresh_token"].(string)
			require.NotEmpty(t, refresh)

			// The resource validates the token itself: audience, scope and
			// client, against the published keys.
			claims, err := validator.Validate(e.ctx, access, crmResource)
			require.NoError(t, err)
			require.Equal(t, tc.id, claims.ClientID)
			require.Equal(t, "crm.read", claims.Scope)
			_, err = validator.Validate(e.ctx, access, billingResource)
			require.Error(t, err, "another resource rejects it")

			in := introspectWith(t, e.client, e.issuer, access, "rs-crm")
			require.Equal(t, true, in["active"])
			require.Equal(t, tc.id, in["client_id"])
			require.Equal(t, wantSub, in["sub"])
			require.Equal(t, "crm.read", in["scope"])
			require.Equal(t, crmResource, in["aud"])

			sessions, err := e.server.storage.GetOfflineSessions(ctx, mockUserID, "mock")
			require.NoError(t, err)
			stored, err := e.server.storage.GetRefresh(ctx, sessions.Refresh[tc.id].ID)
			require.NoError(t, err)
			require.Equal(t, tc.binding, stored.ClientSource)
			require.Equal(t, crmResource, stored.Resource)

			status, body = postForm(t, e.client, e.issuer+"/token", refreshForm(tc.auth(), refresh))
			require.Equal(t, http.StatusOK, status, body)
			require.NotEqual(t, refresh, body["refresh_token"])
			in = introspectWith(t, e.client, e.issuer, body["access_token"].(string), "rs-crm")
			require.Equal(t, true, in["active"])
			require.Equal(t, "crm.read", in["scope"])
		})
	}

	t.Run("only listed clients may be confidential", func(t *testing.T) {
		e2 := newInteropEnv(t, func(c *Config) {
			enableCIMD(f)(c)
			c.ClientMetadata.Policy.ConfidentialClients = []string{}
		})
		authURL, _ := metadataAuthURL(e2.issuer, keyedID, interopRedirect, "mock", "", oidc.ScopeOpenID)
		resp, err := browserFor(e2.client.Transport, e2.issuer).Get(authURL)
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode)
		require.Empty(t, resp.Header.Get("Location"))
	})
}

// TestCIMDAuthorizationRejections: failures to verify the client or its
// callback are displayed, never redirected; request errors of a verified
// client are redirected with the issuer.
func TestCIMDAuthorizationRejections(t *testing.T) {
	f := newCIMDFixture(t)
	e := newInteropEnv(t, enableCIMD(f))
	id := f.serveJSON(t, "/rej.json", cimdDoc(f.URL+"/rej.json", metadataGrants))
	refreshOnly := f.serveJSON(t, "/refresh-only.json", cimdDoc(f.URL+"/refresh-only.json", map[string]any{"grant_types": []string{"refresh_token"}}))
	mismatch := f.serveJSON(t, "/mismatch.json", cimdDoc("https://elsewhere.example.com/c.json", nil))
	noRedirects := f.serveJSON(t, "/no-redirects.json", map[string]any{"client_id": f.URL + "/no-redirects.json", "grant_types": []string{"refresh_token"}})
	f.set("/down.json", func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) })
	require.NoError(t, e.server.storage.CreateResource(t.Context(), metadataResource(crmResource, id)))
	// CIMD draft-03 §10.1: a client ID naming a resource server is refused,
	// although its document is valid.
	namesResource := f.serveJSON(t, "/api.json", cimdDoc(f.URL+"/api.json", nil))
	require.NoError(t, e.server.storage.CreateResource(t.Context(), metadataResource(namesResource)))
	c := browserFor(e.client.Transport, e.issuer)

	request := func(clientID string, edit func(q url.Values)) *http.Response {
		authURL, _ := metadataAuthURL(e.issuer, clientID, interopRedirect, "mock", "", oidc.ScopeOpenID)
		u, err := url.Parse(authURL)
		require.NoError(t, err)
		q := u.Query()
		if edit != nil {
			edit(q)
		}
		u.RawQuery = q.Encode()
		resp, err := c.Get(u.String())
		require.NoError(t, err)
		resp.Body.Close()
		return resp
	}

	for name, tc := range map[string]struct {
		clientID string
		edit     func(q url.Values)
		status   int
	}{
		"unregistered callback":      {id, func(q url.Values) { q.Set("redirect_uri", "https://attacker.example/cb") }, http.StatusBadRequest},
		"out-of-band callback":       {id, func(q url.Values) { q.Set("redirect_uri", "urn:ietf:wg:oauth:2.0:oob") }, http.StatusBadRequest},
		"no redirect_uris":           {noRedirects, func(q url.Values) { q.Set("redirect_uri", "http://localhost:1234/cb") }, http.StatusBadRequest},
		"document names another":     {mismatch, nil, http.StatusBadRequest},
		"no document":                {f.URL + "/missing.json", nil, http.StatusBadRequest},
		"document unavailable":       {f.URL + "/down.json", nil, http.StatusServiceUnavailable},
		"non-https client id URL":    {"http://127.0.0.1/c.json", nil, http.StatusBadRequest},
		"client id names a resource": {namesResource, nil, http.StatusBadRequest},
	} {
		t.Run("displayed: "+name, func(t *testing.T) {
			resp := request(tc.clientID, tc.edit)
			require.Equal(t, tc.status, resp.StatusCode)
			require.Empty(t, resp.Header.Get("Location"), "never redirected to an unverified callback")
		})
	}

	for name, tc := range map[string]struct {
		clientID string
		edit     func(q url.Values)
		want     string
	}{
		"no PKCE":                  {id, func(q url.Values) { q.Del("code_challenge"); q.Del("code_challenge_method") }, "invalid_request"},
		"plain PKCE":               {id, func(q url.Values) { q.Set("code_challenge_method", "plain") }, "invalid_request"},
		"grant not declared":       {refreshOnly, nil, "unauthorized_client"},
		"implicit response type":   {id, func(q url.Values) { q.Set("response_type", "id_token"); q.Set("nonce", "n") }, "unsupported_response_type"},
		"widened resource scope":   {id, func(q url.Values) { q.Set("resource", crmResource); q.Set("scope", "crm.write") }, "invalid_scope"},
		"resource not authorized":  {id, func(q url.Values) { q.Set("resource", billingResource); q.Set("scope", "read") }, "invalid_target"},
		"scope outside the policy": {id, func(q url.Values) { q.Set("scope", "openid unknown.scope") }, "invalid_scope"},
	} {
		t.Run("redirected: "+name, func(t *testing.T) {
			resp := request(tc.clientID, tc.edit)
			require.Equal(t, http.StatusSeeOther, resp.StatusCode)
			loc, err := url.Parse(resp.Header.Get("Location"))
			require.NoError(t, err)
			require.Equal(t, "client.example", loc.Host)
			params := loc.Query()
			if loc.RawFragment != "" {
				// An implicit response type answers in the fragment,
				// errors included.
				params, err = url.ParseQuery(loc.EscapedFragment())
				require.NoError(t, err)
			}
			require.Equal(t, tc.want, params.Get("error"), params.Get("error_description"))
			require.Equal(t, e.issuer, params.Get("iss"), "RFC 9207 in error responses")
			require.Equal(t, "st", params.Get("state"))
		})
	}
}

// TestCIMDLoopbackRedirect: a native metadata client registers its loopback
// redirect without a port and may use any port (RFC 8252 §7.3), nothing
// else.
func TestCIMDLoopbackRedirect(t *testing.T) {
	f := newCIMDFixture(t)
	e := newInteropEnv(t, enableCIMD(f))
	id := f.serveJSON(t, "/native.json", map[string]any{
		"client_id": f.URL + "/native.json", "client_name": "CLI", "redirect_uris": []string{"http://127.0.0.1/callback"},
	})
	c := browserFor(e.client.Transport, e.issuer)

	authURL, _ := metadataAuthURL(e.issuer, id, "http://127.0.0.1:49152/callback", "mock", "", oidc.ScopeOpenID)
	loc, page := consentAndAuthorize(t, c, authURL)
	// MCP authorization: the redirect host is shown clearly, here with its
	// scheme, and a loopback redirect is warned about.
	require.Contains(t, page, "data-redirect-host>127.0.0.1:49152<")
	require.Contains(t, page, "data-redirect-scheme>http<")
	require.Contains(t, page, "data-loopback-warning")
	require.Equal(t, "127.0.0.1:49152", loc.Host)
	require.Equal(t, "/callback", loc.Path)
	require.NotEmpty(t, loc.Query().Get("code"))

	for _, bad := range []string{"http://127.0.0.1:49152/other", "http://localhost:49152/callback", "https://127.0.0.1:49152/callback", "http://127.0.0.2:49152/callback"} {
		authURL, _ := metadataAuthURL(e.issuer, id, bad, "mock", "", oidc.ScopeOpenID)
		resp, err := c.Get(authURL)
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, bad)
	}
}

// TestCIMDConsentPageUnavailable: when the document of a metadata client
// becomes unavailable between /auth and the consent page, and no cached copy
// may be used, the page answers 503 with Retry-After, not 500.
func TestCIMDConsentPageUnavailable(t *testing.T) {
	f := newCIMDFixture(t)
	e := newInteropEnv(t, func(c *Config) {
		enableCIMDUncached(f)(c)
		c.ClientMetadata.MaxStale = time.Nanosecond
	})
	id := f.serveJSON(t, "/flaky.json", cimdDoc(f.URL+"/flaky.json", nil))
	c := browserFor(e.client.Transport, e.issuer)
	next := c.CheckRedirect
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if strings.HasSuffix(req.URL.Path, "/approval") {
			return http.ErrUseLastResponse
		}
		return next(req, via)
	}
	authURL, _ := metadataAuthURL(e.issuer, id, interopRedirect, "mock", "", oidc.ScopeOpenID)
	resp, err := c.Get(authURL)
	require.NoError(t, err)
	resp.Body.Close()
	approval, err := resp.Location()
	require.NoError(t, err)
	require.True(t, strings.HasSuffix(approval.Path, "/approval"), approval.String())

	f.set("/flaky.json", func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) })
	resp, err = c.Get(approval.String())
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	require.Equal(t, "30", resp.Header.Get("Retry-After"))
}

// TestCIMDReservedTrustedServers: the identifiers of trusted assertion
// issuers and ID-JAG audiences are reserved (CIMD draft-03 §10.1).
func TestCIMDReservedTrustedServers(t *testing.T) {
	ids := trustedServerIDs(Config{
		AssertionTrust: &assertion.Config{Issuers: []assertion.TrustedIssuer{{Issuer: "https://idp.example.com/tenant"}}},
		IDJAG: &grants.IDJAGConfig{
			KnownAudiences: []string{"https://as1.example.com/oauth"},
			Policies:       map[string]grants.IDJAGPolicy{"c": {AllowedAudiences: []string{"https://as2.example.com/oauth"}}},
		},
	})
	require.ElementsMatch(t, []string{"https://idp.example.com/tenant", "https://as1.example.com/oauth", "https://as2.example.com/oauth"}, ids)

	f := newCIMDFixture(t)
	issuerDoc := f.URL + "/idp.json"
	e := newInteropEnv(t, func(c *Config) {
		enableCIMD(f)(c)
		c.IDJAG = &grants.IDJAGConfig{KnownAudiences: []string{issuerDoc}}
	})
	f.serveJSON(t, "/idp.json", cimdDoc(issuerDoc, nil))
	authURL, _ := metadataAuthURL(e.issuer, issuerDoc, interopRedirect, "mock", "", oidc.ScopeOpenID)
	resp, err := browserFor(e.client.Transport, e.issuer).Get(authURL)
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Zero(t, f.count("/idp.json"), "not fetched")
}

// TestCIMDClientSourceBinding: codes and refresh tokens are bound to the
// source of the client they were issued to, so a registered client that
// takes over a metadata client's URL, or the other way round, redeems
// nothing.
func TestCIMDClientSourceBinding(t *testing.T) {
	f := newCIMDFixture(t)
	e := newInteropEnv(t, enableCIMD(f))
	tokenURL := e.issuer + "/token"

	t.Run("a registered client does not redeem a metadata client's grants", func(t *testing.T) {
		id := f.serveJSON(t, "/taken-over.json", cimdDoc(f.URL+"/taken-over.json", metadataGrants))
		code, verifier := seedCode(t, e.server.storage, id)
		pending, pendingVerifier := seedCode(t, e.server.storage, id)
		status, body := postForm(t, e.client, tokenURL, codeForm(url.Values{"client_id": {id}}, code, verifier))
		require.Equal(t, http.StatusOK, status, body)
		refresh := body["refresh_token"].(string)

		require.NoError(t, e.server.storage.CreateClient(t.Context(), storage.Client{ID: id, Secret: "s", RedirectURIs: []string{interopRedirect}}))
		registered := func() url.Values { return url.Values{"client_id": {id}, "client_secret": {"s"}} }
		status, body = postForm(t, e.client, tokenURL, codeForm(registered(), pending, pendingVerifier))
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "invalid_grant", body["error"])
		status, body = postForm(t, e.client, tokenURL, refreshForm(registered(), refresh))
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "invalid_grant", body["error"])
	})

	t.Run("a metadata client does not redeem a registered client's code", func(t *testing.T) {
		id := f.URL + "/was-registered.json"
		code, verifier := seedCodeFor(t, e.server.storage, id, "", "mock")
		f.serveJSON(t, "/was-registered.json", cimdDoc(id, metadataGrants))
		status, body := postForm(t, e.client, tokenURL, codeForm(url.Values{"client_id": {id}}, code, verifier))
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "invalid_grant", body["error"])
	})
}

// TestCIMDConsent: consent for a metadata client is recorded under its
// document version: a change of what the user consented to (callbacks, name)
// asks again, other changes do not, and revoking the client's consent covers
// every version.
func TestCIMDConsent(t *testing.T) {
	setSessionsEnabled(t, true)
	f := newCIMDFixture(t)
	e := newInteropEnv(t, enableCIMDUncached(f))
	ctx := t.Context()
	id := f.serveJSON(t, "/consent.json", cimdDoc(f.URL+"/consent.json", nil))
	c := consentBrowser(t, e.client.Transport)
	start := func() *http.Response {
		authURL, _ := metadataAuthURL(e.issuer, id, interopRedirect, "mock", "", oidc.ScopeOpenID, "email")
		resp, err := c.Get(authURL)
		require.NoError(t, err)
		resp.Body.Close()
		return resp
	}
	keys := func() []string {
		ui, err := e.server.storage.GetUserIdentity(ctx, mockUserID, "mock")
		require.NoError(t, err)
		var out []string
		for k := range ui.Consents {
			if strings.HasPrefix(k, id) {
				out = append(out, k)
			}
		}
		return out
	}

	authURL, _ := metadataAuthURL(e.issuer, id, interopRedirect, "mock", "", oidc.ScopeOpenID, "email")
	consentAndAuthorize(t, c, authURL)
	first := keys()
	require.Len(t, first, 1)
	require.True(t, strings.HasPrefix(first[0], id+"#"), "keyed by the document version")
	require.Equal(t, http.StatusSeeOther, start().StatusCode, "the same document reuses the consent")

	f.serveJSON(t, "/consent.json", cimdDoc(id, map[string]any{"software_version": "2.0"}))
	require.Equal(t, http.StatusSeeOther, start().StatusCode, "an unrelated change does not ask again")

	f.serveJSON(t, "/consent.json", cimdDoc(id, map[string]any{"redirect_uris": []string{interopRedirect, "https://client.example/other"}}))
	require.Equal(t, "/approval", start().Request.URL.Path, "a new redirect URI asks again")
	authURL, _ = metadataAuthURL(e.issuer, id, interopRedirect, "mock", "", oidc.ScopeOpenID, "email")
	consentAndAuthorize(t, c, authURL)
	require.Len(t, keys(), 2)

	f.serveJSON(t, "/consent.json", cimdDoc(id, map[string]any{"client_name": "Renamed", "redirect_uris": []string{interopRedirect, "https://client.example/other"}}))
	require.Equal(t, "/approval", start().Request.URL.Path, "a new name asks again")

	// openid alone needs no recorded scope, but a metadata client needs a
	// recorded decision: a new client is asked although the user is known.
	openidOnly := f.serveJSON(t, "/openid-only.json", cimdDoc(f.URL+"/openid-only.json", nil))
	authURL, _ = metadataAuthURL(e.issuer, openidOnly, interopRedirect, "mock", "", oidc.ScopeOpenID)
	consentAndAuthorize(t, c, authURL)
	authURL, _ = metadataAuthURL(e.issuer, openidOnly, interopRedirect, "mock", "", oidc.ScopeOpenID)
	resp0, err := c.Get(authURL)
	require.NoError(t, err)
	resp0.Body.Close()
	require.Equal(t, http.StatusSeeOther, resp0.StatusCode, "then reused")

	// A loopback callback proves no application (RFC 8252 §8.6): asked
	// every time.
	native := f.serveJSON(t, "/native-consent.json", map[string]any{
		"client_id": f.URL + "/native-consent.json", "redirect_uris": []string{"http://127.0.0.1/callback"},
	})
	for range 2 {
		authURL, _ = metadataAuthURL(e.issuer, native, "http://127.0.0.1:49152/callback", "mock", "", oidc.ScopeOpenID)
		consentAndAuthorize(t, browserFor(c.Transport, e.issuer), authURL)
	}

	t.Setenv("DEX_"+strings.ToUpper(featureflags.APISessionsIdentitiesCRUD.Name), "true")
	resp, err := apiserver.NewAPI(e.server.storage, e.server.logger, "test", nil, nil, nil).RevokeConsent(ctx, &api.RevokeConsentReq{UserId: mockUserID, ConnectorId: "mock", ClientId: id})
	require.NoError(t, err)
	require.False(t, resp.NotFound)
	require.Empty(t, keys(), "every document version is revoked")
}

// TestAuthorizationResponseIssuer: RFC 9207 for registered clients too, in
// query and fragment responses, and discovery advertises it with CIMD.
func TestAuthorizationResponseIssuer(t *testing.T) {
	f := newCIMDFixture(t)
	e := newInteropEnv(t, func(c *Config) {
		enableCIMD(f)(c)
		c.SupportedResponseTypes = []string{"code", "id_token", "token"}
	})
	require.NoError(t, e.server.storage.CreateClient(t.Context(), storage.Client{ID: "app", Secret: "s", RedirectURIs: []string{interopRedirect}}))
	c := browser(e.client.Transport)

	conf := e.oauth2Config("app", "s", oauth2.AuthStyleInHeader, oidc.ScopeOpenID)
	params := authorize(t, c, conf.AuthCodeURL("st", oauth2.SetAuthURLParam("connector_id", "mock")))
	require.Equal(t, e.issuer, params.Get("iss"))
	conf.Scopes = []string{"openid", "not-a-scope"}
	params = authorize(t, c, conf.AuthCodeURL("st", oauth2.SetAuthURLParam("connector_id", "mock")))
	require.Equal(t, "invalid_scope", params.Get("error"))
	require.Equal(t, e.issuer, params.Get("iss"))

	conf.Scopes = []string{"openid"}
	resp, err := c.Get(conf.AuthCodeURL("st", oauth2.SetAuthURLParam("connector_id", "mock"), oauth2.SetAuthURLParam("response_type", "id_token"), oauth2.SetAuthURLParam("nonce", "n")))
	require.NoError(t, err)
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	fragment, err := url.ParseQuery(loc.Fragment)
	require.NoError(t, err)
	require.NotEmpty(t, fragment.Get("id_token"))
	require.Equal(t, e.issuer, fragment.Get("iss"))

	var meta map[string]any
	require.NoError(t, e.provider.Claims(&meta))
	require.Equal(t, true, meta["authorization_response_iss_parameter_supported"])
	require.Equal(t, true, meta["client_id_metadata_document_supported"])
	require.Contains(t, meta["code_challenge_methods_supported"], "S256")
}

// cimdReplicas are two Dex replicas on shared storage, each with its own
// metadata resolver that keeps no document.
type cimdReplicas struct {
	storage  storage.Storage
	issuer   string
	a, b     *http.Client
	balancer *replicaTransport
	connID   string
	clientID string
	path     string
	rsID     string
	resource string
}

func newCIMDReplicas(t *testing.T, f *cimdFixture, open func(t *testing.T) (storage.Storage, storage.Storage)) *cimdReplicas {
	t.Helper()
	ctx := t.Context()
	sa, sb := open(t)
	sig, err := signer.NewMockSigner(testKey)
	require.NoError(t, err)
	suffix := uuid.NewString()[:8]
	r := &cimdReplicas{storage: sa, connID: "mock-" + suffix, path: "/replica-" + suffix + ".json", rsID: "rs-" + suffix, resource: "https://crm.example.com/" + suffix}
	r.clientID = f.URL + r.path

	conn := mockConnector(r.connID)
	conn.Config = []byte(`{}`)
	httpA, a := newTestServerWith(t, []storage.Connector{conn}, func(c *Config) {
		c.Storage, c.Signer, c.Now = sa, sig, time.Now
		enableCIMDUncached(f)(c)
	})
	t.Cleanup(httpA.Close)
	httpB, b := newTestServerWith(t, nil, func(c *Config) {
		c.Storage, c.Signer, c.Issuer, c.Now = sb, sig, httpA.URL, time.Now
		enableCIMDUncached(f)(c)
	})
	t.Cleanup(httpB.Close)
	r.issuer = httpA.URL
	t.Cleanup(func() {
		ctx := context.Background()
		if os, err := sa.GetOfflineSessions(ctx, mockUserID, r.connID); err == nil {
			for _, ref := range os.Refresh {
				_ = sa.DeleteRefresh(ctx, ref.ID)
			}
		}
		_ = sa.DeleteOfflineSessions(ctx, mockUserID, r.connID)
		_ = sa.DeleteUserIdentity(ctx, mockUserID, r.connID)
		_ = sa.DeleteClient(ctx, r.rsID)
		_ = sa.DeleteResource(ctx, r.resource)
		_ = sa.DeleteConnector(ctx, r.connID)
		_, _ = sa.GarbageCollect(ctx, time.Now().Add(time.Hour))
	})
	require.NoError(t, sa.CreateClient(ctx, introspector(r.rsID, r.resource)))
	require.NoError(t, sa.CreateResource(ctx, metadataResource(r.resource, r.clientID)))

	r.a = &http.Client{Transport: &replicaTransport{replicas: []http.Handler{a}}}
	r.b = &http.Client{Transport: &replicaTransport{replicas: []http.Handler{b}}}
	r.balancer = &replicaTransport{replicas: []http.Handler{a, b}}
	return r
}

// authorize runs the front channel through the balancer and redeems the code
// on replica b.
func (r *cimdReplicas) authorize(t *testing.T) (access, refresh string) {
	t.Helper()
	authURL, verifier := metadataAuthURL(r.issuer, r.clientID, interopRedirect, r.connID, r.resource, "crm.read", oidc.ScopeOfflineAccess)
	loc, _ := consentAndAuthorize(t, browserFor(r.balancer, r.issuer), authURL)
	status, body := postForm(t, r.b, r.issuer+"/token", codeForm(url.Values{"client_id": {r.clientID}}, loc.Query().Get("code"), verifier))
	require.Equal(t, http.StatusOK, status, body)
	return body["access_token"].(string), body["refresh_token"].(string)
}

func (r *cimdReplicas) refresh(t *testing.T, on *http.Client, refresh string) (int, map[string]any) {
	t.Helper()
	return postForm(t, on, r.issuer+"/token", refreshForm(url.Values{"client_id": {r.clientID}}, refresh))
}

// TestInteropCIMDAcrossReplicas: the flow spans replicas whose resolvers
// keep no document (as after a cache loss); a document that names another
// client revokes what was issued, on every replica, through shared state.
func TestInteropCIMDAcrossReplicas(t *testing.T) {
	logClientVersions(t)
	f := newCIMDFixture(t)
	for name, open := range replicaBackends(t) {
		t.Run(name, func(t *testing.T) {
			r := newCIMDReplicas(t, f, open)
			f.serveJSON(t, r.path, cimdDoc(r.clientID, metadataGrants))

			access, refresh := r.authorize(t)
			in := introspectWith(t, r.a, r.issuer, access, r.rsID)
			require.Equal(t, true, in["active"])
			require.Equal(t, r.clientID, in["client_id"])
			require.Equal(t, "crm.read", in["scope"])
			require.Equal(t, r.resource, in["aud"])
			status, body := r.refresh(t, r.a, refresh)
			require.Equal(t, http.StatusOK, status, body)
			refresh = body["refresh_token"].(string)

			// The document now names another client: replica a, which knew the
			// valid document, retires the client's grants.
			f.serveJSON(t, r.path, cimdDoc("https://elsewhere.example.com/agent.json", metadataGrants))
			status, body = r.refresh(t, r.a, refresh)
			require.Equal(t, http.StatusUnauthorized, status)
			require.Equal(t, "invalid_client", body["error"])
			ctl, err := r.storage.GetAuthorizationControl(t.Context(), storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: r.clientID}.ID())
			require.NoError(t, err)
			require.False(t, ctl.RevokedBefore.IsZero())

			// Restored, the document resolves again, but on replica b too the
			// grants issued before stay retired.
			f.serveJSON(t, r.path, cimdDoc(r.clientID, metadataGrants))
			status, body = r.refresh(t, r.b, refresh)
			require.Equal(t, http.StatusBadRequest, status)
			require.Equal(t, "invalid_grant", body["error"])
			require.Equal(t, false, introspectWith(t, r.b, r.issuer, access, r.rsID)["active"])

			// A new authorization is not affected.
			pastSecond(ctl.RevokedBefore.Unix())
			access, refresh = r.authorize(t)
			require.Equal(t, true, introspectWith(t, r.a, r.issuer, access, r.rsID)["active"])
			status, body = r.refresh(t, r.a, refresh)
			require.Equal(t, http.StatusOK, status, body)
		})
	}
}

// TestCIMDTransientOutageKeepsGrants: an unavailable document revokes
// nothing. A replica with the document cached uses it; one without fails the
// request with 503 and consumes nothing; introspection keeps the token
// active.
func TestCIMDTransientOutageKeepsGrants(t *testing.T) {
	f := newCIMDFixture(t)
	shared := memory.New(newLogger(t))
	sig, err := signer.NewMockSigner(testKey)
	require.NoError(t, err)
	httpA, _ := newTestServer(t, func(c *Config) {
		c.Storage, c.Signer, c.Now = shared, sig, time.Now
		enableCIMDUncached(f)(c)
	})
	defer httpA.Close()
	ctx := t.Context()
	id := f.serveJSON(t, "/flaky.json", cimdDoc(f.URL+"/flaky.json", metadataGrants))
	require.NoError(t, shared.CreateResource(ctx, metadataResource(crmResource, id)))
	require.NoError(t, shared.CreateClient(ctx, introspector("rs-crm", crmResource)))

	authURL, verifier := metadataAuthURL(httpA.URL, id, interopRedirect, "mock", crmResource, "crm.read", oidc.ScopeOfflineAccess)
	loc, _ := consentAndAuthorize(t, browserFor(httpA.Client().Transport, httpA.URL), authURL)
	status, body := postForm(t, httpA.Client(), httpA.URL+"/token", codeForm(url.Values{"client_id": {id}}, loc.Query().Get("code"), verifier))
	require.Equal(t, http.StatusOK, status, body)
	access, refresh := body["access_token"].(string), body["refresh_token"].(string)

	f.set("/flaky.json", func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) })
	status, body = postForm(t, httpA.Client(), httpA.URL+"/token", refreshForm(url.Values{"client_id": {id}}, refresh))
	require.Equal(t, http.StatusOK, status, "the cached document is used: %v", body)
	refresh = body["refresh_token"].(string)

	// Another replica, whose resolver has no document cached.
	httpB, b := newTestServerWith(t, nil, func(c *Config) {
		c.Storage, c.Signer, c.Issuer, c.Now = shared, sig, httpA.URL, time.Now
		enableCIMDUncached(f)(c)
	})
	defer httpB.Close()
	clientB := &http.Client{Transport: &replicaTransport{replicas: []http.Handler{b}}}
	onB := func(path string, form url.Values) (int, map[string]any) {
		return postForm(t, clientB, httpA.URL+path, form)
	}
	status, body = onB("/token", refreshForm(url.Values{"client_id": {id}}, refresh))
	require.Equal(t, http.StatusServiceUnavailable, status)
	require.Equal(t, "temporarily_unavailable", body["error"])
	require.Equal(t, true, introspectWith(t, clientB, httpA.URL, access, "rs-crm")["active"])

	f.serveJSON(t, "/flaky.json", cimdDoc(id, metadataGrants))
	status, body = onB("/token", refreshForm(url.Values{"client_id": {id}}, refresh))
	require.Equal(t, http.StatusOK, status, "the refresh token survived the outage: %v", body)
	ctl, err := shared.GetAuthorizationControl(ctx, storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: id}.ID())
	require.NoError(t, err, "issuance recorded the client")
	require.True(t, ctl.RevokedBefore.IsZero(), "an outage revokes nothing")
	require.False(t, ctl.Disabled)
}

// TestAuditCIMDAuthorization: authorize and consent events name a metadata
// client with its source; codes, tokens and verifiers are not recorded.
func TestAuditCIMDAuthorization(t *testing.T) {
	f := newCIMDFixture(t)
	log := &auditLog{}
	e := newInteropEnv(t, func(c *Config) {
		auditConfig(log, nil)(c)
		enableCIMD(f)(c)
	})
	id := f.serveJSON(t, "/audited-flow.json", cimdDoc(f.URL+"/audited-flow.json", metadataGrants))
	authURL, verifier := metadataAuthURL(e.issuer, id, interopRedirect, "mock", "", oidc.ScopeOpenID)
	loc, _ := consentAndAuthorize(t, browserFor(e.client.Transport, e.issuer), authURL)
	code := loc.Query().Get("code")
	status, body := postForm(t, e.client, e.issuer+"/token", codeForm(url.Values{"client_id": {id}}, code, verifier))
	require.Equal(t, http.StatusOK, status, body)

	for _, op := range []string{"authorize", "consent", "token"} {
		events := log.only(t, op)
		require.NotEmpty(t, events, op)
		client := events[len(events)-1]["client"].(map[string]any)
		require.Equal(t, id, client["id"], op)
		require.Equal(t, "metadata_document", client["source"], op)
	}
	require.NotContains(t, log.raw(), code)
	require.NotContains(t, log.raw(), verifier)
	require.NotContains(t, log.raw(), body["access_token"].(string))
}

// TestCIMDMismatchOnFreshReplica: a replica that never saw the valid
// document still revokes on an identity mismatch, so the grants another
// replica issued stay retired.
func TestCIMDMismatchOnFreshReplica(t *testing.T) {
	f := newCIMDFixture(t)
	shared := memory.New(newLogger(t))
	sig, err := signer.NewMockSigner(testKey)
	require.NoError(t, err)
	httpA, _ := newTestServer(t, func(c *Config) {
		c.Storage, c.Signer, c.Now = shared, sig, time.Now
		enableCIMDUncached(f)(c)
	})
	defer httpA.Close()
	id := f.serveJSON(t, "/fresh.json", cimdDoc(f.URL+"/fresh.json", metadataGrants))
	code, verifier := seedCode(t, shared, id)
	status, body := postForm(t, httpA.Client(), httpA.URL+"/token", codeForm(url.Values{"client_id": {id}}, code, verifier))
	require.Equal(t, http.StatusOK, status, body)
	refresh := body["refresh_token"].(string)

	f.serveJSON(t, "/fresh.json", cimdDoc("https://elsewhere.example.com/agent.json", metadataGrants))
	_, b := newTestServerWith(t, nil, func(c *Config) {
		c.Storage, c.Signer, c.Issuer, c.Now = shared, sig, httpA.URL, time.Now
		enableCIMDUncached(f)(c)
	})
	clientB := &http.Client{Transport: &replicaTransport{replicas: []http.Handler{b}}}
	status, body = postForm(t, clientB, httpA.URL+"/token", refreshForm(url.Values{"client_id": {id}}, refresh))
	require.Equal(t, http.StatusUnauthorized, status, body)
	ctl, err := shared.GetAuthorizationControl(t.Context(), storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: id}.ID())
	require.NoError(t, err, "the fresh replica revoked the client")

	f.serveJSON(t, "/fresh.json", cimdDoc(id, metadataGrants))
	status, body = postForm(t, httpA.Client(), httpA.URL+"/token", refreshForm(url.Values{"client_id": {id}}, refresh))
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invalid_grant", body["error"])
	require.False(t, ctl.RevokedBefore.IsZero())

	// A mismatching document of a client that was never issued anything
	// writes nothing, however many there are.
	for i := range 20 {
		path := fmt.Sprintf("/junk-%d.json", i)
		junk := f.serveJSON(t, path, cimdDoc("https://elsewhere.example.com/agent.json", metadataGrants))
		authURL, _ := metadataAuthURL(httpA.URL, junk, interopRedirect, "mock", "", oidc.ScopeOpenID)
		resp, err := clientB.Get(authURL)
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode)
		_, err = shared.GetAuthorizationControl(t.Context(), storage.AuthorizationTarget{Scope: storage.ControlClient, ClientID: junk}.ID())
		require.ErrorIs(t, err, storage.ErrNotFound)
	}
}

// TestCIMDAuthenticationDowngrade: grants of a confidential metadata client
// are bound to its being confidential: once its document makes it public,
// its refresh token is neither redeemable with client_id alone nor active.
func TestCIMDAuthenticationDowngrade(t *testing.T) {
	f := newCIMDFixture(t)
	e := newInteropEnv(t, enableCIMDUncached(f))
	ctx := t.Context()
	id := f.URL + "/downgrade.json"
	key := newKeyClient(t, id)
	f.serveJSON(t, "/downgrade-jwks.json", key.jwks(t))
	keyed := cimdDoc(id, map[string]any{
		"grant_types":                     []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_method":      "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"jwks_uri":                        f.URL + "/downgrade-jwks.json",
	})
	f.serveJSON(t, "/downgrade.json", keyed)
	require.NoError(t, e.server.storage.CreateResource(ctx, metadataResource(crmResource, id)))
	require.NoError(t, e.server.storage.CreateClient(ctx, introspector("rs-crm", crmResource)))

	authURL, verifier := metadataAuthURL(e.issuer, id, interopRedirect, "mock", crmResource, "crm.read", oidc.ScopeOfflineAccess)
	loc, _ := consentAndAuthorize(t, browserFor(e.client.Transport, e.issuer), authURL)
	status, body := postForm(t, e.client, e.issuer+"/token", codeForm(assertionParams(key.assertion(t, e.issuer)), loc.Query().Get("code"), verifier))
	require.Equal(t, http.StatusOK, status, body)
	refresh := body["refresh_token"].(string)
	// An operator's introspector allowed to see the client's refresh tokens.
	rs := introspector("rs-refresh", crmResource)
	rs.Authorization.Introspection.RefreshTokenClients = []string{id}
	require.NoError(t, e.server.storage.CreateClient(ctx, rs))
	introspectRefresh := func(token string) any {
		return introspectWith(t, e.client, e.issuer, token, "rs-refresh")["active"]
	}
	require.Equal(t, true, introspectRefresh(refresh))

	f.serveJSON(t, "/downgrade.json", cimdDoc(id, metadataGrants))
	status, body = postForm(t, e.client, e.issuer+"/token", refreshForm(url.Values{"client_id": {id}}, refresh))
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invalid_grant", body["error"])
	require.Equal(t, false, introspectRefresh(refresh), "not redeemable by the public client")

	// Restored, the confidential client refreshes again.
	f.serveJSON(t, "/downgrade.json", keyed)
	status, body = postForm(t, e.client, e.issuer+"/token", refreshForm(assertionParams(key.assertion(t, e.issuer)), refresh))
	require.Equal(t, http.StatusOK, status, body)

	require.Equal(t, true, introspectRefresh(body["refresh_token"].(string)))

	// A terminally invalid document makes its refresh tokens inactive.
	f.set("/downgrade.json", func(w http.ResponseWriter) { w.WriteHeader(http.StatusNotFound) })
	require.Equal(t, false, introspectRefresh(body["refresh_token"].(string)))
}

// TestCIMDConsentPinnedToShownVersion: the approval records consent only for
// the document version the page showed (CIMD draft-03 §10.5); a form that
// does not name the version is refused.
func TestCIMDConsentPinnedToShownVersion(t *testing.T) {
	f := newCIMDFixture(t)
	e := newInteropEnv(t, func(c *Config) {
		enableCIMDUncached(f)(c)
		c.SkipApprovalScreen = false
	})
	const second = "https://client.example/second"
	id := f.serveJSON(t, "/pinned.json", cimdDoc(f.URL+"/pinned.json", nil))
	c := browserFor(e.client.Transport, e.issuer)
	noFollow := &http.Client{Transport: c.Transport, Jar: c.Jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	versionRE := regexp.MustCompile(`name="client_version" value="([0-9a-f]+)"`)

	showPage := func() (*url.URL, string) {
		authURL, _ := metadataAuthURL(e.issuer, id, interopRedirect, "mock", "", oidc.ScopeOpenID)
		resp, err := c.Get(authURL)
		require.NoError(t, err)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		require.True(t, strings.HasSuffix(resp.Request.URL.Path, "/approval"), resp.Request.URL.String())
		m := versionRE.FindSubmatch(body)
		require.NotNil(t, m, "the approval form names the document version")
		return resp.Request.URL, string(m[1])
	}
	approve := func(page *url.URL, version string) *http.Response {
		resp, err := noFollow.PostForm(page.String(), url.Values{"req": {page.Query().Get("req")}, "approval": {"approve"}, "client_version": {version}})
		require.NoError(t, err)
		resp.Body.Close()
		return resp
	}

	// The document changes while the page is shown: the page is shown again.
	page, shown := showPage()
	f.serveJSON(t, "/pinned.json", cimdDoc(f.URL+"/pinned.json", map[string]any{"redirect_uris": []string{interopRedirect, second}}))
	resp := approve(page, shown)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	loc, err := resp.Location()
	require.NoError(t, err)
	require.Equal(t, page.Path, loc.Path, "back to the approval page")

	// The shown version is approved.
	page, shown = showPage()
	resp = approve(page, shown)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	loc, err = resp.Location()
	require.NoError(t, err)
	require.NotEqual(t, page.Path, loc.Path, "on to the authorization response")

	// A form that does not name the version (an approval template that
	// predates the field) is refused, not recorded for an unknown version.
	page, _ = showPage()
	resp = approve(page, "")
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// The document drops the request's redirect URI while the page is shown:
	// its version changed, so the page is shown again, and the request no
	// longer passes /auth.
	page, shown = showPage()
	f.serveJSON(t, "/pinned.json", cimdDoc(f.URL+"/pinned.json", map[string]any{"redirect_uris": []string{second}}))
	resp = approve(page, shown)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	loc, err = resp.Location()
	require.NoError(t, err)
	require.Equal(t, page.Path, loc.Path, "back to the approval page")
}

// TestCIMDLogoutRedirect: a metadata client's post_logout_redirect_uris are
// honored at logout like a registered client's (RP-Initiated Logout §3).
func TestCIMDLogoutRedirect(t *testing.T) {
	setSessionsEnabled(t, true)
	f := newCIMDFixture(t)
	e := newInteropEnv(t, func(c *Config) {
		enableCIMD(f)(c)
		c.SessionConfig = testSessionConfig()
	})
	const bye = "https://client.example/bye"
	id := f.serveJSON(t, "/logout.json", cimdDoc(f.URL+"/logout.json", map[string]any{"post_logout_redirect_uris": []string{bye}}))
	authURL, verifier := metadataAuthURL(e.issuer, id, interopRedirect, "mock", "", oidc.ScopeOpenID)
	loc, _ := consentAndAuthorize(t, browserFor(e.client.Transport, e.issuer), authURL)
	status, body := postForm(t, e.client, e.issuer+"/token", codeForm(url.Values{"client_id": {id}}, loc.Query().Get("code"), verifier))
	require.Equal(t, http.StatusOK, status, body)
	idToken, _ := body["id_token"].(string)
	require.NotEmpty(t, idToken)

	noFollow := &http.Client{Transport: e.client.Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	logout := func(redirect string) *http.Response {
		resp, err := noFollow.Get(e.issuer + "/logout?" + url.Values{"id_token_hint": {idToken}, "post_logout_redirect_uri": {redirect}, "state": {"s"}}.Encode())
		require.NoError(t, err)
		resp.Body.Close()
		return resp
	}
	resp := logout(bye)
	require.Contains(t, []int{http.StatusFound, http.StatusSeeOther}, resp.StatusCode)
	require.True(t, strings.HasPrefix(resp.Header.Get("Location"), bye), resp.Header.Get("Location"))
	require.Equal(t, http.StatusBadRequest, logout("https://client.example/elsewhere").StatusCode)
}
