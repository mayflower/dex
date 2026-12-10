package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	dexoauth2 "github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
)

// The authorization endpoint's OIDC Core 1.0 (errata set 2) and RFC 6749
// error behavior (mayflower/dex#26): id_token_hint, prompt=none and
// prompt=login, max_age, the error responses for a denied consent or a
// disabled authorization, and their response mode.

// newAuthEndpointEnv is the step-up environment (connectors mock, local and
// corp) without authenticationContext, that is Dex's legacy behavior, with
// sessions on or off.
func newAuthEndpointEnv(t *testing.T, sessions bool, update func(*Config)) *stepUpEnv {
	return newStepUpEnv(t, func(c *Config) {
		c.AuthenticationContext = nil
		if !sessions {
			setSessionsEnabled(t, false)
			c.SessionConfig = nil
		}
		if update != nil {
			update(c)
		}
	})
}

// oidcURL is a plain OpenID Connect authorization request of the files app:
// no resource, so the legacy profile applies unless authenticationContext
// is configured.
func (e *stepUpEnv) oidcURL(connector string, extra ...oauth2.AuthCodeOption) (string, string) {
	verifier := oauth2.GenerateVerifier()
	cfg := *e.conf
	cfg.Scopes = []string{"openid"}
	opts := append([]oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier)}, extra...)
	if connector != "" {
		opts = append(opts, oauth2.SetAuthURLParam("connector_id", connector))
	}
	return cfg.AuthCodeURL("st", opts...), verifier
}

// clientResponse requests u without following the redirect to the client
// and returns the authorization response's parameters and whether they came
// in the fragment.
func (e *stepUpEnv) clientResponse(t *testing.T, b *http.Client, u string) (url.Values, bool) {
	t.Helper()
	resp, err := b.Get(u)
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusSeeOther, resp.StatusCode, "a response to the client, not a page")
	loc, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	require.Equal(t, "client.example", loc.Host)
	if loc.RawFragment == "" {
		return loc.Query(), false
	}
	require.Empty(t, loc.RawQuery, "a fragment response puts nothing in the query")
	params, err := url.ParseQuery(loc.EscapedFragment())
	require.NoError(t, err)
	return params, true
}

// TestAuthorizeIDTokenHint: OIDC Core 1.0 §3.1.2.1 (errata set 2): if the
// End-User the request authenticates is not the one id_token_hint names,
// the request fails with login_required, sessions or not, with or without
// requirements. Expired hints are accepted; a hint Dex did not sign is
// invalid_request.
func TestAuthorizeIDTokenHint(t *testing.T) {
	for _, sessions := range []bool{false, true} {
		t.Run(fmt.Sprintf("sessions %v", sessions), func(t *testing.T) {
			e := newAuthEndpointEnv(t, sessions, nil)
			u, v := e.oidcURL("mock")
			hint := e.redeem(t, e.get(t, e.userAgent(t), u), v)["id_token"].(string)

			// Another user logs in: nothing is issued.
			b := e.userAgent(t)
			u, _ = e.oidcURL("local", oauth2.SetAuthURLParam("id_token_hint", hint))
			s := e.password(t, b, e.get(t, b, u))
			require.Equal(t, "login_required", s.response.Get("error"), "another user completed the login")
			require.Equal(t, "st", s.response.Get("state"))
			require.Empty(t, s.response.Get("code"))

			// The hint's user is issued, also once the hint has expired.
			e.clock.advance(48 * time.Hour)
			u, v = e.oidcURL("mock", oauth2.SetAuthURLParam("id_token_hint", hint))
			e.redeem(t, e.get(t, b, u), v)

			// A hint Dex did not sign.
			parts := strings.Split(hint, ".")
			u, _ = e.oidcURL("mock", oauth2.SetAuthURLParam("id_token_hint", parts[0]+"."+parts[1]+".AAAA"))
			require.Equal(t, "invalid_request", e.get(t, b, u).response.Get("error"))
		})
	}

	// With a session of the hinted user, someone else's login is refused
	// as well: the session does not make it that user.
	e := newAuthEndpointEnv(t, true, nil)
	b := e.userAgent(t)
	u, v := e.oidcURL("local")
	hint := e.redeem(t, e.password(t, b, e.get(t, b, u)), v)["id_token"].(string)
	u, _ = e.oidcURL("mock", oauth2.SetAuthURLParam("id_token_hint", hint))
	require.Equal(t, "login_required", e.get(t, b, u).response.Get("error"))
}

// TestAuthorizePromptNone: with prompt=none Dex shows no login page and no
// connector selection (OIDC Core 1.0 §3.1.2.1); without a session that can
// authenticate the user the answer is login_required, sessions or not.
func TestAuthorizePromptNone(t *testing.T) {
	for _, sessions := range []bool{false, true} {
		t.Run(fmt.Sprintf("sessions %v", sessions), func(t *testing.T) {
			e := newAuthEndpointEnv(t, sessions, nil)
			b := e.userAgent(t)
			for _, conn := range []string{"local", "mock", "corp", ""} {
				u, _ := e.oidcURL(conn, oauth2.SetAuthURLParam("prompt", "none"))
				s := e.get(t, b, u)
				require.NotNil(t, s.response, "connector %q: no page under prompt=none", conn)
				require.Equal(t, "login_required", s.response.Get("error"), conn)
				require.Equal(t, "st", s.response.Get("state"), conn)
			}
		})
	}
}

// TestAuthorizePromptLoginUpstream: prompt=login and max_age reach an
// upstream OpenID provider, so it authenticates the user again instead of
// answering from its own session (OIDC Core 1.0 §3.1.2.1).
func TestAuthorizePromptLoginUpstream(t *testing.T) {
	e := newAuthEndpointEnv(t, true, nil)
	u, v := e.oidcURL("corp", oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "120"))
	tok := e.redeem(t, e.get(t, e.userAgent(t), u), v)
	require.Equal(t, "login", e.upstream.lastAuthorize.Get("prompt"))
	require.Equal(t, "120", e.upstream.lastAuthorize.Get("max_age"))

	// max_age asks for an auth_time in the ID token (OIDC Core 1.0 §2): on
	// the legacy path the login time, though the upstream's ID token has
	// none. It is no evidence, so the access token states none.
	require.Equal(t, e.clock.Now(), unixClaim(decodeJWTClaims(t, tok["id_token"].(string))["auth_time"]))
	require.NotContains(t, decodeJWTClaims(t, tok["access_token"].(string)), "auth_time")

	u, _ = e.oidcURL("corp")
	e.get(t, e.userAgent(t), u)
	require.False(t, e.upstream.lastAuthorize.Has("prompt"))
	require.False(t, e.upstream.lastAuthorize.Has("max_age"))
}

// TestAuthorizeAuthTimeEvidence: tokens state an auth_time only where Dex
// can vouch for it (RFC 9470, RFC 9068 §2.2.1): a credential check Dex
// made, configured or not, a verified upstream auth_time, or its MFA. A
// login nothing evidences, such as a callback connector without
// configuration, has no auth_time in the access token, at introspection or
// in the refresh token's stored context, and in the ID token only when
// max_age asked for one.
func TestAuthorizeAuthTimeEvidence(t *testing.T) {
	e := newStepUpEnv(t, nil)
	authURL, verifier := e.authURL("mock")
	tok := e.redeem(t, e.get(t, e.userAgent(t), authURL), verifier)
	for name, raw := range map[string]string{"access token": tok["access_token"].(string), "id token": tok["id_token"].(string)} {
		require.NotContains(t, decodeJWTClaims(t, raw), "auth_time", name)
	}
	require.NotContains(t, e.introspect(t, tok["access_token"].(string)), "auth_time")
	require.NotContains(t, e.introspect(t, tok["refresh_token"].(string)), "auth_time")
	refreshed := e.refresh(t, tok["refresh_token"].(string))
	require.NotContains(t, decodeJWTClaims(t, refreshed["access_token"].(string)), "auth_time")
	require.NotContains(t, decodeJWTClaims(t, refreshed["id_token"].(string)), "auth_time")

	// Without authenticationContext, Dex's own credential check is still
	// evidence of the time: it authenticated the user now.
	e = newAuthEndpointEnv(t, true, nil)
	b := e.userAgent(t)
	authURL, verifier = e.authURL("local")
	tok = e.redeem(t, e.password(t, b, e.get(t, b, authURL)), verifier)
	loginTime := e.clock.Now()
	require.Equal(t, loginTime, unixClaim(decodeJWTClaims(t, tok["access_token"].(string))["auth_time"]))
	require.Equal(t, loginTime, unixClaim(e.introspect(t, tok["refresh_token"].(string))["auth_time"]))
	e.clock.advance(time.Minute)
	refreshed = e.refresh(t, tok["refresh_token"].(string))
	require.Equal(t, loginTime, unixClaim(decodeJWTClaims(t, refreshed["access_token"].(string))["auth_time"]))
	require.Equal(t, loginTime, unixClaim(decodeJWTClaims(t, refreshed["id_token"].(string))["auth_time"]))
}

// TestAuthorizeMaxAge: max_age is a non-negative decimal number of seconds.
// A large value is lowered to the limit Dex keeps, which still lets a
// session meet it; a negative or malformed one is invalid_request.
func TestAuthorizeMaxAge(t *testing.T) {
	e := newStepUpEnv(t, nil)
	b := e.userAgent(t)
	authURL, verifier := e.authURL("local")
	e.redeem(t, e.password(t, b, e.get(t, b, authURL)), verifier)

	for _, maxAge := range []string{"9300000000", "99999999999999999999999"} {
		authURL, verifier = e.authURL("local", oauth2.SetAuthURLParam("max_age", maxAge), oauth2.SetAuthURLParam("prompt", "none"))
		e.redeem(t, e.get(t, b, authURL), verifier)
	}
	for _, maxAge := range []string{"-1", "+5", "1e3", "0x10"} {
		authURL, _ = e.authURL("local", oauth2.SetAuthURLParam("max_age", maxAge))
		require.Equal(t, "invalid_request", e.get(t, b, authURL).response.Get("error"), maxAge)
	}
}

// TestAuthorizeSessionConnectorCannotMeetRequirements: a session does not
// pin its connector when a login through that connector cannot meet the
// request's requirements. The user picks a connector that can, instead of
// the request failing with unmet_authentication_requirements.
func TestAuthorizeSessionConnectorCannotMeetRequirements(t *testing.T) {
	e := newStepUpEnv(t, nil)
	b := e.userAgent(t)
	authURL, verifier := e.authURL("mock")
	e.redeem(t, e.get(t, b, authURL), verifier)

	authURL, _ = e.authURL("", oauth2.SetAuthURLParam("acr_values", acrPwd))
	s := e.get(t, b, authURL)
	require.True(t, s.at("/auth"), "the connector selection, not the session's connector")
	authURL, verifier = e.authURL("local", oauth2.SetAuthURLParam("acr_values", acrPwd))
	tok := e.redeem(t, e.password(t, b, e.get(t, b, authURL)), verifier)
	require.Equal(t, acrPwd, decodeJWTClaims(t, tok["access_token"].(string))["acr"])

	// Without requirements the session's connector is still used.
	authURL, verifier = e.authURL("")
	e.redeem(t, e.get(t, b, authURL), verifier)
}

// TestAuthorizeConsentDenied: a user who denies consent sends the client
// access_denied (RFC 6749 §4.1.2.1 and §4.2.2.1), with its state and the
// issuer (RFC 9207), in the request's response mode, and the request ends.
// For the device flow the client is Dex's own device callback.
func TestAuthorizeConsentDenied(t *testing.T) {
	e := newAuthEndpointEnv(t, true, func(c *Config) {
		c.SkipApprovalScreen = false
		c.SupportedResponseTypes = []string{"code", "token", "id_token"}
	})
	b := e.userAgent(t)
	deny := func(t *testing.T, page step) (url.Values, bool) {
		t.Helper()
		require.NotNil(t, page.page, "%v", page.response)
		require.True(t, page.at("/approval"), "the approval page: %d %s", page.page.StatusCode, page.page.Request.URL)
		resp, err := b.PostForm(page.page.Request.URL.String(), url.Values{"req": {page.page.Request.URL.Query().Get("req")}, "approval": {"deny"}})
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusSeeOther, resp.StatusCode)
		loc, err := url.Parse(resp.Header.Get("Location"))
		require.NoError(t, err)
		require.Equal(t, "client.example", loc.Host)
		if loc.RawFragment == "" {
			return loc.Query(), false
		}
		params, err := url.ParseQuery(loc.EscapedFragment())
		require.NoError(t, err)
		return params, true
	}
	want := func(t *testing.T, params url.Values) {
		t.Helper()
		require.Equal(t, "access_denied", params.Get("error"))
		require.Equal(t, "st", params.Get("state"))
		require.Equal(t, e.issuer, params.Get("iss"))
		require.Empty(t, params.Get("code"))
	}

	email := oauth2.SetAuthURLParam("scope", "openid email") // openid alone needs no consent
	u, _ := e.oidcURL("mock", email)
	page := e.get(t, b, u)
	params, fragment := deny(t, page)
	want(t, params)
	require.False(t, fragment)
	// The denial is final: the request cannot be approved afterwards.
	resp, err := b.PostForm(page.page.Request.URL.String(), url.Values{"req": {page.page.Request.URL.Query().Get("req")}, "approval": {"approve"}})
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	u, _ = e.oidcURL("mock", email, oauth2.SetAuthURLParam("response_type", "id_token token"), oauth2.SetAuthURLParam("nonce", "n"))
	params, fragment = deny(t, e.get(t, b, u))
	want(t, params)
	require.True(t, fragment, "an implicit request's error goes in the fragment")

	// The device flow: the device callback receives the denial, with the
	// user code as state.
	callback := e.server.issuerURL.AbsPath(dexoauth2.DeviceCallbackURI)
	require.NoError(t, e.server.storage.CreateClient(t.Context(), storage.Client{ID: "tv", Secret: "tv-secret", RedirectURIs: []string{callback}}))
	code := startDevice(t, e.client, e.issuer, url.Values{"client_id": {"tv"}, "client_secret": {"tv-secret"}, "scope": {"openid email"}})
	c, approval, _ := approveDevice(t, e.client.Transport, e.issuer, code.UserCode, "mock")
	require.True(t, strings.HasSuffix(approval.Request.URL.Path, "/approval"))
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err = c.PostForm(approval.Request.URL.String(), url.Values{"req": {approval.Request.URL.Query().Get("req")}, "approval": {"deny"}})
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	loc, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	require.Equal(t, callback, loc.Path)
	require.Equal(t, "access_denied", loc.Query().Get("error"))
	require.Equal(t, code.UserCode, loc.Query().Get("state"))
}

// TestAuthorizeErrorResponseMode: errors go where the request's response
// type puts its response: the query for the code flow, the fragment for the
// implicit and hybrid flows (OAuth 2.0 Multiple Response Type Encoding
// Practices §5).
func TestAuthorizeErrorResponseMode(t *testing.T) {
	e := newAuthEndpointEnv(t, false, func(c *Config) {
		c.SupportedResponseTypes = []string{"code", "token", "id_token"}
	})
	b := e.userAgent(t)
	for _, responseType := range []string{"code", "id_token", "id_token token", "code id_token", "code token", "code id_token token"} {
		wantFragment := responseType != "code"
		t.Run(responseType, func(t *testing.T) {
			// A request error, and an error after parsing (prompt=none).
			for _, extra := range []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("prompt", "bogus"), oauth2.SetAuthURLParam("prompt", "none")} {
				u, _ := e.oidcURL("mock", oauth2.SetAuthURLParam("response_type", responseType), oauth2.SetAuthURLParam("nonce", "n"), extra)
				params, fragment := e.clientResponse(t, b, u)
				require.Equal(t, wantFragment, fragment)
				require.NotEmpty(t, params.Get("error"))
				require.Equal(t, "st", params.Get("state"))
				require.Equal(t, e.issuer, params.Get("iss"))
			}
		})
	}
}
