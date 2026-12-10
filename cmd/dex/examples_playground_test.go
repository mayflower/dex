package main

// The playground (examples/agent-identity/playground.yaml, mayflower/dex#25)
// is what people try the browser-facing features with, so it is run the
// way a browser runs it: the password form, Dex's consent page, TOTP
// enrollment and a step-up, an RFC 9396 detail and a DPoP-bound code.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
)

const (
	playgroundReports = "https://reports.example.com/api"
	playgroundPwd     = "urn:example:acr:pwd"
	playgroundMFA     = "urn:example:acr:mfa"
)

// playgroundBrowser is a browser with cookies that stops at the example
// app's callback, where the authorization response arrives.
type playgroundBrowser struct {
	t      *testing.T
	c      *http.Client
	issuer string
}

func newPlaygroundBrowser(t *testing.T, issuer string) *playgroundBrowser {
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	return &playgroundBrowser{t: t, issuer: issuer, c: &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, _ []*http.Request) error {
		if strings.HasPrefix(req.URL.String(), exampleCallback) {
			return http.ErrUseLastResponse
		}
		return nil
	}}}
}

// page is where the browser stopped: a Dex page, or the callback.
type page struct {
	url      *url.URL
	body     string
	callback url.Values
}

func (b *playgroundBrowser) do(req func() (*http.Response, error)) page {
	b.t.Helper()
	resp, err := req()
	require.NoError(b.t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(b.t, err)
	if resp.StatusCode == http.StatusSeeOther || resp.StatusCode == http.StatusFound {
		loc, err := url.Parse(resp.Header.Get("Location"))
		require.NoError(b.t, err)
		return page{callback: loc.Query()}
	}
	require.Equal(b.t, http.StatusOK, resp.StatusCode, "%s: %s", resp.Request.URL, body)
	return page{url: resp.Request.URL, body: string(body)}
}

// authorize starts the code flow of the example app with S256 PKCE.
func (b *playgroundBrowser) authorize(params url.Values) (page, string) {
	verifier := base64.RawURLEncoding.EncodeToString([]byte(uuid.NewString() + uuid.NewString()))
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id": {"example-app"}, "response_type": {"code"}, "redirect_uri": {exampleCallback}, "state": {"st"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
		"resource": {playgroundReports},
	}
	for k, v := range params {
		q[k] = v
	}
	return b.do(func() (*http.Response, error) { return b.c.Get(b.issuer + "/auth?" + q.Encode()) }), verifier
}

func (b *playgroundBrowser) submit(p page, path string, form url.Values) page {
	b.t.Helper()
	require.Equal(b.t, path, p.url.Path, "expected %s, got %s", path, p.url)
	return b.do(func() (*http.Response, error) { return b.c.PostForm(p.url.String(), form) })
}

func (b *playgroundBrowser) approve(p page) page {
	b.t.Helper()
	require.Contains(b.t, p.body, "Reports API", "the consent page names the API")
	return b.submit(p, "/dex/approval", url.Values{"req": {p.url.Query().Get("req")}, "approval": {"approve"}})
}

// redeem exchanges the code as the example app, with a DPoP proof when key
// is set.
func (b *playgroundBrowser) redeem(p page, verifier string, key *ecdsa.PrivateKey) map[string]any {
	b.t.Helper()
	require.NotEmpty(b.t, p.callback.Get("code"), "%s: %s", p.callback.Get("error"), p.callback.Get("error_description"))
	form := url.Values{"grant_type": {"authorization_code"}, "code": {p.callback.Get("code")}, "code_verifier": {verifier}, "redirect_uri": {exampleCallback}}
	req, err := http.NewRequest(http.MethodPost, b.issuer+"/token", strings.NewReader(form.Encode()))
	require.NoError(b.t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("example-app", "ZXhhbXBsZS1hcHAtc2VjcmV0")
	if key != nil {
		req.Header.Set("DPoP", playgroundProof(b.t, key, http.MethodPost, b.issuer+"/token"))
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(b.t, err)
	defer resp.Body.Close()
	var body map[string]any
	require.NoError(b.t, json.NewDecoder(resp.Body).Decode(&body))
	require.Equal(b.t, http.StatusOK, resp.StatusCode, body)
	return body
}

// introspect asks as reports-api, the API's introspection client.
func (b *playgroundBrowser) introspect(token string) map[string]any {
	b.t.Helper()
	status, body := postToken(b.t, b.issuer+"/token/introspect", "reports-api", "reports-api-secret", url.Values{"token": {token}})
	require.Equal(b.t, http.StatusOK, status, body)
	require.Equal(b.t, true, body["active"], body)
	return body
}

func playgroundProof(t *testing.T, key *ecdsa.PrivateKey, method, target string) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, (&jose.SignerOptions{EmbedJWK: true}).WithType("dpop+jwt"))
	require.NoError(t, err)
	payload, err := json.Marshal(map[string]any{"jti": uuid.NewString(), "htm": method, "htu": target, "iat": time.Now().Unix()})
	require.NoError(t, err)
	jws, err := signer.Sign(payload)
	require.NoError(t, err)
	proof, err := jws.CompactSerialize()
	require.NoError(t, err)
	return proof
}

var setupKey = regexp.MustCompile(`<code id="totp-setup-key">([A-Z2-7]+)</code>`)

func testPlayground(t *testing.T, bin string) {
	addrs := startExamples(t, bin, []string{"playground.yaml"}, []string{"127.0.0.1:5556", "127.0.0.1:5557"}, nil)
	issuer := "http://" + addrs["127.0.0.1:5556"] + "/dex"
	b := newPlaygroundBrowser(t, issuer)
	scopes := url.Values{"scope": {"openid offline_access reports.read"}}

	// 1. A password login for reading reports: the password form, then
	//    consent naming the API. Dex vouches for the password only.
	p, verifier := b.authorize(scopes)
	p = b.submit(p, "/dex/auth/local/login", url.Values{"login": {"admin@example.com"}, "password": {"password"}})
	tok := b.redeem(b.approve(p), verifier, nil)
	require.Equal(t, "reports.read", tok["scope"])
	in := b.introspect(tok["access_token"].(string))
	require.Equal(t, playgroundReports, in["aud"])
	require.Equal(t, playgroundPwd, in["acr"])
	require.Equal(t, []any{"pwd"}, in["amr"])

	// 2. The API asks for MFA. The session is reused, and Dex enrolls TOTP;
	//    an enrolled factor proves nothing beyond the password, so the
	//    request is refused.
	stepUp := url.Values{"scope": scopes["scope"], "acr_values": {playgroundMFA}, "max_age": {"300"}}
	p, _ = b.authorize(stepUp)
	require.Equal(t, "/dex/mfa/totp", p.url.Path, "no password prompt: the session is recent enough")
	m := setupKey.FindStringSubmatch(p.body)
	require.Len(t, m, 2, "the enrollment page shows the setup key")
	code, err := totp.GenerateCode(m[1], time.Now())
	require.NoError(t, err)
	p = b.submit(p, "/dex/mfa/totp", url.Values{"totp": {code}})
	require.Equal(t, "unmet_authentication_requirements", p.callback.Get("error"))

	// 3. The step-up again, with the enrolled factor, an RFC 9396 detail for
	//    exporting one report, and the code bound to a DPoP key. The detail
	//    is shown for approval.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tp, err := (&jose.JSONWebKey{Key: &key.PublicKey}).Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	jkt := base64.RawURLEncoding.EncodeToString(tp)
	stepUp.Set("authorization_details", `[{"type":"https://reports.example.com/report","actions":["export"],"identifier":"q3-sales"}]`)
	stepUp.Set("dpop_jkt", jkt)
	p, verifier = b.authorize(stepUp)
	require.Empty(t, setupKey.FindStringSubmatch(p.body), "no enrollment the second time")
	// The enrollment used the current TOTP step; the next one is new.
	code, err = totp.GenerateCode(m[1], time.Now().Add(30*time.Second))
	require.NoError(t, err)
	p = b.submit(p, "/dex/mfa/totp", url.Values{"totp": {code}})
	require.Contains(t, p.body, "q3-sales", "the consent page shows the detail")
	tok = b.redeem(b.approve(p), verifier, key)
	require.Equal(t, "DPoP", tok["token_type"])
	require.NotEmpty(t, tok["authorization_details"])

	in = b.introspect(tok["access_token"].(string))
	require.Equal(t, playgroundMFA, in["acr"])
	require.Subset(t, in["amr"], []any{"pwd", "otp", "mfa"})
	require.Equal(t, map[string]any{"jkt": jkt}, in["cnf"])
	details, _ := json.Marshal(in["authorization_details"])
	require.Contains(t, string(details), `"identifier":"q3-sales"`)
	authTime, ok := in["auth_time"].(float64)
	require.True(t, ok, in)
	require.WithinDuration(t, time.Now(), time.Unix(int64(authTime), 0), time.Minute, "the MFA made the authentication fresh")
}
