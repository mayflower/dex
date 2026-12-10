package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/dexidp/dex/examples/example-app/session"
)

func TestAuthOptionsFromForm(t *testing.T) {
	o, err := authOptionsFromForm(url.Values{
		"resource":              {" https://reports.example.com/api "},
		"acr_values":            {"  urn:a   urn:b "},
		"max_age":               {"300"},
		"prompt":                {"login"},
		"authorization_details": {"[ {\"type\": \"t\", \"actions\": [\"read\"], \"identifier\": \"x\"} ]"},
		"dpop":                  {"on"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if o.Resource != "https://reports.example.com/api" || o.ACRValues != "urn:a urn:b" || o.MaxAge != "300" || !o.DPoP {
		t.Fatalf("unexpected options: %+v", o)
	}
	if o.AuthorizationDetails != `[{"type":"t","actions":["read"],"identifier":"x"}]` {
		t.Fatalf("details not compacted: %s", o.AuthorizationDetails)
	}

	cfg := oauth2.Config{Endpoint: oauth2.Endpoint{AuthURL: "https://dex.example/auth"}}
	u, _ := url.Parse(cfg.AuthCodeURL("s", o.params("jkt-1")...))
	q := u.Query()
	for k, want := range map[string]string{"resource": o.Resource, "acr_values": "urn:a urn:b", "max_age": "300", "prompt": "login", "dpop_jkt": "jkt-1", "authorization_details": o.AuthorizationDetails} {
		if q.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, q.Get(k), want)
		}
	}
	u, _ = url.Parse(cfg.AuthCodeURL("s", AuthOptions{}.params("jkt-1")...))
	for _, k := range []string{"resource", "acr_values", "max_age", "prompt", "dpop_jkt", "authorization_details", "connector_id"} {
		if u.Query().Has(k) {
			t.Errorf("empty options sent %s", k)
		}
	}

	for name, form := range map[string]url.Values{
		"max_age not a number": {"max_age": {"soon"}},
		"negative max_age":     {"max_age": {"-1"}},
		"unknown prompt":       {"prompt": {"always"}},
		"details not an array": {"authorization_details": {`{"type":"t"}`}},
		"details not JSON":     {"authorization_details": {`[{`}},
	} {
		if _, err := authOptionsFromForm(form); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func newTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestDPoPProof(t *testing.T) {
	key := newTestKey(t)
	jkt, err := dpopThumbprint(key)
	if err != nil {
		t.Fatal(err)
	}
	const target = "http://127.0.0.1:5555/api/reports/q3?x=1"
	now := time.Now()
	proof := func() string {
		p, err := dpopProof(key, http.MethodGet, target, "the-token", "")
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	var seen jtiCache
	p := proof()
	if err := verifyDPoPProof(p, http.MethodGet, "http://127.0.0.1:5555/api/reports/q3", "the-token", jkt, now, &seen); err != nil {
		t.Fatalf("valid proof refused: %v", err)
	}
	if err := verifyDPoPProof(p, http.MethodGet, "http://127.0.0.1:5555/api/reports/q3", "the-token", jkt, now, &seen); err == nil {
		t.Fatal("replayed proof accepted")
	}

	other, _ := dpopThumbprint(newTestKey(t))
	for name, check := range map[string]func(string) error{
		"other method": func(p string) error {
			return verifyDPoPProof(p, http.MethodPost, target, "the-token", jkt, now, &jtiCache{})
		},
		"other URL": func(p string) error {
			return verifyDPoPProof(p, http.MethodGet, "http://127.0.0.1:5555/api/reports/q4", "the-token", jkt, now, &jtiCache{})
		},
		"other token": func(p string) error {
			return verifyDPoPProof(p, http.MethodGet, target, "another-token", jkt, now, &jtiCache{})
		},
		"other key": func(p string) error {
			return verifyDPoPProof(p, http.MethodGet, target, "the-token", other, now, &jtiCache{})
		},
		"too old": func(p string) error {
			return verifyDPoPProof(p, http.MethodGet, target, "the-token", jkt, now.Add(5*time.Minute), &jtiCache{})
		},
		"not a JWT": func(string) error {
			return verifyDPoPProof("nope", http.MethodGet, target, "the-token", jkt, now, &jtiCache{})
		},
	} {
		if err := check(proof()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestDPoPTransport: the token endpoint gets a proof, other requests none,
// and a use_dpop_nonce answer is retried once with the nonce.
func TestDPoPTransport(t *testing.T) {
	key := newTestKey(t)
	var proofs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		proofs = append(proofs, r.Header.Get("DPoP"))
		if r.URL.Path == "/token" && len(proofs) == 1 {
			w.Header().Set("DPoP-Nonce", "n-1")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"use_dpop_nonce"}`))
			return
		}
		if r.URL.Path == "/token" && string(body) != "grant_type=x" {
			t.Errorf("retry lost the body: %q", body)
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	client := &http.Client{Transport: &dpopTransport{base: http.DefaultTransport, key: key, tokenURL: srv.URL + "/token"}}
	resp, err := client.Post(srv.URL+"/token", "application/x-www-form-urlencoded", strings.NewReader("grant_type=x"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(proofs) != 2 || proofs[0] == "" || proofs[1] == "" {
		t.Fatalf("status %d, proofs %d", resp.StatusCode, len(proofs))
	}
	if !strings.Contains(decodePayload(t, proofs[1]), `"nonce":"n-1"`) {
		t.Fatal("retry without the nonce")
	}

	resp, err = client.Get(srv.URL + "/keys")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if proofs[2] != "" {
		t.Fatal("proof sent to another endpoint")
	}
}

func decodePayload(t *testing.T, jwt string) string {
	t.Helper()
	claims, ok := decodeJWTClaims(jwt)
	if !ok {
		t.Fatalf("not a JWT: %s", jwt)
	}
	return strings.Join(strings.Fields(claims), "")
}

// TestDemoAPI walks the reports API's policy against a fake introspection
// endpoint: each token stands for an introspection answer.
func TestDemoAPI(t *testing.T) {
	now := time.Unix(1_900_000_000, 0)
	key := newTestKey(t)
	jkt, _ := dpopThumbprint(key)
	answers := map[string]map[string]any{
		"inactive":      {"active": false},
		"other-api":     {"active": true, "aud": "https://other.example.com", "scope": "reports.read"},
		"reader":        {"active": true, "aud": demoResource, "scope": "reports.read", "acr": "urn:example:acr:pwd", "auth_time": now.Unix()},
		"writer-pwd":    {"active": true, "aud": demoResource, "scope": "reports.write", "acr": "urn:example:acr:pwd", "auth_time": now.Unix()},
		"writer-mfa":    {"active": true, "aud": []string{demoResource}, "scope": "reports.write", "acr": demoACR, "auth_time": now.Unix() - 60},
		"writer-stale":  {"active": true, "aud": demoResource, "scope": "reports.write", "acr": demoACR, "auth_time": now.Unix() - 600},
		"detail-q3-mfa": {"active": true, "aud": demoResource, "scope": "reports.read", "acr": demoACR, "auth_time": now.Unix(), "authorization_details": []map[string]any{{"type": demoDetailType, "actions": []string{"export"}, "identifier": "q3"}}},
		"bound":         {"active": true, "aud": demoResource, "scope": "reports.read", "cnf": map[string]string{"jkt": jkt}},
	}
	introspection := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, secret, _ := r.BasicAuth(); id != demoClientID || secret != demoClientSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = r.ParseForm()
		answer, ok := answers[r.PostForm.Get("token")]
		if !ok {
			answer = map[string]any{"active": false}
		}
		_ = json.NewEncoder(w).Encode(answer)
	}))
	defer introspection.Close()

	api, err := newDemoAPI(introspection.URL, "http://127.0.0.1:5555/callback", introspection.Client(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	api.now = func() time.Time { return now }
	mux := http.NewServeMux()
	api.register(mux)

	call := func(method, path, authorization, proof string) (int, string) {
		req := httptest.NewRequest(method, "http://127.0.0.1:5555"+path, nil)
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		if proof != "" {
			req.Header.Set("DPoP", proof)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code, rec.Header().Get("WWW-Authenticate")
	}
	const read, export = "/api/reports/q3", "/api/reports/q3/export"
	for _, tc := range []struct {
		name, method, path, auth string
		status                   int
		challenge                string
	}{
		{"no token", http.MethodGet, read, "", 401, `Bearer realm="reports"`},
		{"inactive", http.MethodGet, read, "Bearer inactive", 401, `error="invalid_token"`},
		{"another API's token", http.MethodGet, read, "Bearer other-api", 401, `error="invalid_token"`},
		{"read", http.MethodGet, read, "Bearer reader", 200, ""},
		{"export without scope", http.MethodPost, export, "Bearer reader", 403, `error="insufficient_scope", scope="reports.write"`},
		{"export after a password login", http.MethodPost, export, "Bearer writer-pwd", 401, `error="insufficient_user_authentication", error_description="A recent multi-factor authentication is required", acr_values="urn:example:acr:mfa", max_age=300`},
		{"export after a recent MFA login", http.MethodPost, export, "Bearer writer-mfa", 200, ""},
		{"export after a stale MFA login", http.MethodPost, export, "Bearer writer-stale", 401, `error="insufficient_user_authentication"`},
		{"export of the detail's report", http.MethodPost, export, "Bearer detail-q3-mfa", 200, ""},
		{"export of another report", http.MethodPost, "/api/reports/q4/export", "Bearer detail-q3-mfa", 403, `error="insufficient_scope"`},
		{"bound token as a bearer token", http.MethodGet, read, "Bearer bound", 401, `DPoP error="invalid_token"`},
		{"bound token without a proof", http.MethodGet, read, "DPoP bound", 401, `DPoP error="invalid_dpop_proof"`},
		{"unbound token with the DPoP scheme", http.MethodGet, read, "DPoP reader", 401, `Bearer error="invalid_token"`},
	} {
		status, challenge := call(tc.method, tc.path, tc.auth, "")
		if status != tc.status || !strings.Contains(challenge, tc.challenge) {
			t.Errorf("%s: %d %q, want %d %q", tc.name, status, challenge, tc.status, tc.challenge)
		}
	}

	// A bound token with a proof of its key; the proof names the API's URL.
	proof, err := dpopProof(key, http.MethodGet, "http://127.0.0.1:5555"+read, "bound", "")
	if err != nil {
		t.Fatal(err)
	}
	api.now = time.Now
	if status, challenge := call(http.MethodGet, read, "DPoP bound", proof); status != 200 {
		t.Fatalf("bound token with a proof: %d %q", status, challenge)
	}
	if status, _ := call(http.MethodGet, read, "DPoP bound", proof); status != 401 {
		t.Fatal("replayed proof accepted")
	}
}

func TestOfferReauthorization(t *testing.T) {
	s := &Server{}
	tok := &introspection{Scope: "reports.read", AuthorizationDetails: []demoDetail{{Type: demoDetailType, Actions: []string{"export"}, Identifier: "q3"}}}

	data := DemoPageData{Challenge: `DPoP error="insufficient_user_authentication", error_description="A recent multi-factor authentication is required", acr_values="urn:example:acr:mfa", max_age=300`}
	s.offerReauthorization(&data, tok, true)
	step := data.StepUp
	if step == nil || step.ACRValues != demoACR || step.MaxAge != "300" || !step.DPoP || step.Resource != demoResource || step.AuthorizationDetails == "" {
		t.Fatalf("step-up: %+v", step)
	}

	data = DemoPageData{Challenge: `Bearer error="insufficient_scope", scope="reports.write"`}
	s.offerReauthorization(&data, tok, false)
	more := data.MoreScope
	if more == nil || more.Scopes[len(more.Scopes)-1] != "reports.write" || more.AuthorizationDetails != "" || more.ACRValues != "" {
		t.Fatalf("more scope: %+v", more)
	}

	// Another missing scope keeps the details, and an MFA token asks for MFA
	// again rather than becoming a password login's.
	tok.ACR = demoACR
	data = DemoPageData{Challenge: `Bearer error="insufficient_scope", scope="reports.read"`}
	s.offerReauthorization(&data, tok, false)
	if more := data.MoreScope; more == nil || more.AuthorizationDetails == "" || more.ACRValues != demoACR {
		t.Fatalf("more scope after MFA: %+v", more)
	}
}

// TestDemoCall runs the demo page's call the way a browser posts it: the
// held token's binding decides the scheme, the report name is escaped, and
// a challenge becomes a re-authorization form.
func TestDemoCall(t *testing.T) {
	sessions := session.NewStore()
	rec := httptest.NewRecorder()
	sess := sessions.FromRequest(rec, httptest.NewRequest(http.MethodGet, "/", nil), false)
	cookie := rec.Result().Cookies()[0]
	key, err := sessions.DPoPKey(sess)
	if err != nil {
		t.Fatal(err)
	}
	jkt, _ := dpopThumbprint(key)

	answers := map[string]map[string]any{
		"reader":     {"active": true, "aud": demoResource, "scope": "reports.read", "acr": "urn:example:acr:pwd", "auth_time": time.Now().Unix()},
		"writer-pwd": {"active": true, "aud": demoResource, "scope": "reports.read reports.write", "acr": "urn:example:acr:pwd", "auth_time": time.Now().Unix()},
		"bound":      {"active": true, "aud": demoResource, "scope": "reports.read", "cnf": map[string]string{"jkt": jkt}},
	}
	introspection := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		answer, ok := answers[r.PostForm.Get("token")]
		if !ok {
			answer = map[string]any{"active": false}
		}
		_ = json.NewEncoder(w).Encode(answer)
	}))
	defer introspection.Close()
	api, err := newDemoAPI(introspection.URL, "http://127.0.0.1:5555/callback", introspection.Client(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{redirectURI: "http://127.0.0.1:5555/callback", renderer: newTemplateRenderer(), sessions: sessions, demo: api}

	call := func(form url.Values) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/demo/call", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		s.handleDemoCall(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%v: %d %s", form, rec.Code, rec.Body)
		}
		return rec.Body.String()
	}

	if body := call(url.Values{"token": {"reader"}, "report": {"q3 sales"}, "action": {"read"}}); !strings.Contains(body, "Response: 200 OK") || !strings.Contains(body, "/api/reports/q3%20sales") {
		t.Fatalf("a report name with a space: %s", body)
	}

	body := call(url.Values{"token": {"writer-pwd"}, "report": {"q3"}, "action": {"export"}})
	if !strings.Contains(body, "Response: 401 Unauthorized") || !strings.Contains(body, `name="acr_values" value="urn:example:acr:mfa"`) || !strings.Contains(body, "Step up") {
		t.Fatalf("no step-up offered: %s", body)
	}

	// The session holds the bound token: it is sent with DPoP and a proof,
	// unless the caller asks for the bearer scheme.
	sess.LastTokens = (&oauth2.Token{AccessToken: "bound", TokenType: "DPoP"})
	if body := call(url.Values{"token": {"bound"}, "report": {"q3"}, "action": {"read"}}); !strings.Contains(body, "Response: 200 OK") || !strings.Contains(body, "Authorization: DPoP") {
		t.Fatalf("bound token: %s", body)
	}
	if body := call(url.Values{"token": {"bound"}, "report": {"q3"}, "action": {"read"}, "scheme": {"bearer"}}); !strings.Contains(body, "Response: 401 Unauthorized") {
		t.Fatalf("bound token as bearer: %s", body)
	}
}

// TestPlaygroundTemplates renders the pages the playground added or changed
// with every field set: html/template reports execution errors only at
// runtime, and the app would show a truncated page.
func TestPlaygroundTemplates(t *testing.T) {
	r := newTemplateRenderer().(*templateRenderer)
	reauth := &Reauthorization{Label: "Step up", Scopes: []string{"openid", "reports.read"}, Resource: demoResource, ACRValues: demoACR, MaxAge: "300", AuthorizationDetails: `[{"type":"t"}]`, DPoP: true}
	for name, page := range map[string]struct {
		tmpl *template.Template
		data any
	}{
		"index": {r.index, IndexPageData{DemoAPI: true, Scenarios: playgroundScenarios(), ScopesSupported: []string{"openid"}}},
		"token": {r.token, TokenPageData{Grant: "Authorization code", AccessToken: "a.b.c", TokenType: "DPoP", Scope: "reports.read", AuthorizationDetails: "[]", AccessClaims: "{}", Claims: "{}", DemoAPI: true}},
		"demo":  {r.demo, DemoPageData{Called: true, Status: "401 Unauthorized", Challenge: "Bearer x", Body: "{}", Token: "{}", StepUp: reauth, MoreScope: reauth}},
	} {
		if err := page.tmpl.ExecuteTemplate(io.Discard, "page", page.data); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
