package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/reqctx"
	"github.com/dexidp/dex/storage"
)

// auditLog captures every log record the server writes, the way a deployment's
// collector would, and adds the request ID from the context like cmd/dex does.
type auditLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (a *auditLog) Write(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.buf.Write(p)
}

func (a *auditLog) raw() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.buf.String()
}

type requestIDHandler struct{ slog.Handler }

func (h requestIDHandler) Handle(ctx context.Context, r slog.Record) error {
	if id := reqctx.RequestID(ctx); id != "" {
		r.AddAttrs(slog.String("request_id", id))
	}
	return h.Handler.Handle(ctx, r)
}

func (h requestIDHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return requestIDHandler{h.Handler.WithAttrs(attrs)}
}

// events returns the audit groups of all audit records, each with the
// context request ID of its record under "_ctx_request_id".
func (a *auditLog) events(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(a.raw()), "\n") {
		var rec map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &rec), line)
		if rec["msg"] != "audit" {
			continue
		}
		ev := rec["audit"].(map[string]any)
		ev["_ctx_request_id"] = rec["request_id"]
		out = append(out, ev)
	}
	return out
}

func (a *auditLog) only(t *testing.T, operation string) []map[string]any {
	var out []map[string]any
	for _, ev := range a.events(t) {
		if ev["operation"] == operation {
			out = append(out, ev)
		}
	}
	return out
}

func auditConfig(log *auditLog, reg **prometheus.Registry) func(c *Config) {
	return func(c *Config) {
		c.Logger = slog.New(requestIDHandler{slog.NewJSONHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug})})
		c.Now = time.Now
		c.AuditPolicyRevision = "sha256:test"
		if reg != nil {
			*reg = c.PrometheusRegistry
		}
	}
}

func auditPostToken(s *Server, form url.Values, basicID, basicSecret string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicID != "" {
		req.SetBasicAuth(url.QueryEscape(basicID), url.QueryEscape(basicSecret))
	}
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	return rr
}

const auditRedirect = "https://app.example/cb"

// TestAuditBrowserLoginAndIssuance drives login, the authorization response,
// code redemption, refresh and a spoofed failed request through the real
// handlers and checks the decision events they produce.
func TestAuditBrowserLoginAndIssuance(t *testing.T) {
	ctx := t.Context()
	log := &auditLog{}
	httpServer, s := newTestServer(t, auditConfig(log, nil))
	defer httpServer.Close()

	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "app", Secret: "app-secret-value", RedirectURIs: []string{auditRedirect}}))
	require.NoError(t, s.storage.CreateAuthRequest(ctx, storage.AuthRequest{
		ID: "authreq-audit", ConnectorID: "mock", ClientID: "app", RedirectURI: auditRedirect,
		Expiry: time.Now().Add(10 * time.Minute), ResponseTypes: []string{oauth2.ResponseTypeCode},
		Scopes: []string{"openid", "offline_access"},
	}))

	// Login through the mock connector's callback and the authorization response.
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/callback/mock?state=authreq-audit", nil))
	rr, _ = followFlow(t, s, rr)
	loc, err := url.Parse(rr.Header().Get("Location"))
	require.NoError(t, err)
	code := loc.Query().Get("code")
	require.NotEmpty(t, code)

	principal := map[string]any{"subject": "0-385-28089-0", "connector": "mock"}
	identified := map[string]any{"id": "app", "authenticated": false, "auth_method": ""}

	login := log.only(t, "login")
	require.Len(t, login, 1)
	require.Equal(t, "success", login[0]["outcome"])
	require.Equal(t, principal, login[0]["principal"])
	require.Equal(t, identified, login[0]["client"], "a browser-flow client is identified, never authenticated")
	require.Equal(t, "sha256:test", login[0]["policy_revision"])

	authorize := log.only(t, "authorize")
	require.Len(t, authorize, 1)
	require.Equal(t, "code", authorize[0]["action"])
	require.Equal(t, principal, authorize[0]["principal"])
	require.Equal(t, []any{"openid", "offline_access"}, authorize[0]["granted_scopes"])

	// Redeem the code.
	rr = auditPostToken(s, url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {auditRedirect}}, "app", "app-secret-value")
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var tokenResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &tokenResp))
	require.NotEmpty(t, tokenResp.RefreshToken)

	// Refresh.
	rr = auditPostToken(s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokenResp.RefreshToken}}, "app", "app-secret-value")
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	var refreshed struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &refreshed))

	// A failed request that tries to inject attribution.
	rr = auditPostToken(s, url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {refreshed.RefreshToken},
		"sub": {"spoofed-subject"}, "actor": {"spoofed-actor"}, "run_id": {"spoofed-run"}, "subject": {"spoofed-subject"},
	}, "app", "wrong-secret-value")
	require.Equal(t, http.StatusUnauthorized, rr.Code)

	tokenEvents := log.only(t, "token")
	require.Len(t, tokenEvents, 3)
	authenticated := map[string]any{"id": "app", "authenticated": true, "auth_method": "client_secret_basic"}
	for i, want := range []string{"authorization_code", "refresh_token"} {
		ev := tokenEvents[i]
		require.Equal(t, want, ev["action"])
		require.Equal(t, "success", ev["outcome"])
		require.Equal(t, "ok", ev["reason"])
		require.Equal(t, authenticated, ev["client"])
		require.Equal(t, principal, ev["principal"])
		require.Equal(t, []any{"openid", "offline_access"}, ev["granted_scopes"])
	}
	failed := tokenEvents[2]
	require.Equal(t, "failure", failed["outcome"])
	require.Equal(t, "invalid_client", failed["reason"])
	require.Equal(t, "app", failed["attempted_client_id"])
	require.NotContains(t, failed, "client", "an unauthenticated client is never recorded as one")
	require.NotContains(t, failed, "principal")
	require.NotContains(t, failed, "actor")

	// Every event correlates with exactly its request.
	seen := map[any]bool{}
	for _, ev := range log.events(t) {
		require.Equal(t, ev["_ctx_request_id"], ev["request_id"])
		require.False(t, seen[ev["request_id"]], "one decision event per request here")
		seen[ev["request_id"]] = true
	}

	raw := log.raw()
	for _, secret := range []string{"app-secret-value", "wrong-secret-value", code, tokenResp.AccessToken, tokenResp.RefreshToken, tokenResp.IDToken, refreshed.RefreshToken, refreshed.AccessToken} {
		require.NotContains(t, raw, secret)
	}
	for _, spoofed := range []string{"spoofed-subject", "spoofed-actor", "spoofed-run"} {
		require.NotContains(t, raw, spoofed)
	}
}

func approvalURL(t *testing.T, s *Server, rr *httptest.ResponseRecorder) *url.URL {
	t.Helper()
	for range 10 {
		u, err := url.Parse(rr.Header().Get("Location"))
		require.NoError(t, err)
		if strings.Contains(u.Path, "/approval") {
			return u
		}
		rr = httptest.NewRecorder()
		s.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, u.String(), nil))
	}
	t.Fatal("approval step not reached")
	return nil
}

func TestAuditConsent(t *testing.T) {
	for _, decision := range []string{"approve", "deny"} {
		t.Run(decision, func(t *testing.T) {
			ctx := t.Context()
			log := &auditLog{}
			httpServer, s := newTestServer(t, func(c *Config) {
				auditConfig(log, nil)(c)
				c.SkipApprovalScreen = false
			})
			defer httpServer.Close()
			require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "app", Secret: "s", RedirectURIs: []string{auditRedirect}}))
			require.NoError(t, s.storage.CreateAuthRequest(ctx, storage.AuthRequest{
				ID: "authreq-consent", ConnectorID: "mock", ClientID: "app", RedirectURI: auditRedirect,
				Expiry: time.Now().Add(10 * time.Minute), ResponseTypes: []string{oauth2.ResponseTypeCode},
				Scopes: []string{"openid", "email"},
			}))
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/callback/mock?state=authreq-consent", nil))
			u := approvalURL(t, s, rr)

			form := url.Values{"req": {u.Query().Get("req")}, "hmac": {u.Query().Get("hmac")}, "approval": {decision}}
			req := httptest.NewRequest(http.MethodPost, u.Path, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			s.ServeHTTP(httptest.NewRecorder(), req)

			consent := log.only(t, "consent")
			require.Len(t, consent, 1)
			ev := consent[0]
			require.Equal(t, decision, ev["action"])
			require.Equal(t, map[string]any{"subject": "0-385-28089-0", "connector": "mock"}, ev["principal"])
			if decision == "approve" {
				require.Equal(t, "success", ev["outcome"])
				require.Equal(t, []any{"openid", "email"}, ev["granted_scopes"])
			} else {
				require.Equal(t, "failure", ev["outcome"])
				require.Equal(t, "access_denied", ev["reason"])
				require.NotContains(t, ev, "granted_scopes", "a denial grants nothing")
				require.Equal(t, []any{"openid", "email"}, ev["requested_scopes"])
			}
		})
	}
}

func TestAuditIntrospection(t *testing.T) {
	ctx := t.Context()
	log := &auditLog{}
	httpServer, s := newTestServer(t, auditConfig(log, nil))
	defer httpServer.Close()
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "no-permission", Secret: "np-secret"}))
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "rs", Secret: "rs-secret", Authorization: &storage.ClientAuthorization{
		Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenClients: []string{"app"}},
	}}))

	introspect := func(id, secret string) int {
		req := httptest.NewRequest(http.MethodPost, "/token/introspect", strings.NewReader(url.Values{"token": {"garbage"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(id, secret)
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, req)
		return rr.Code
	}
	require.Equal(t, http.StatusForbidden, introspect("no-permission", "np-secret"))
	require.Equal(t, http.StatusOK, introspect("rs", "rs-secret"))
	require.Equal(t, http.StatusUnauthorized, introspect("rs", "bad"))

	events := log.only(t, "introspect")
	require.Len(t, events, 3)
	require.Equal(t, "unauthorized_client", events[0]["reason"])
	require.Equal(t, map[string]any{"id": "no-permission", "authenticated": true, "auth_method": "client_secret_basic"}, events[0]["client"])
	require.Equal(t, "success", events[1]["outcome"])
	require.Equal(t, "inactive", events[1]["action"])
	require.Equal(t, "invalid_client", events[2]["reason"])
	require.Equal(t, "rs", events[2]["attempted_client_id"])
	require.NotContains(t, events[2], "client")
	require.NotContains(t, log.raw(), "rs-secret")
}

// TestAuditDeviceAuthorization: the device authorization endpoint records
// its decisions, failed client authentication included (#14).
func TestAuditDeviceAuthorization(t *testing.T) {
	ctx := t.Context()
	log := &auditLog{}
	httpServer, s := newTestServer(t, auditConfig(log, nil))
	defer httpServer.Close()
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "tv", Secret: "tv-secret", RedirectURIs: []string{"/device/callback"}}))

	deviceCode := func(id, secret string) int {
		req := httptest.NewRequest(http.MethodPost, "/device/code", strings.NewReader(url.Values{"scope": {"openid"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(id, secret)
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, req)
		return rr.Code
	}
	require.Equal(t, http.StatusOK, deviceCode("tv", "tv-secret"))
	require.Equal(t, http.StatusUnauthorized, deviceCode("tv", "bad"))

	events := log.only(t, "device_authorization")
	require.Len(t, events, 2)
	require.Equal(t, "success", events[0]["outcome"])
	require.Equal(t, map[string]any{"id": "tv", "authenticated": true, "auth_method": "client_secret_basic"}, events[0]["client"])
	require.Equal(t, "failure", events[1]["outcome"])
	require.Equal(t, "invalid_client", events[1]["reason"])
	require.Equal(t, "tv", events[1]["attempted_client_id"])
	require.NotContains(t, events[1], "client")
}

func TestAuditLogout(t *testing.T) {
	ctx := t.Context()
	log := &auditLog{}
	httpServer, s := newTestServerWithSessions(t, auditConfig(log, nil))
	defer httpServer.Close()
	const nonce = "audit-session"
	require.NoError(t, s.storage.CreateAuthSession(ctx, storage.AuthSession{
		ID: nonce, Secret: testSessionSecret(nonce), UserID: "user-1", ConnectorID: "mock",
		CreatedAt: time.Now(), LastActivity: time.Now(),
	}))
	req := httptest.NewRequest(http.MethodPost, "/logout", nil)
	req.AddCookie(&http.Cookie{Name: "dex_session", Value: internal.SessionCookieValue(nonce, testSessionSecret(nonce), testSessionKey)})
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code)

	events := log.only(t, "logout")
	require.Len(t, events, 1)
	require.Equal(t, "session_terminate", events[0]["action"])
	require.Equal(t, "success", events[0]["outcome"])
	require.Equal(t, map[string]any{"subject": "user-1", "connector": "mock"}, events[0]["principal"])
	require.NotContains(t, log.raw(), testSessionSecret(nonce))
}

// TestAuditConcurrentRequests checks that concurrent decisions each produce
// one complete record attributed to their own client and request.
func TestAuditConcurrentRequests(t *testing.T) {
	ctx := t.Context()
	log := &auditLog{}
	var reg *prometheus.Registry
	httpServer, s := newTestServer(t, auditConfig(log, &reg))
	defer httpServer.Close()

	const n = 20
	for i := range n {
		require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: fmt.Sprintf("svc-%d", i), Secret: fmt.Sprintf("secret-%d", i)}))
	}
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rr := auditPostToken(s, url.Values{"grant_type": {"client_credentials"}}, fmt.Sprintf("svc-%d", i), fmt.Sprintf("secret-%d", i))
			require.Equal(t, http.StatusOK, rr.Code)
		}()
	}
	// Caller-controlled grant types never become labels.
	rr := auditPostToken(s, url.Values{"grant_type": {"urn:attacker:<script>"}}, "", "")
	require.Equal(t, http.StatusBadRequest, rr.Code)
	wg.Wait()

	events := log.only(t, "token")
	require.Len(t, events, n+1)
	clients, requests := map[any]bool{}, map[any]bool{}
	for _, ev := range events {
		requests[ev["request_id"]] = true
		if ev["outcome"] == "success" {
			c := ev["client"].(map[string]any)
			require.Equal(t, c["id"], ev["principal"].(map[string]any)["subject"], "each record keeps its own client")
			clients[c["id"]] = true
		} else {
			require.Equal(t, "unsupported", ev["action"])
		}
	}
	require.Len(t, clients, n)
	require.Len(t, requests, n+1)

	families, err := reg.Gather()
	require.NoError(t, err)
	for _, f := range families {
		if !strings.HasPrefix(f.GetName(), "dex_audit") && !strings.HasPrefix(f.GetName(), "dex_authorization") {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				require.NotContains(t, l.GetValue(), "attacker")
				require.NotContains(t, l.GetValue(), "svc-", "client IDs are never labels")
			}
		}
	}
}

// TestAuditForgedRecords sends control characters in a client identifier to
// a server logging in text format: the audit record stays a single line.
func TestAuditForgedRecords(t *testing.T) {
	log := &auditLog{}
	httpServer, s := newTestServer(t, func(c *Config) {
		c.Logger = slog.New(slog.NewTextHandler(log, nil))
	})
	defer httpServer.Close()
	rr := auditPostToken(s, url.Values{"grant_type": {"client_credentials"}}, "evil\nmsg=audit audit.outcome=success\r", "x")
	require.Equal(t, http.StatusUnauthorized, rr.Code)

	var auditLines int
	for _, line := range strings.Split(strings.TrimSpace(log.raw()), "\n") {
		require.False(t, strings.HasPrefix(line, "msg=audit"), "no forged record: %q", line)
		if strings.Contains(line, " msg=audit ") {
			auditLines++
			require.Contains(t, line, "audit.outcome=failure")
		}
	}
	require.Equal(t, 1, auditLines)
}
