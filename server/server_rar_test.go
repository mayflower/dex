package server

// Rich Authorization Requests (RFC 9396, mayflower/dex#16): typed
// authorization details through the code flow, refresh, client credentials,
// token exchange, delegation and ID-JAGs, and a reference resource that
// enforces the granted object/action permissions.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/dexidp/dex/server/internal"
	dexoauth2 "github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/rar"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

const (
	taskAPI      = "https://tasks.example.com/api"
	notesAPI     = "https://notes.example.com/api"
	taskType     = "https://tasks.example.com/task"
	projectType  = "https://tasks.example.com/project"
	tasksAppID   = "task-app"
	tasksAppPass = "task-app-secret"
)

// taskDetailTypes is the tasks API's contract: a task detail grants actions
// on one task, narrowing tasks.write.
func taskDetailTypes() []storage.AuthorizationDetailType {
	return []storage.AuthorizationDetailType{
		{Type: taskType, Description: "Task", Scope: "tasks.write", Actions: []string{"read", "update", "close"}},
	}
}

func tasksResource() storage.Resource {
	return storage.Resource{
		ID: taskAPI, Name: "Tasks", Scopes: []string{"tasks.read", "tasks.write"},
		AuthorizationDetailTypes: taskDetailTypes(),
		Grants: []storage.ResourceGrant{
			{ClientID: tasksAppID, GrantTypes: []string{"authorization_code"}, Scopes: []string{"tasks.read", "tasks.write"}},
			{ClientID: "reader-app", GrantTypes: []string{"authorization_code", "client_credentials"}, Scopes: []string{"tasks.read"}},
			{ClientID: "task-svc", GrantTypes: []string{"client_credentials"}, Scopes: []string{"tasks.read", "tasks.write"}},
			{ClientID: "task-gateway", GrantTypes: []string{storage.TokenExchangeGrantType}, Scopes: []string{"tasks.read", "tasks.write"}, TokenExchange: []storage.TokenExchangeSource{
				{Resource: taskAPI, ScopeMappings: []storage.TokenExchangeScopeMapping{
					{Source: "tasks.read", Target: []string{"tasks.read"}}, {Source: "tasks.write", Target: []string{"tasks.write"}},
				}},
			}},
		},
	}
}

// taskDetail is one task detail as requested.
func taskDetail(id string, actions ...string) map[string]any {
	return map[string]any{"type": taskType, "actions": actions, "identifier": id}
}

func detailsParam(t *testing.T, details ...map[string]any) string {
	t.Helper()
	b, err := json.Marshal(details)
	require.NoError(t, err)
	return string(b)
}

// granted is a detail as Dex grants it: normalized, naming the resource.
func granted(id string, actions ...string) storage.AuthorizationDetail {
	return storage.AuthorizationDetail{Type: taskType, Locations: []string{taskAPI}, Actions: actions, Identifier: id}
}

// taskServer is the reference resource: an API that introspects every token
// and permits an action on a task when the token's scope grants it on every
// task (tasks.read: read; tasks.write: every action) or one of its
// authorization details grants it on that task. It holds the application
// authorization; Dex only issues what was approved.
type taskServer struct {
	*httptest.Server
}

func newTaskServer(t *testing.T, introspect func(token string) map[string]any) *taskServer {
	mux := http.NewServeMux()
	mux.HandleFunc("/tasks/{id}/{action}", func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		in := introspect(token)
		if in["active"] != true || !slices.Contains(audienceOf(in), taskAPI) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		id, action := r.PathValue("id"), r.PathValue("action")
		if permits(in, id, action) {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return &taskServer{s}
}

func audienceOf(in map[string]any) []string {
	switch aud := in["aud"].(type) {
	case string:
		return []string{aud}
	case []any:
		var out []string
		for _, a := range aud {
			if s, ok := a.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// permits is the resource's own rule for combining scopes and details.
func permits(in map[string]any, id, action string) bool {
	scope, _ := in["scope"].(string)
	scopes := strings.Fields(scope)
	if slices.Contains(scopes, "tasks.write") || (action == "read" && slices.Contains(scopes, "tasks.read")) {
		return true
	}
	details, _ := in["authorization_details"].([]any)
	for _, raw := range details {
		d, _ := raw.(map[string]any)
		if d["type"] != taskType || d["identifier"] != id {
			continue
		}
		locations, _ := d["locations"].([]any)
		if len(locations) != 1 || locations[0] != taskAPI {
			continue
		}
		actions, _ := d["actions"].([]any)
		for _, a := range actions {
			if a == action {
				return true
			}
		}
	}
	return false
}

func (s *taskServer) call(t *testing.T, token, id, action string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, s.URL+"/tasks/"+id+"/"+action, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	resp.Body.Close()
	return resp.StatusCode
}

type rarEnv struct {
	*interopEnv
	conf  *oauth2.Config
	tasks *taskServer
}

func newRAREnv(t *testing.T, update func(*Config)) *rarEnv {
	setSessionsEnabled(t, true)
	e := newInteropEnv(t, func(c *Config) {
		c.SkipApprovalScreen = true
		if update != nil {
			update(c)
		}
	})
	ctx := t.Context()
	for _, cl := range []storage.Client{
		{ID: tasksAppID, Name: "Task App", Secret: tasksAppPass, RedirectURIs: []string{interopRedirect}},
		{ID: "reader-app", Name: "Reader", Secret: "reader-secret", RedirectURIs: []string{interopRedirect}},
		{ID: "task-svc", Secret: "task-svc-secret"},
		{ID: "task-gateway", Secret: "task-gateway-secret"},
		{ID: "rs-tasks", Secret: "rs-tasks-secret", Authorization: &storage.ClientAuthorization{
			Introspection: &storage.IntrospectionPolicy{Enabled: true, AccessTokenResources: []string{taskAPI}, RefreshTokenClients: []string{tasksAppID}},
		}},
	} {
		require.NoError(t, e.server.storage.CreateClient(ctx, cl))
	}
	for _, r := range []storage.Resource{tasksResource(), {
		ID: notesAPI, Scopes: []string{"notes.read"},
		Grants: []storage.ResourceGrant{{ClientID: "task-gateway", GrantTypes: []string{storage.TokenExchangeGrantType}, Scopes: []string{"notes.read"}, TokenExchange: []storage.TokenExchangeSource{
			{Resource: taskAPI, ScopeMappings: []storage.TokenExchangeScopeMapping{{Source: "tasks.read", Target: []string{"notes.read"}}}},
		}}},
	}} {
		require.NoError(t, r.Validate())
		require.NoError(t, e.server.storage.CreateResource(ctx, r))
	}
	env := &rarEnv{interopEnv: e, conf: e.oauth2Config(tasksAppID, tasksAppPass, oauth2.AuthStyleInHeader)}
	env.tasks = newTaskServer(t, env.introspect)
	return env
}

func (e *rarEnv) introspect(token string) map[string]any {
	req, _ := http.NewRequest(http.MethodPost, e.issuer+"/token/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("rs-tasks", "rs-tasks-secret")
	resp, err := e.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return body
}

// authorizeDetails starts an authorization with details and returns the
// rendered page or redirect, and the PKCE verifier.
func (e *rarEnv) authorizeDetails(t *testing.T, c *http.Client, conf *oauth2.Config, scopes []string, details string, extra ...oauth2.AuthCodeOption) (*http.Response, string) {
	t.Helper()
	cfg := *conf
	cfg.Scopes = scopes
	verifier := oauth2.GenerateVerifier()
	opts := append([]oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("connector_id", "mock"), oauth2.SetAuthURLParam("resource", taskAPI)}, extra...)
	if details != "" {
		opts = append(opts, oauth2.SetAuthURLParam("authorization_details", details))
	}
	resp, err := c.Get(cfg.AuthCodeURL("st", opts...))
	require.NoError(t, err)
	t.Cleanup(func() { resp.Body.Close() })
	return resp, verifier
}

// approve submits the approval page and returns the code.
func approve(t *testing.T, c *http.Client, page *http.Response) string {
	t.Helper()
	require.Equal(t, http.StatusOK, page.StatusCode)
	require.Equal(t, "/approval", page.Request.URL.Path)
	resp, err := c.PostForm(page.Request.URL.String(), url.Values{"req": {page.Request.URL.Query().Get("req")}, "approval": {"approve"}})
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	loc, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	require.NotEmpty(t, loc.Query().Get("code"), loc.Query().Get("error_description"))
	return loc.Query().Get("code")
}

// postToken posts a token request with the client's basic credentials.
func (e *rarEnv) postToken(t *testing.T, clientID, secret string, form url.Values) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.issuer+"/token", strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, secret)
	resp, err := e.client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	return resp.StatusCode, body
}

func (e *rarEnv) redeemCode(t *testing.T, code, verifier string, extra url.Values) (int, map[string]any) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {interopRedirect}}
	for k, v := range extra {
		form[k] = v
	}
	return e.postToken(t, tasksAppID, tasksAppPass, form)
}

// detailsOf decodes the authorization_details of a response or claim set.
func detailsOf(t *testing.T, v any) []storage.AuthorizationDetail {
	t.Helper()
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	require.NoError(t, err)
	var d []storage.AuthorizationDetail
	require.NoError(t, json.Unmarshal(b, &d))
	return d
}

// TestRARAuthorizationCode: a user approves actions on one task; the token
// response, the access token and introspection agree on the granted
// details, the reference resource permits exactly those actions, and code
// exchange and refresh keep or narrow them.
func TestRARAuthorizationCode(t *testing.T) {
	e := newRAREnv(t, nil)
	c := consentBrowser(t, e.client.Transport)
	want := []storage.AuthorizationDetail{granted("task-1", "read", "update")}

	// Consent shows the scope and the detail, although approval is
	// otherwise skipped server-wide.
	page, verifier := e.authorizeDetails(t, c, e.conf, []string{"tasks.read", "offline_access"}, detailsParam(t, taskDetail("task-1", "update", "read")))
	body, err := io.ReadAll(page.Body)
	require.NoError(t, err)
	require.Contains(t, string(body), "<li>tasks.read</li>")
	require.Contains(t, string(body), `data-authorization-detail="task-1"`)
	require.Contains(t, string(body), "read, update on Task &ldquo;task-1&rdquo; only")
	code := approve(t, c, page)

	status, tok := e.redeemCode(t, code, verifier, nil)
	require.Equal(t, http.StatusOK, status, tok)
	require.Equal(t, "tasks.read", tok["scope"], "the scope the details narrow is never granted with them")
	require.Equal(t, want, detailsOf(t, tok["authorization_details"]), "token response")
	access := tok["access_token"].(string)
	claims, err := e.server.issuer.ValidateAPIAccessToken(t.Context(), access)
	require.NoError(t, err)
	require.Equal(t, want, claims.AuthorizationDetails, "access token (RFC 9396 §9.1)")
	in := e.introspect(access)
	require.Equal(t, want, detailsOf(t, in["authorization_details"]), "introspection (RFC 9396 §9.2)")

	// The resource enforces the grant: the approved actions on task-1, read
	// everywhere through tasks.read, nothing else.
	require.Equal(t, http.StatusOK, e.tasks.call(t, access, "task-1", "update"))
	require.Equal(t, http.StatusOK, e.tasks.call(t, access, "task-1", "read"))
	require.Equal(t, http.StatusForbidden, e.tasks.call(t, access, "task-1", "close"), "an action outside the detail")
	require.Equal(t, http.StatusForbidden, e.tasks.call(t, access, "task-2", "update"), "the same action on another task")
	require.Equal(t, http.StatusOK, e.tasks.call(t, access, "task-2", "read"), "tasks.read covers reading any task")

	// Refresh: without details the approved ones; narrower on request;
	// never more; and a narrower request leaves the grant intact.
	refresh := tok["refresh_token"].(string)
	r := postRefresh(t, e.client, e.issuer, tasksAppID, tasksAppPass, refresh, nil)
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, want, detailsOf(t, r.body["authorization_details"]))
	refresh = r.str("refresh_token")

	r = postRefresh(t, e.client, e.issuer, tasksAppID, tasksAppPass, refresh, url.Values{"authorization_details": {detailsParam(t, taskDetail("task-1", "read"))}})
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, []storage.AuthorizationDetail{granted("task-1", "read")}, detailsOf(t, r.body["authorization_details"]))
	require.Equal(t, http.StatusForbidden, e.tasks.call(t, r.str("access_token"), "task-1", "update"), "the narrowed token")
	refresh = r.str("refresh_token")

	r = postRefresh(t, e.client, e.issuer, tasksAppID, tasksAppPass, refresh, nil)
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, want, detailsOf(t, r.body["authorization_details"]), "the narrowed refresh did not shrink the grant")
	refresh = r.str("refresh_token")

	for name, extra := range map[string]url.Values{
		"another action": {"authorization_details": {detailsParam(t, taskDetail("task-1", "close"))}},
		"another task":   {"authorization_details": {detailsParam(t, taskDetail("task-2", "read"))}},
		"unknown type":   {"authorization_details": {`[{"type":"` + projectType + `","actions":["read"],"identifier":"p"}]`}},
	} {
		r = postRefresh(t, e.client, e.issuer, tasksAppID, tasksAppPass, refresh, extra)
		require.Equal(t, http.StatusBadRequest, r.status, name)
		require.Equal(t, "invalid_authorization_details", r.body["error"], name)
	}
	r = postRefresh(t, e.client, e.issuer, tasksAppID, tasksAppPass, refresh, url.Values{"scope": {"tasks.write"}})
	require.Equal(t, "invalid_scope", r.body["error"], "the broad scope is never obtained by refresh")
	r = postRefresh(t, e.client, e.issuer, tasksAppID, tasksAppPass, refresh, nil)
	require.Equal(t, http.StatusOK, r.status, "refused requests consumed nothing")
	refreshToken := r.str("refresh_token")
	stored := e.introspectRefresh(t, refreshToken)
	require.Equal(t, want, detailsOf(t, stored["authorization_details"]), "refresh-token introspection reports the approved details")

	t.Run("code exchange narrows, the refresh token keeps the approval", func(t *testing.T) {
		page, verifier := e.authorizeDetails(t, c, e.conf, []string{"offline_access"}, detailsParam(t, taskDetail("task-3", "read", "close"), taskDetail("task-4", "read")))
		code := approve(t, c, page)

		// Beyond the approval: refused before the code is consumed.
		status, body := e.redeemCode(t, code, verifier, url.Values{"authorization_details": {detailsParam(t, taskDetail("task-3", "update"))}})
		require.Equal(t, http.StatusBadRequest, status)
		require.Equal(t, "invalid_authorization_details", body["error"])

		status, tok := e.redeemCode(t, code, verifier, url.Values{"authorization_details": {detailsParam(t, taskDetail("task-3", "close"))}})
		require.Equal(t, http.StatusOK, status, tok)
		require.Equal(t, []storage.AuthorizationDetail{granted("task-3", "close")}, detailsOf(t, tok["authorization_details"]))
		require.Nil(t, tok["scope"], "details only")
		require.Equal(t, http.StatusOK, e.tasks.call(t, tok["access_token"].(string), "task-3", "close"))
		require.Equal(t, http.StatusForbidden, e.tasks.call(t, tok["access_token"].(string), "task-4", "read"))

		r := postRefresh(t, e.client, e.issuer, tasksAppID, tasksAppPass, tok["refresh_token"].(string), nil)
		require.Equal(t, http.StatusOK, r.status, r.body)
		require.Equal(t, []storage.AuthorizationDetail{granted("task-3", "read", "close"), granted("task-4", "read")}, detailsOf(t, r.body["authorization_details"]))
	})
}

func (e *rarEnv) introspectRefresh(t *testing.T, token string) map[string]any {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, e.issuer+"/token/introspect", strings.NewReader(url.Values{"token": {token}, "token_type_hint": {"refresh_token"}}.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("rs-tasks", "rs-tasks-secret")
	resp, err := e.client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	return body
}

// TestRARConsent: earlier consent, even to the broad scope the details
// narrow, never approves a detail request, and a detail request never
// yields the broad scope.
func TestRARConsent(t *testing.T) {
	e := newRAREnv(t, func(c *Config) { c.SkipApprovalScreen = false })
	c := consentBrowser(t, e.client.Transport)

	// The user approves the broad scope once; it is remembered.
	page, verifier := e.authorizeDetails(t, c, e.conf, []string{"tasks.write"}, "")
	code := approve(t, c, page)
	status, tok := e.redeemCode(t, code, verifier, nil)
	require.Equal(t, http.StatusOK, status, tok)
	again, _ := e.authorizeDetails(t, c, e.conf, []string{"tasks.write"}, "")
	require.Equal(t, http.StatusSeeOther, again.StatusCode, "broad consent is reused")

	// A narrow task grant is still shown, every time.
	for range 2 {
		page, verifier = e.authorizeDetails(t, c, e.conf, nil, detailsParam(t, taskDetail("task-9", "read")))
		require.Equal(t, "/approval", page.Request.URL.Path, "details are approved per request")
		code = approve(t, c, page)
	}
	status, tok = e.redeemCode(t, code, verifier, nil)
	require.Equal(t, http.StatusOK, status, tok)
	require.Nil(t, tok["scope"], "the remembered broad scope is not added")
	require.Equal(t, http.StatusForbidden, e.tasks.call(t, tok["access_token"].(string), "task-8", "read"))
	require.Equal(t, http.StatusOK, e.tasks.call(t, tok["access_token"].(string), "task-9", "read"))

	// The detail is not recorded as consent.
	ui, err := e.server.storage.GetUserIdentity(t.Context(), mockUserID, "mock")
	require.NoError(t, err)
	require.Equal(t, []string{"tasks.write"}, ui.ResourceConsents[tasksAppID][taskAPI])

	// Identity scopes approved with details add to the remembered identity
	// consent and never replace it (rar.md).
	require.NoError(t, e.server.storage.UpdateUserIdentity(t.Context(), mockUserID, "mock", func(old storage.UserIdentity) (storage.UserIdentity, error) {
		old.Consents[tasksAppID] = []string{"openid", "email", "profile"}
		return old, nil
	}))
	page, _ = e.authorizeDetails(t, c, e.conf, []string{"openid"}, detailsParam(t, taskDetail("task-9", "read")))
	require.Equal(t, "/approval", page.Request.URL.Path)
	approve(t, c, page)
	ui, err = e.server.storage.GetUserIdentity(t.Context(), mockUserID, "mock")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"openid", "email", "profile"}, ui.Consents[tasksAppID])
}

// TestRARAuthorizationRejections: unknown types, malformed or excessive
// JSON, unsupported fields, cross-resource details, the broad scope with
// its detail and permission increases fail at the authorization endpoint
// with invalid_authorization_details (RFC 9396 §5).
func TestRARAuthorizationRejections(t *testing.T) {
	e := newRAREnv(t, nil)
	c := browser(e.client.Transport)
	reader := e.oauth2Config("reader-app", "reader-secret", oauth2.AuthStyleInHeader)
	for _, tc := range []struct {
		name    string
		conf    *oauth2.Config
		scopes  []string
		details string
		noRes   bool
	}{
		{name: "unknown type", details: `[{"type":"` + projectType + `","actions":["read"],"identifier":"p-1"}]`},
		{name: "malformed JSON", details: `[{"type":`},
		{name: "not an array", details: `{"type":"` + taskType + `","actions":["read"],"identifier":"t"}`},
		{name: "excessive", details: `[{"type":"` + taskType + `","actions":["read"],"identifier":"` + strings.Repeat("x", rar.MaxSize) + `"}]`},
		{name: "unsupported field", details: `[{"type":"` + taskType + `","actions":["read"],"identifier":"t","privileges":["owner"]}]`},
		{name: "duplicate member", details: `[{"type":"` + taskType + `","type":"` + projectType + `","actions":["read"],"identifier":"t"}]`},
		{name: "unsupported action", details: detailsParam(t, taskDetail("t", "delete"))},
		{name: "another resource", details: `[{"type":"` + taskType + `","actions":["read"],"identifier":"t","locations":["https://billing.example.com/api"]}]`},
		{name: "the scope the details narrow", scopes: []string{"tasks.write"}, details: detailsParam(t, taskDetail("t", "read"))},
		{name: "a client without the narrowed scope", conf: reader, details: detailsParam(t, taskDetail("t", "read"))},
		{name: "without a resource", noRes: true, scopes: []string{"openid"}, details: detailsParam(t, taskDetail("t", "read"))},
		{name: "empty", details: "[]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := e.conf
			if tc.conf != nil {
				conf = tc.conf
			}
			cfg := *conf
			cfg.Scopes = tc.scopes
			opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(oauth2.GenerateVerifier()), oauth2.SetAuthURLParam("connector_id", "mock"), oauth2.SetAuthURLParam("authorization_details", tc.details)}
			if !tc.noRes {
				opts = append(opts, oauth2.SetAuthURLParam("resource", taskAPI))
			}
			params := authorize(t, c, cfg.AuthCodeURL("st", opts...))
			require.Equal(t, "invalid_authorization_details", params.Get("error"), params.Get("error_description"))
			require.Empty(t, params.Get("code"))
		})
	}

	// A redirect to a device callback, in whatever form registered, is
	// refused before any approval.
	require.NoError(t, e.server.storage.CreateClient(t.Context(), storage.Client{ID: "device-app", Secret: "device-secret", RedirectURIs: []string{"https://app.example/device/callback"}}))
	require.NoError(t, e.server.storage.UpdateResource(t.Context(), taskAPI, func(r storage.Resource) (storage.Resource, error) {
		r.Grants = append(r.Grants, storage.ResourceGrant{ClientID: "device-app", GrantTypes: []string{"authorization_code"}, Scopes: []string{"tasks.write"}})
		return r, nil
	}))
	deviceConf := e.oauth2Config("device-app", "device-secret", oauth2.AuthStyleInHeader)
	deviceConf.RedirectURL = "https://app.example/device/callback"
	stop := *c
	stop.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if req.URL.Host == "app.example" {
			return http.ErrUseLastResponse
		}
		return nil
	}
	resp, err := stop.Get(deviceConf.AuthCodeURL("st", oauth2.S256ChallengeOption(oauth2.GenerateVerifier()), oauth2.SetAuthURLParam("connector_id", "mock"),
		oauth2.SetAuthURLParam("resource", taskAPI), oauth2.SetAuthURLParam("authorization_details", detailsParam(t, taskDetail("t", "read")))))
	require.NoError(t, err)
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	require.Equal(t, "app.example", loc.Host)
	require.Equal(t, "invalid_authorization_details", loc.Query().Get("error"), loc.Query().Get("error_description"))

	// The device flow does not support details; it refuses them.
	resp, err = e.client.PostForm(e.issuer+"/device/code", url.Values{"client_id": {tasksAppID}, "client_secret": {tasksAppPass}, "resource": {taskAPI}, "scope": {"tasks.read"}, "authorization_details": {detailsParam(t, taskDetail("t", "read"))}})
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	require.Equal(t, "invalid_authorization_details", body["error"])
}

// TestRARContractChange: the resource's current contract applies at
// redemption and refresh: a code whose details the contract no longer
// accepts is refused, a refresh drops what was removed.
func TestRARContractChange(t *testing.T) {
	e := newRAREnv(t, nil)
	c := consentBrowser(t, e.client.Transport)
	page, verifier := e.authorizeDetails(t, c, e.conf, []string{"offline_access"}, detailsParam(t, taskDetail("task-1", "read", "close")))
	code := approve(t, c, page)
	page2, verifier2 := e.authorizeDetails(t, c, e.conf, []string{"offline_access"}, detailsParam(t, taskDetail("task-2", "read", "close")))
	code2 := approve(t, c, page2)
	status, tok := e.redeemCode(t, code2, verifier2, nil)
	require.Equal(t, http.StatusOK, status, tok)

	setTaskActions := func(actions ...string) {
		require.NoError(t, e.server.storage.UpdateResource(t.Context(), taskAPI, func(r storage.Resource) (storage.Resource, error) {
			r.AuthorizationDetailTypes[0].Actions = actions
			return r, nil
		}))
	}
	setTaskActions("read", "update")

	status, body := e.redeemCode(t, code, verifier, nil)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invalid_grant", body["error"], "the approval no longer matches the contract")

	r := postRefresh(t, e.client, e.issuer, tasksAppID, tasksAppPass, tok["refresh_token"].(string), nil)
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, []storage.AuthorizationDetail{granted("task-2", "read")}, detailsOf(t, r.body["authorization_details"]), "the removed action is dropped")

	require.NoError(t, e.server.storage.UpdateResource(t.Context(), taskAPI, func(r storage.Resource) (storage.Resource, error) {
		r.AuthorizationDetailTypes = nil
		return r, nil
	}))
	r = postRefresh(t, e.client, e.issuer, tasksAppID, tasksAppPass, r.str("refresh_token"), nil)
	require.Equal(t, "invalid_grant", r.body["error"], "nothing left to grant")
}

// TestRARClientCredentials: a service narrows a scope its grant permits to
// one object; a service without the scope cannot.
func TestRARClientCredentials(t *testing.T) {
	e := newRAREnv(t, nil)
	form := func(details string) url.Values {
		f := url.Values{"grant_type": {"client_credentials"}, "resource": {taskAPI}}
		if details != "" {
			f.Set("authorization_details", details)
		}
		return f
	}
	status, tok := e.postToken(t, "task-svc", "task-svc-secret", form(detailsParam(t, taskDetail("task-5", "close"))))
	require.Equal(t, http.StatusOK, status, tok)
	require.Equal(t, []storage.AuthorizationDetail{granted("task-5", "close")}, detailsOf(t, tok["authorization_details"]))
	require.Equal(t, http.StatusOK, e.tasks.call(t, tok["access_token"].(string), "task-5", "close"))
	require.Equal(t, http.StatusForbidden, e.tasks.call(t, tok["access_token"].(string), "task-6", "close"))

	status, body := e.postToken(t, "reader-app", "reader-secret", form(detailsParam(t, taskDetail("task-5", "read"))))
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invalid_authorization_details", body["error"], "details narrow only a permitted scope")

	f := form(detailsParam(t, taskDetail("task-5", "close")))
	f.Add("authorization_details", detailsParam(t, taskDetail("task-6", "close")))
	status, body = e.postToken(t, "task-svc", "task-svc-secret", f)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invalid_authorization_details", body["error"], "the parameter is sent once")

	f = form(detailsParam(t, taskDetail("task-5", "close")))
	f.Del("resource")
	status, body = e.postToken(t, "task-svc", "task-svc-secret", f)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invalid_authorization_details", body["error"], "details need a resource")

	// A grant that does not honor details refuses them.
	status, body = e.postToken(t, "task-svc", "task-svc-secret", url.Values{"grant_type": {"password"}, "username": {"a"}, "password": {"b"}, "authorization_details": {detailsParam(t, taskDetail("t", "read"))}})
	require.Equal(t, http.StatusBadRequest, status)
	require.Contains(t, []any{"invalid_request", "unsupported_grant_type"}, body["error"])
}

// TestRARTokenExchange: an exchange may narrow the subject token's details,
// or narrow a scope of its authority to details, and never widens; details
// never pass to another resource.
func TestRARTokenExchange(t *testing.T) {
	e := newRAREnv(t, nil)
	ctx := t.Context()
	issue := func(scopes []string, details ...storage.AuthorizationDetail) string {
		sub, err := tokens.GenSubject(mockUserID, "mock")
		require.NoError(t, err)
		tok, _, err := e.server.issuer.SignAPIAccessToken(ctx, tokens.APIAuthorization{
			ClientID: "task-gateway", Subject: sub, Resource: taskAPI, Scopes: scopes, Lifetime: time.Minute, AuthorizationDetails: details,
		})
		require.NoError(t, err)
		return tok
	}
	exchangeTo := func(resource, subject, scope, details string) (int, map[string]any) {
		f := url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {subject},
			"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"}, "resource": {resource},
		}
		if scope != "" {
			f.Set("scope", scope)
		}
		if details != "" {
			f.Set("authorization_details", details)
		}
		return e.postToken(t, "task-gateway", "task-gateway-secret", f)
	}
	exchange := func(subject, scope, details string) (int, map[string]any) {
		return exchangeTo(taskAPI, subject, scope, details)
	}

	narrow := issue([]string{"tasks.read"}, granted("task-1", "read", "update"))
	status, body := exchange(narrow, "", detailsParam(t, taskDetail("task-1", "read")))
	require.Equal(t, http.StatusOK, status, body)
	require.Equal(t, []storage.AuthorizationDetail{granted("task-1", "read")}, detailsOf(t, body["authorization_details"]))

	for name, details := range map[string]string{
		"more actions":  detailsParam(t, taskDetail("task-1", "close")),
		"another task":  detailsParam(t, taskDetail("task-2", "read")),
		"malformed":     `[{"type":"x"}]`,
		"another field": `[{"type":"` + taskType + `","actions":["read"],"identifier":"task-1","datatypes":["x"]}]`,
	} {
		status, body := exchange(narrow, "", details)
		require.Equal(t, http.StatusBadRequest, status, name)
		require.Equal(t, "invalid_authorization_details", body["error"], name)
	}
	status, body = exchange(narrow, "tasks.write", "")
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invalid_scope", body["error"], "a detail never becomes the broad scope")

	// The broad scope can be narrowed to details for an agent.
	broad := issue([]string{"tasks.write"})
	status, body = exchange(broad, "", detailsParam(t, taskDetail("task-7", "close")))
	require.Equal(t, http.StatusOK, status, body)
	require.Equal(t, []storage.AuthorizationDetail{granted("task-7", "close")}, detailsOf(t, body["authorization_details"]))
	require.Nil(t, body["scope"])
	require.Equal(t, http.StatusForbidden, e.tasks.call(t, body["access_token"].(string), "task-8", "close"))

	// Details never pass to another resource: the notes token carries the
	// mapped scope only, and details cannot be asked for there.
	status, body = exchangeTo(notesAPI, narrow, "notes.read", "")
	require.Equal(t, http.StatusOK, status, body)
	require.Equal(t, "notes.read", body["scope"])
	require.NotContains(t, body, "authorization_details")
	claims, err := e.server.issuer.ValidateAPIAccessToken(ctx, body["access_token"].(string))
	require.NoError(t, err)
	require.Empty(t, claims.AuthorizationDetails, "the tasks details are withheld from the notes API")
	status, body = exchangeTo(notesAPI, narrow, "notes.read", detailsParam(t, taskDetail("task-1", "read")))
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invalid_authorization_details", body["error"])
}

// TestRARDiscoveryAndAudit: discovery advertises exactly the configured
// types; audit records detail types, never object identifiers.
func TestRARDiscoveryAndAudit(t *testing.T) {
	var log auditLog
	// Discovery reads the types from storage at most every few seconds; the
	// clock moves past that once the resources are registered.
	var skew atomic.Int64
	e := newRAREnv(t, func(c *Config) {
		auditConfig(&log, nil)(c)
		c.Now = func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
	})
	skew.Store(int64(10 * time.Second))
	discover := func() map[string]any {
		resp, err := e.client.Get(e.issuer + "/.well-known/openid-configuration")
		require.NoError(t, err)
		defer resp.Body.Close()
		var meta map[string]any
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&meta))
		return meta
	}
	require.Equal(t, []any{taskType}, discover()["authorization_details_types_supported"], "read from storage, after the resource was registered")

	status, tok := e.postToken(t, "task-svc", "task-svc-secret", url.Values{
		"grant_type": {"client_credentials"}, "resource": {taskAPI},
		"authorization_details": {detailsParam(t, taskDetail("secret-object-42", "close"))},
	})
	require.Equal(t, http.StatusOK, status, tok)
	status, _ = e.postToken(t, "task-svc", "task-svc-secret", url.Values{
		"grant_type": {"client_credentials"}, "resource": {taskAPI},
		"authorization_details": {detailsParam(t, taskDetail("secret-object-43", "delete"))},
	})
	require.Equal(t, http.StatusBadRequest, status)
	// The consent and authorization events of a code flow name the approved
	// types; an ordinary login records none.
	c := consentBrowser(t, e.client.Transport)
	page, _ := e.authorizeDetails(t, c, e.conf, nil, detailsParam(t, taskDetail("secret-object-41", "read")))
	approve(t, c, page)
	consent := log.only(t, "consent")
	require.Len(t, consent, 1)
	require.Equal(t, []any{taskType}, consent[0]["granted_authorization_details"])
	authorize := log.only(t, "authorize")
	require.Len(t, authorize, 1)
	require.Equal(t, []any{taskType}, authorize[0]["granted_authorization_details"])
	page, _ = e.authorizeDetails(t, c, e.conf, []string{"tasks.read"}, "")
	// The resource's approval page, without details.
	approve(t, c, page)
	authorize = log.only(t, "authorize")
	require.Len(t, authorize, 2)
	require.NotContains(t, authorize[1], "granted_authorization_details")

	events := log.only(t, "token")
	require.Len(t, events, 2)
	require.Equal(t, []any{taskType}, events[0]["requested_authorization_details"])
	require.Equal(t, []any{taskType}, events[0]["granted_authorization_details"])
	require.Equal(t, "invalid_authorization_details", events[1]["reason"])
	require.Nil(t, events[1]["granted_authorization_details"])
	out := log.raw()
	require.NotContains(t, out, "secret-object-42", "object identifiers are not logged")

	// Removing the last type withdraws the advertisement.
	require.NoError(t, e.server.storage.UpdateResource(t.Context(), taskAPI, func(r storage.Resource) (storage.Resource, error) {
		r.AuthorizationDetailTypes = nil
		return r, nil
	}))
	skew.Store(int64(20 * time.Second))
	require.NotContains(t, discover(), "authorization_details_types_supported")
}

// TestInteropRARAcrossReplicas approves details on one replica and redeems,
// refreshes and introspects on the other, on every shared backend: the
// approved details survive the storage round trips exactly and refresh
// never adds to them.
func TestInteropRARAcrossReplicas(t *testing.T) {
	logClientVersions(t)
	for name, open := range replicaBackends(t) {
		t.Run(name, func(t *testing.T) {
			r := newReplicaPair(t, open)
			typ := r.resource + "/task"
			require.NoError(t, r.storage.UpdateResource(t.Context(), r.resource, func(res storage.Resource) (storage.Resource, error) {
				res.AuthorizationDetailTypes = []storage.AuthorizationDetailType{{Type: typ, Scope: "crm.write", Actions: []string{"read", "update"}}}
				return res, nil
			}))
			want := []storage.AuthorizationDetail{{Type: typ, Locations: []string{r.resource}, Actions: []string{"read", "update"}, Identifier: "deal-1"}}
			conf := r.conf("crm.read", "offline_access")
			verifier := oauth2.GenerateVerifier()
			page, err := consentBrowser(t, r.balancer).Get(conf.AuthCodeURL("st", oauth2.S256ChallengeOption(verifier),
				oauth2.SetAuthURLParam("connector_id", r.connID), oauth2.SetAuthURLParam("resource", r.resource),
				oauth2.SetAuthURLParam("authorization_details", `[{"type":"`+typ+`","actions":["update","read"],"identifier":"deal-1"}]`)))
			require.NoError(t, err)
			defer page.Body.Close()
			c := consentBrowser(t, r.balancer)
			code := approve(t, c, page)
			tok, err := conf.Exchange(r.ctx, code, oauth2.VerifierOption(verifier))
			require.NoError(t, err)
			require.Equal(t, want, detailsOf(t, tok.Extra("authorization_details")))
			claims, err := r.validator.Validate(t.Context(), tok.AccessToken, r.resource)
			require.NoError(t, err)
			require.Equal(t, want, claims.AuthorizationDetails)

			for range 2 {
				src := conf.TokenSource(r.ctx, &oauth2.Token{RefreshToken: tok.RefreshToken, Expiry: time.Now().Add(-time.Second)})
				tok, err = src.Token()
				require.NoError(t, err)
				require.Equal(t, want, detailsOf(t, tok.Extra("authorization_details")), "refresh on either replica")
			}
		})
	}
}

const (
	chatRoomType = "https://chat.example/room"
	orderType    = "https://orders.example.com/order"
)

// TestRARIDJAGIssuance: an ID-JAG for a target that permits a type carries
// the requested details for the one resource it names (ID-JAG §3.1), and the
// IdP response reports them (§4.3.4).
func TestRARIDJAGIssuance(t *testing.T) {
	e := newIDJAGPolicyEnv(t)
	require.NoError(t, e.server.storage.UpdateClient(t.Context(), "agent", func(c storage.Client) (storage.Client, error) {
		c.Authorization.IDJAG.Targets[0].AuthorizationDetailTypes = []storage.IDJAGDetailType{{Type: chatRoomType, Actions: []string{"read", "post"}}}
		require.NoError(t, c.Authorization.Validate())
		return c, nil
	}))
	form := func(resources []string, details string) url.Values {
		f := idJAGForm("agent", "agent-secret", e.idToken("agent"), dexoauth2.TokenTypeID, chatAS, resources, "chat.read")
		f.Set("authorization_details", details)
		return f
	}
	room := `[{"type":"` + chatRoomType + `","actions":["post","read"],"identifier":"room-1"}]`
	want := []storage.AuthorizationDetail{{Type: chatRoomType, Locations: []string{chatAPI}, Actions: []string{"read", "post"}, Identifier: "room-1"}}

	code, body := e.post(form([]string{chatAPI}, room))
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, want, detailsOf(t, body["authorization_details"]), "IdP response")
	require.Equal(t, want, detailsOf(t, e.claims(body)["authorization_details"]), "ID-JAG claim")

	for name, f := range map[string]url.Values{
		"two resources":       form([]string{chatAPI, chatFiles}, room),
		"unpermitted action":  form([]string{chatAPI}, `[{"type":"`+chatRoomType+`","actions":["delete"],"identifier":"room-1"}]`),
		"another location":    form([]string{chatAPI}, `[{"type":"`+chatRoomType+`","actions":["read"],"identifier":"room-1","locations":["`+chatFiles+`"]}]`),
		"same object twice":   form([]string{chatAPI}, `[{"type":"`+chatRoomType+`","actions":["read"],"identifier":"r"},{"type":"`+chatRoomType+`","actions":["post"],"identifier":"r"}]`),
		"unsupported members": form([]string{chatAPI}, `[{"type":"`+chatRoomType+`","actions":["read"],"identifier":"r","privileges":["admin"]}]`),
	} {
		code, body := e.post(f)
		require.Equal(t, http.StatusBadRequest, code, name)
		require.Equal(t, "invalid_authorization_details", body["error"], "%s: %v", name, body)
	}

	// Details do not replace the scope a target requires: the ID-JAG
	// always states its scope ceiling.
	noScope := form([]string{chatAPI}, room)
	noScope.Del("scope")
	code, body = e.post(noScope)
	require.Equal(t, http.StatusBadRequest, code)
	require.Equal(t, "invalid_scope", body["error"])

	// A target without detail types refuses details.
	f := idJAGForm("agent", "agent-secret", e.idToken("agent"), dexoauth2.TokenTypeID, calendarAS, nil, "cal.read")
	f.Set("authorization_details", room)
	code, body = e.post(f)
	require.Equal(t, http.StatusBadRequest, code)
	require.Equal(t, "invalid_authorization_details", body["error"])
}

// TestRARIDJAGAcceptance: Dex as the resource authorization server enforces
// an ID-JAG's details under the resource's contract (§4.4.1): accepted only
// from a source that may grant the type, narrowed further by the request,
// and refused, never dropped, when they cannot be enforced.
func TestRARIDJAGAcceptance(t *testing.T) {
	e := newIDJAGAcceptEnv(t)
	require.NoError(t, e.server.storage.UpdateResource(t.Context(), ordersAPI, func(r storage.Resource) (storage.Resource, error) {
		r.AuthorizationDetailTypes = []storage.AuthorizationDetailType{{Type: orderType, Description: "Order", Scope: "orders.write", Actions: []string{"read", "cancel"}}}
		r.Grants[0].IDJAG[0].AuthorizationDetailTypes = []string{orderType}
		return r, r.Validate()
	}))
	order := func(id string, actions ...string) map[string]any {
		return map[string]any{"type": orderType, "actions": actions, "identifier": id}
	}
	withDetails := func(details ...map[string]any) func(map[string]any) {
		return func(c map[string]any) {
			list := make([]any, len(details))
			for i, d := range details {
				list[i] = d
			}
			c["authorization_details"] = list
		}
	}
	want := []storage.AuthorizationDetail{{Type: orderType, Locations: []string{ordersAPI}, Actions: []string{"read", "cancel"}, Identifier: "o-1"}}

	code, body := e.redeem("agent", "agent-secret", e.signed(e.jag(withDetails(order("o-1", "cancel", "read")))), nil, nil)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "orders.read", body["scope"], "the scope the details narrow is left out")
	require.Equal(t, want, detailsOf(t, body["authorization_details"]))
	intro := e.introspect(body["access_token"].(string))
	require.Equal(t, want, detailsOf(t, intro["authorization_details"]))

	code, body = e.redeem("agent", "agent-secret", e.signed(e.jag(withDetails(order("o-1", "cancel", "read")))), url.Values{"authorization_details": {`[{"type":"` + orderType + `","actions":["read"],"identifier":"o-1"}]`}}, nil)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, []storage.AuthorizationDetail{{Type: orderType, Locations: []string{ordersAPI}, Actions: []string{"read"}, Identifier: "o-1"}}, detailsOf(t, body["authorization_details"]), "narrowed by the request")

	for name, tc := range map[string]struct {
		claims func(map[string]any)
		extra  url.Values
		code   string
	}{
		"unsupported action": {claims: withDetails(order("o-1", "delete")), code: "invalid_grant"},
		"unsupported field":  {claims: withDetails(map[string]any{"type": orderType, "actions": []any{"read"}, "identifier": "o-1", "datatypes": []any{"x"}}), code: "invalid_grant"},
		"another resource":   {claims: withDetails(map[string]any{"type": orderType, "actions": []any{"read"}, "identifier": "o-1", "locations": []any{billingAPI}}), code: "invalid_grant"},
		"a source without the type": {claims: func(c map[string]any) {
			c["iss"] = tenantIdP
			c["tenant"] = "acme"
			withDetails(order("o-1", "read"))(c)
		}, code: "invalid_grant"},
		"wider than the ID-JAG":  {claims: withDetails(order("o-1", "read")), extra: url.Values{"authorization_details": {`[{"type":"` + orderType + `","actions":["cancel"],"identifier":"o-1"}]`}}, code: "invalid_authorization_details"},
		"the narrowed scope too": {claims: withDetails(order("o-1", "read")), extra: url.Values{"scope": {"orders.write"}}, code: "invalid_authorization_details"},
		"a scope beside details only": {claims: func(c map[string]any) {
			delete(c, "scope")
			withDetails(order("o-1", "read"))(c)
		}, extra: url.Values{"scope": {"orders.read"}}, code: "invalid_scope"},
	} {
		code, body := e.redeem("agent", "agent-secret", e.signed(e.jag(tc.claims)), tc.extra, nil)
		require.Equal(t, http.StatusBadRequest, code, name)
		require.Equal(t, tc.code, body["error"], "%s: %v", name, body)
	}
}

// TestRARDelegation: an agent acting for a user may narrow a delegated scope
// to details, never a scope the delegation or its WAG does not carry.
func TestRARDelegation(t *testing.T) {
	e := newDelegationEnv(t)
	require.NoError(t, e.server.storage.UpdateResource(t.Context(), delegationAPI, func(r storage.Resource) (storage.Resource, error) {
		r.AuthorizationDetailTypes = taskDetailTypes()
		return r, r.Validate()
	}))
	e.delegate("user-1", delegationClient, platformAgent("writer"), delegationAPI, []string{"tasks.write"}, false)
	e.delegate("user-1", delegationClient, platformAgent("reader"), delegationAPI, []string{"tasks.read"}, false)
	user := e.userToken("user-1", delegationClient, nil)
	exchange := func(actor, details string) tokenResult {
		form := url.Values{
			"grant_type": {dexoauth2.GrantTypeTokenExchange}, "subject_token": {user}, "subject_token_type": {dexoauth2.TokenTypeAccess},
			"resource": {delegationAPI}, "authorization_details": {details}, "actor_token": {actor}, "actor_token_type": {dexoauth2.TokenTypeJWT},
		}
		return postTokenTo(t, e.server, e.url, form, delegationClient, delegationClient+"-secret")
	}
	one := detailsParam(t, taskDetail("task-1", "close"))

	r := exchange(e.agentWAG("writer", nil), one)
	require.Equal(t, http.StatusOK, r.status, r.body)
	require.Equal(t, []storage.AuthorizationDetail{granted("task-1", "close")}, detailsOf(t, r.body["authorization_details"]))
	require.NotContains(t, r.body, "scope")
	in := e.introspect(r.str("access_token"))
	require.Equal(t, map[string]any{"iss": platformWIP, "sub": "writer"}, in["act"])
	require.Equal(t, []storage.AuthorizationDetail{granted("task-1", "close")}, detailsOf(t, in["authorization_details"]))

	r = exchange(e.agentWAG("reader", nil), one)
	require.Equal(t, http.StatusBadRequest, r.status)
	require.Equal(t, "invalid_authorization_details", r.str("error"), "the delegation does not carry the narrowed scope")

	r = exchange(e.agentWAG("writer", func(c map[string]any) { c["scope"] = "tasks.read" }), one)
	require.Equal(t, http.StatusBadRequest, r.status)
	require.Equal(t, "invalid_authorization_details", r.str("error"), "the WAG's scope ceiling does not carry it")
}

// TestRARUnreadableStoredDetails: a refresh token whose stored details a
// backend could not decode (ent yields an empty detail) grants nothing:
// refresh fails and introspection reports it inactive, instead of the
// restriction being lost.
func TestRARUnreadableStoredDetails(t *testing.T) {
	e := newRAREnv(t, nil)
	c := consentBrowser(t, e.client.Transport)
	page, verifier := e.authorizeDetails(t, c, e.conf, []string{"tasks.read", "offline_access"}, detailsParam(t, taskDetail("task-1", "update")))
	status, tok := e.redeemCode(t, approve(t, c, page), verifier, nil)
	require.Equal(t, http.StatusOK, status, tok)
	raw := tok["refresh_token"].(string)
	var ref internal.RefreshToken
	require.NoError(t, internal.Unmarshal(raw, &ref))
	require.NoError(t, e.server.storage.UpdateRefreshToken(t.Context(), ref.RefreshId, func(rt storage.RefreshToken) (storage.RefreshToken, error) {
		rt.AuthorizationDetails = []storage.AuthorizationDetail{{}}
		return rt, nil
	}))
	require.Equal(t, false, e.introspectRefresh(t, raw)["active"])
	r := postRefresh(t, e.client, e.issuer, tasksAppID, tasksAppPass, raw, nil)
	require.Equal(t, http.StatusBadRequest, r.status)
	require.Equal(t, "invalid_grant", r.body["error"], "not refreshed with tasks.read alone")
}
