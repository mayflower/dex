package main

// The agent-identity examples (examples/agent-identity, mayflower/dex#15)
// run as an operator runs them: the dex binary is built and started with
// each example configuration, and the flows of the examples' README are
// driven over HTTP and gRPC. Only the ports are moved, so parallel runs do
// not collide.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/dexidp/dex/api/v2"
)

const (
	exampleTasksAPI  = "https://tasks.example.com/api"
	exampleCallback  = "http://127.0.0.1:5555/callback"
	exampleTokenType = "urn:ietf:params:oauth:token-type:"
	exampleTaskType  = "https://tasks.example.com/task"
)

// buildDex builds the dex binary into a directory removed after the test.
func buildDex(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "dex")
	out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput()
	require.NoError(t, err, "go build: %s", out)
	return bin
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	return l.Addr().String()
}

// syncBuffer collects a process's output.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// exampleAddr matches the loopback addresses of the example configurations.
var exampleAddr = regexp.MustCompile(`127\.0\.0\.1:[0-9]+`)

// startExample starts dex with an example configuration whose loopback
// addresses are replaced as given, and waits until it serves discovery for
// its issuer. It returns a stop function, or an error if the process exits
// or another server answers (a port taken since freePort released it).
func startExample(t *testing.T, bin, name string, addrs map[string]string) (func(), error) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "agent-identity", name))
	require.NoError(t, err)
	cfg := exampleAddr.ReplaceAllStringFunc(string(raw), func(addr string) string {
		if to, ok := addrs[addr]; ok {
			return to
		}
		return addr
	})
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, []byte(cfg), 0o600))
	var issuer string
	for _, line := range strings.Split(cfg, "\n") {
		if v, ok := strings.CutPrefix(line, "issuer: "); ok {
			issuer = strings.TrimSpace(v)
		}
	}

	logs := &syncBuffer{}
	cmd := exec.Command(bin, "serve", path)
	if strings.Contains(cfg, "\nsessions:") {
		// Sessions (and MFA) are behind a feature flag.
		cmd.Env = append(os.Environ(), "DEX_SESSIONS_ENABLED=true")
	}
	cmd.Stdout, cmd.Stderr = logs, logs
	cmd.SysProcAttr = exampleProcAttr()
	require.NoError(t, cmd.Start())
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			_ = cmd.Process.Kill()
			<-exited
		})
	}
	t.Cleanup(func() {
		stop()
		if t.Failed() {
			t.Logf("%s:\n%s", name, logs)
		}
	})

	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-exited:
			return stop, fmt.Errorf("%s exited:\n%s", name, logs)
		case <-time.After(100 * time.Millisecond):
		}
		resp, err := http.Get(issuer + "/.well-known/openid-configuration")
		if err != nil {
			continue
		}
		var meta struct {
			Issuer string `json:"issuer"`
		}
		decodeErr := json.NewDecoder(resp.Body).Decode(&meta)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK && decodeErr == nil && meta.Issuer == issuer {
			return stop, nil
		}
	}
	stop()
	return stop, fmt.Errorf("%s did not serve discovery for %s:\n%s", name, issuer, logs)
}

// startExamples starts the example configurations on fresh ports for the
// given addresses, retrying with other ports if one was taken meanwhile.
// before runs first with the chosen addresses (for servers of the test).
func startExamples(t *testing.T, bin string, files []string, addrs []string, before func(map[string]string) error) map[string]string {
	t.Helper()
	for attempt := range 3 {
		chosen := map[string]string{}
		for _, a := range addrs {
			chosen[a] = freePort(t)
		}
		var stops []func()
		err := func() error {
			if before != nil {
				if err := before(chosen); err != nil {
					return err
				}
			}
			for _, f := range files {
				stop, err := startExample(t, bin, f, chosen)
				stops = append(stops, stop)
				if err != nil {
					return err
				}
			}
			return nil
		}()
		if err == nil {
			return chosen
		}
		t.Logf("attempt %d: %v", attempt+1, err)
		for _, stop := range stops {
			stop()
		}
	}
	t.Fatal("the examples did not start")
	return nil
}

// signIn runs the code flow with S256 PKCE through the mockCallback
// connector and returns the token response.
func signIn(t *testing.T, issuer, clientID, secret string, params url.Values) map[string]any {
	t.Helper()
	verifier := base64.RawURLEncoding.EncodeToString([]byte(uuid.NewString() + uuid.NewString()))
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"client_id": {clientID}, "response_type": {"code"}, "redirect_uri": {exampleCallback}, "state": {"st"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
		"connector_id": {"mock"},
	}
	for k, v := range params {
		q[k] = v
	}
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	c := &http.Client{Jar: jar, CheckRedirect: func(req *http.Request, _ []*http.Request) error {
		if strings.HasPrefix(req.URL.String(), exampleCallback) {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	resp, err := c.Get(issuer + "/auth?" + q.Encode())
	require.NoError(t, err)
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK && resp.Request.URL.Path == "/dex/approval" {
		// A request for an API resource is shown for approval despite
		// skipApprovalScreen (the examples remember no consent), and one
		// with authorization details always is; the user approves it.
		resp, err = c.PostForm(resp.Request.URL.String(), url.Values{"req": {resp.Request.URL.Query().Get("req")}, "approval": {"approve"}})
		require.NoError(t, err)
		resp.Body.Close()
	}
	require.Equal(t, http.StatusSeeOther, resp.StatusCode, "redirect to the callback")
	loc, err := url.Parse(resp.Header.Get("Location"))
	require.NoError(t, err)
	code := loc.Query().Get("code")
	require.NotEmpty(t, code, loc.String())
	status, body := postToken(t, issuer+"/token", clientID, secret, url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {exampleCallback},
	})
	require.Equal(t, http.StatusOK, status, body)
	return body
}

func postToken(t *testing.T, endpoint, clientID, secret string, form url.Values) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if clientID != "" {
		req.SetBasicAuth(clientID, secret)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	return resp.StatusCode, body
}

func introspect(t *testing.T, issuer, token string) map[string]any {
	t.Helper()
	status, body := postToken(t, issuer+"/token/introspect", "tasks-api", "tasks-api-secret", url.Values{"token": {token}})
	require.Equal(t, http.StatusOK, status, body)
	return body
}

func TestAgentIdentityExamples(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the dex binary")
	}
	bin := buildDex(t)

	t.Run("playground", func(t *testing.T) { testPlayground(t, bin) })

	t.Run("ID-JAG issuer and resource authorization server", func(t *testing.T) {
		addrs := startExamples(t, bin, []string{"idjag-issuer.yaml", "idjag-resource-as.yaml"}, []string{"127.0.0.1:5556", "127.0.0.1:5566"}, nil)
		idp, as := addrs["127.0.0.1:5556"], addrs["127.0.0.1:5566"]
		idpIssuer, asIssuer := "http://"+idp+"/dex", "http://"+as+"/dex"

		// 1. The agent signs the user in at the IdP.
		login := signIn(t, idpIssuer, "agent", "agent-secret", url.Values{"scope": {"openid email"}})
		idToken := login["id_token"].(string)

		// 2. It exchanges the ID token for an ID-JAG for the tasks AS.
		status, jag := postToken(t, idpIssuer+"/token", "agent", "agent-secret", url.Values{
			"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
			"requested_token_type": {exampleTokenType + "id-jag"},
			"subject_token":        {idToken}, "subject_token_type": {exampleTokenType + "id_token"},
			"audience": {asIssuer}, "resource": {exampleTasksAPI}, "scope": {"tasks.read"},
		})
		require.Equal(t, http.StatusOK, status, jag)
		require.Equal(t, exampleTokenType+"id-jag", jag["issued_token_type"])

		// 3. It redeems the ID-JAG at the tasks AS under its registration there.
		status, at := postToken(t, asIssuer+"/token", "agent-at-tasks", "agent-at-tasks-secret", url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {jag["access_token"].(string)},
		})
		require.Equal(t, http.StatusOK, status, at)
		require.Equal(t, "tasks.read", at["scope"])

		// 4. The tasks API introspects it.
		in := introspect(t, asIssuer, at["access_token"].(string))
		require.Equal(t, true, in["active"])
		require.Equal(t, exampleTasksAPI, in["aud"])
		require.Equal(t, "agent-at-tasks", in["client_id"])

		// 5. Authorization details: the agent asks the IdP for an ID-JAG that
		// lets it update one task; the IdP carries them in the ID-JAG, the
		// tasks AS enforces them, and the API sees them on introspection.
		task := []any{map[string]any{"type": exampleTaskType, "locations": []any{exampleTasksAPI}, "actions": []any{"read", "update"}, "identifier": "task-1"}}
		status, jag = postToken(t, idpIssuer+"/token", "agent", "agent-secret", url.Values{
			"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
			"requested_token_type": {exampleTokenType + "id-jag"},
			"subject_token":        {idToken}, "subject_token_type": {exampleTokenType + "id_token"},
			"audience": {asIssuer}, "resource": {exampleTasksAPI}, "scope": {"tasks.read"},
			"authorization_details": {`[{"type":"` + exampleTaskType + `","actions":["update","read"],"identifier":"task-1"}]`},
		})
		require.Equal(t, http.StatusOK, status, jag)
		require.Equal(t, task, jag["authorization_details"])
		status, at = postToken(t, asIssuer+"/token", "agent-at-tasks", "agent-at-tasks-secret", url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {jag["access_token"].(string)},
		})
		require.Equal(t, http.StatusOK, status, at)
		require.Equal(t, task, at["authorization_details"])
		require.Equal(t, "tasks.read", at["scope"], "the ID-JAG's scope and the detail, not tasks.write")
		in = introspect(t, asIssuer, at["access_token"].(string))
		require.Equal(t, task, in["authorization_details"])

		// An action the IdP does not permit is refused there.
		status, jag = postToken(t, idpIssuer+"/token", "agent", "agent-secret", url.Values{
			"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
			"requested_token_type": {exampleTokenType + "id-jag"},
			"subject_token":        {idToken}, "subject_token_type": {exampleTokenType + "id_token"},
			"audience": {asIssuer}, "resource": {exampleTasksAPI}, "scope": {"tasks.read"},
			"authorization_details": {`[{"type":"` + exampleTaskType + `","actions":["close"],"identifier":"task-1"}]`},
		})
		require.Equal(t, http.StatusBadRequest, status, jag)
		require.Equal(t, "invalid_authorization_details", jag["error"])
	})

	t.Run("workload agents and user delegation", func(t *testing.T) {
		var wipServer *exampleWorkloadPlatform
		addrs := startExamples(t, bin, []string{"agents.yaml"}, []string{"127.0.0.1:5576", "127.0.0.1:5577", "127.0.0.1:5590"}, func(a map[string]string) error {
			var err error
			wipServer, err = exampleWIP(t, a["127.0.0.1:5590"])
			return err
		})
		dex, grpcAddr, wip := addrs["127.0.0.1:5576"], addrs["127.0.0.1:5577"], addrs["127.0.0.1:5590"]
		issuer, wipIssuer := "http://"+dex+"/dex", "http://"+wip

		// The report agent redeems a WAG for itself, without an OAuth client.
		status, wt := postToken(t, issuer+"/token", "", "", url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
			"assertion":  {wipServer.wag(t, issuer, "report-agent", nil)}, "resource": {exampleTasksAPI},
		})
		require.Equal(t, http.StatusOK, status, wt)
		in := introspect(t, issuer, wt["access_token"].(string))
		require.Equal(t, true, in["active"])
		require.Equal(t, "tasks.read", in["scope"])

		// A user signs in to the assistant for API access.
		user := signIn(t, issuer, "assistant-app", "assistant-app-secret", url.Values{"scope": {"tasks.read"}, "resource": {exampleTasksAPI}})
		userToken := user["access_token"].(string)
		sub := introspect(t, issuer, userToken)["sub"].(string)

		// The user lets the assistant update one task, approving it on the
		// consent screen.
		narrow := signIn(t, issuer, "assistant-app", "assistant-app-secret", url.Values{
			"resource":              {exampleTasksAPI},
			"authorization_details": {`[{"type":"` + exampleTaskType + `","actions":["update"],"identifier":"task-7"}]`},
		})
		task := []any{map[string]any{"type": exampleTaskType, "locations": []any{exampleTasksAPI}, "actions": []any{"update"}, "identifier": "task-7"}}
		require.Equal(t, task, narrow["authorization_details"])
		require.Equal(t, task, introspect(t, issuer, narrow["access_token"].(string))["authorization_details"])

		// The user's consent is recorded as a delegation through the gRPC API.
		conn, err := grpc.NewClient(grpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
		require.NoError(t, err)
		defer conn.Close()
		created, err := api.NewDexClient(conn).CreateDelegation(t.Context(), &api.CreateDelegationReq{Delegation: &api.Delegation{
			ClientId: "assistant-app", Subject: sub,
			Actor:    &api.DelegationActor{Issuer: wipIssuer, Subject: "report-agent"},
			Resource: exampleTasksAPI, Scopes: []string{"tasks.read"}, Expiry: time.Now().Add(time.Hour).Unix(),
		}})
		require.NoError(t, err)
		require.NotEmpty(t, created.GetDelegation().GetId())

		// The assistant exchanges the user's token and the agent's WAG.
		status, dt := postToken(t, issuer+"/token", "assistant-app", "assistant-app-secret", url.Values{
			"grant_type":    {"urn:ietf:params:oauth:grant-type:token-exchange"},
			"subject_token": {userToken}, "subject_token_type": {exampleTokenType + "access_token"},
			"actor_token":      {wipServer.wag(t, issuer, "report-agent", map[string]any{"client_id": "assistant-app"})},
			"actor_token_type": {exampleTokenType + "jwt"},
			"resource":         {exampleTasksAPI}, "scope": {"tasks.read"},
		})
		require.Equal(t, http.StatusOK, status, dt)
		in = introspect(t, issuer, dt["access_token"].(string))
		require.Equal(t, true, in["active"])
		require.Equal(t, sub, in["sub"], "the user")
		require.Equal(t, "assistant-app", in["client_id"])
		act, _ := in["act"].(map[string]any)
		require.Equal(t, map[string]any{"iss": wipIssuer, "sub": "report-agent"}, act, "the agent")
	})
}

// exampleWorkloadPlatform is the Workload Identity Provider of agents.yaml.
type exampleWorkloadPlatform struct {
	key    *ecdsa.PrivateKey
	issuer string
}

func exampleWIP(t *testing.T, addr string) (*exampleWorkloadPlatform, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p := &exampleWorkloadPlatform{key: key, issuer: "http://" + addr}
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "wip-1", Algorithm: "ES256", Use: "sig"}}})
	require.NoError(t, err)
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	}), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })
	return p, nil
}

// wag signs a workload authorization grant for agent with Dex as audience.
func (p *exampleWorkloadPlatform) wag(t *testing.T, audience, agent string, extra map[string]any) string {
	now := time.Now()
	claims := map[string]any{"iss": p.issuer, "sub": agent, "aud": audience, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": uuid.NewString()}
	for k, v := range extra {
		claims[k] = v
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: p.key, KeyID: "wip-1"}},
		(&jose.SignerOptions{}).WithType("oauth-wag+jwt"))
	require.NoError(t, err)
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	jws, err := signer.Sign(payload)
	require.NoError(t, err)
	raw, err := jws.CompactSerialize()
	require.NoError(t, err)
	return raw
}
