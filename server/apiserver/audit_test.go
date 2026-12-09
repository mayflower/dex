package apiserver

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/dexidp/dex/api/v2"
	"github.com/dexidp/dex/server/audit"
	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/storage/memory"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) events(t *testing.T) []map[string]any {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(b.buf.String()), "\n") {
		var rec map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &rec))
		if rec["msg"] == "audit" {
			out = append(out, rec["audit"].(map[string]any))
		}
	}
	return out
}

// TestAuditInterceptor runs the real API handlers behind the interceptor over
// a gRPC connection and checks the admin events of changes and revocations.
func TestAuditInterceptor(t *testing.T) {
	logs := &lockedBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	s := memory.New(logger)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	serv := grpc.NewServer(grpc.ChainUnaryInterceptor(AuditInterceptor(audit.New(logger, nil, "sha256:test"))))
	api.RegisterDexServer(serv, NewAPI(s, logger, "test", nil, nil, nil))
	go serv.Serve(l)
	defer serv.Stop()
	conn, err := grpc.NewClient(l.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer conn.Close()
	client := api.NewDexClient(conn)
	ctx := t.Context()

	newClient := &api.CreateClientReq{Client: &api.Client{Id: "app", Secret: "admin-created-secret", RedirectUris: []string{"https://app.example/cb"}}}
	_, err = client.CreateClient(ctx, newClient)
	require.NoError(t, err)
	_, err = client.CreateClient(ctx, newClient)
	require.NoError(t, err)
	_, err = client.ListClients(ctx, &api.ListClientReq{})
	require.NoError(t, err)
	_, err = client.DeleteClient(ctx, &api.DeleteClientReq{Id: "missing"})
	require.NoError(t, err)
	_, err = client.UpdateClient(ctx, &api.UpdateClientReq{Id: "app", Authorization: &api.ClientAuthorization{
		Introspection: &api.IntrospectionPolicy{AccessTokenClients: []string{"x"}},
	}})
	require.Error(t, err, "an invalid policy is rejected")
	subject, err := internal.Marshal(&internal.IDTokenSubject{UserId: "user", ConnId: "mock"})
	require.NoError(t, err)
	_, err = client.RevokeRefresh(ctx, &api.RevokeRefreshReq{UserId: subject, ClientId: "app"})
	require.NoError(t, err)
	_, err = client.UpdateAuthorizationControl(ctx, &api.UpdateAuthorizationControlReq{
		Target: &api.AuthorizationTarget{Scope: "principal", ConnectorId: "mock", Subject: "user"}, Action: api.AuthorizationAction_AUTHORIZATION_ACTION_DISABLE,
	})
	require.NoError(t, err)
	_, err = client.UpdateAuthorizationControl(ctx, &api.UpdateAuthorizationControlReq{Target: &api.AuthorizationTarget{Scope: "principal"}, Action: api.AuthorizationAction_AUTHORIZATION_ACTION_DISABLE})
	require.Error(t, err)
	_, err = client.ListAuthorizationControls(ctx, &api.ListAuthorizationControlsReq{})
	require.NoError(t, err)

	events := logs.events(t)
	type summary struct{ action, outcome, reason string }
	got := make([]summary, 0, len(events))
	for _, ev := range events {
		require.Equal(t, "admin", ev["operation"])
		require.NotEmpty(t, ev["request_id"])
		require.NotContains(t, ev, "actor", "no verified mTLS peer, so no actor")
		got = append(got, summary{ev["action"].(string), ev["outcome"].(string), ev["reason"].(string)})
	}
	require.Equal(t, []summary{
		{"CreateClient", "success", "ok"},
		{"CreateClient", "failure", "already_exists"},
		{"DeleteClient", "failure", "not_found"},
		{"UpdateClient", "failure", "invalid_argument"},
		{"RevokeRefresh", "failure", "not_found"},
		{"UpdateAuthorizationControl", "success", "ok"},
		{"UpdateAuthorizationControl", "failure", "invalid_argument"},
	}, got, "read-only calls are not recorded")

	logs.mu.Lock()
	defer logs.mu.Unlock()
	require.NotContains(t, logs.buf.String(), "admin-created-secret")
}

func TestSnake(t *testing.T) {
	require.Equal(t, "not_found", snake("NotFound"))
	require.Equal(t, "invalid_argument", snake("InvalidArgument"))
	require.Equal(t, "unknown", snake("Unknown"))
}
