package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/reqctx"
)

func decode(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &rec))
		out = append(out, rec["audit"].(map[string]any))
	}
	return out
}

func TestEmit(t *testing.T) {
	var buf bytes.Buffer
	reg := prometheus.NewRegistry()
	e := New(slog.New(slog.NewJSONHandler(&buf, nil)), reg, "sha256:abc")
	ctx := reqctx.WithRequestID(context.Background())

	e.Emit(ctx, Event{
		Operation: OpToken, Action: "client_credentials", Outcome: Success, Reason: ReasonOK,
		Client:          &Client{ID: "svc", Authenticated: true, Method: "client_secret_basic"},
		Principal:       &Principal{Subject: "svc", Connector: ""},
		RequestedScopes: []string{"openid", "extra"},
		GrantedScopes:   []string{"openid"},
		Started:         time.Now().Add(-time.Millisecond),
	})
	events := decode(t, &buf)
	require.Len(t, events, 1)
	ev := events[0]
	require.Equal(t, reqctx.RequestID(ctx), ev["request_id"])
	require.NotEmpty(t, ev["event_id"])
	require.Equal(t, "token", ev["operation"])
	require.Equal(t, "client_credentials", ev["action"])
	require.Equal(t, "success", ev["outcome"])
	require.Equal(t, "sha256:abc", ev["policy_revision"])
	require.Equal(t, map[string]any{"id": "svc", "authenticated": true, "auth_method": "client_secret_basic"}, ev["client"])
	require.Equal(t, []any{"openid", "extra"}, ev["requested_scopes"])
	require.Equal(t, []any{"openid"}, ev["granted_scopes"])
	require.NotContains(t, ev, "actor", "absent identities are omitted")
	require.NotContains(t, ev, "attempted_client_id")

	require.Equal(t, 1.0, testutil.ToFloat64(e.events.WithLabelValues("token", "client_credentials", "success", "ok")))
	n, err := testutil.GatherAndCount(reg, "dex_authorization_decision_duration_seconds")
	require.NoError(t, err)
	require.Equal(t, 1, n)
}

func TestEmitWithoutRequestIDGeneratesOne(t *testing.T) {
	var buf bytes.Buffer
	e := New(slog.New(slog.NewJSONHandler(&buf, nil)), nil, "")
	e.Emit(context.Background(), Event{Operation: OpAdmin, Outcome: Success, Reason: ReasonOK})
	e.Emit(context.Background(), Event{Operation: OpAdmin, Outcome: Success, Reason: ReasonOK})
	events := decode(t, &buf)
	require.Len(t, events, 2)
	require.NotEmpty(t, events[0]["request_id"])
	require.NotEqual(t, events[0]["request_id"], events[1]["request_id"])
	require.NotContains(t, events[0], "policy_revision")
}

func TestClean(t *testing.T) {
	require.Equal(t, "plain", Clean("plain"))
	forged := "x\naudit msg=forged\r  \x1b[31m"
	got := Clean(forged)
	require.NotContains(t, got, "\n")
	require.NotContains(t, got, "\r")
	require.NotContains(t, got, " ")
	require.NotContains(t, got, "\x1b")
	long := Clean(strings.Repeat("ä", 400))
	require.LessOrEqual(t, len(long), maxValueLength+len("…"))
	require.True(t, strings.HasSuffix(long, "…"))
	require.NotContains(t, long, "�", "truncation keeps runes intact")
}

func TestBoundedListsAndLabels(t *testing.T) {
	var buf bytes.Buffer
	e := New(slog.New(slog.NewJSONHandler(&buf, nil)), nil, "")
	scopes := make([]string, 100)
	for i := range scopes {
		scopes[i] = "s"
	}
	e.Emit(context.Background(), Event{Operation: OpToken, Action: "caller controlled value!", Outcome: Failure, Reason: strings.Repeat("r", 100), RequestedScopes: scopes})
	ev := decode(t, &buf)[0]
	require.Len(t, ev["requested_scopes"], maxListLength+1)
	require.Equal(t, "other", ev["action"], "non-token values collapse to a fixed label")
	require.Equal(t, "other", ev["reason"])
	require.Equal(t, 1.0, testutil.ToFloat64(e.events.WithLabelValues("token", "other", "failure", "other")))
}

type failingHandler struct{ slog.Handler }

func (failingHandler) Handle(context.Context, slog.Record) error { return errors.New("disk full") }

func TestSinkFailures(t *testing.T) {
	e := New(slog.New(failingHandler{slog.NewJSONHandler(&bytes.Buffer{}, nil)}), nil, "")
	e.Emit(context.Background(), Event{Operation: OpLogin, Outcome: Success, Reason: ReasonOK})
	require.Equal(t, 1.0, testutil.ToFloat64(e.dropped.WithLabelValues("sink_error")))
	require.Equal(t, 1.0, testutil.ToFloat64(e.events.WithLabelValues("login", "", "success", "ok")), "the decision is still counted")

	quiet := New(slog.New(slog.NewJSONHandler(&bytes.Buffer{}, &slog.HandlerOptions{Level: slog.LevelWarn})), nil, "")
	quiet.Emit(context.Background(), Event{Operation: OpLogin, Outcome: Success, Reason: ReasonOK})
	require.Equal(t, 1.0, testutil.ToFloat64(quiet.dropped.WithLabelValues("level_disabled")))
}

func TestNilEmitterAndRecorder(t *testing.T) {
	var e *Emitter
	e.Emit(context.Background(), Event{Operation: OpLogin})

	RecordIssuance(context.Background(), Principal{Subject: "s"}, nil) // no event attached: no-op
	ev := &Event{}
	ctx := WithEvent(context.Background(), ev)
	granted := []string{"openid"}
	RecordIssuance(ctx, Principal{Subject: "user", Connector: "ldap"}, granted)
	granted[0] = "mutated"
	require.Equal(t, &Principal{Subject: "user", Connector: "ldap"}, ev.Principal)
	require.Equal(t, []string{"openid"}, ev.GrantedScopes)
}
