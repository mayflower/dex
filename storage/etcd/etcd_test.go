package etcd

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/conformance"
)

func withTimeout(t time.Duration, f func()) {
	c := make(chan struct{})
	defer close(c)

	go func() {
		select {
		case <-c:
		case <-time.After(t):
			// Dump a stack trace of the program. Useful for debugging deadlocks.
			buf := make([]byte, 2<<20)
			fmt.Fprintf(os.Stderr, "%s\n", buf[:runtime.Stack(buf, true)])
			panic("test took too long")
		}
	}()

	f()
}

func cleanDB(c *conn) error {
	ctx := context.TODO()
	for _, prefix := range []string{
		clientPrefix,
		authCodePrefix,
		refreshTokenPrefix,
		authRequestPrefix,
		passwordPrefix,
		offlineSessionPrefix,
		connectorPrefix,
		deviceRequestPrefix,
		deviceTokenPrefix,
	} {
		_, err := c.db.Delete(ctx, prefix, clientv3.WithPrefix())
		if err != nil {
			return err
		}
	}
	return nil
}

func TestEtcd(t *testing.T) {
	testEtcdEnv := "DEX_ETCD_ENDPOINTS"
	endpointsStr := os.Getenv(testEtcdEnv)
	if endpointsStr == "" {
		t.Skipf("test environment variable %q not set, skipping", testEtcdEnv)
		return
	}
	endpoints := strings.Split(endpointsStr, ",")

	newStorage := func(t *testing.T) storage.Storage {
		s := &Etcd{
			Endpoints: endpoints,
		}
		logger := slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelDebug}))
		conn, err := s.open(logger)
		if err != nil {
			fmt.Fprintln(os.Stdout, err)
			t.Fatal(err)
		}

		if err := cleanDB(conn); err != nil {
			fmt.Fprintln(os.Stdout, err)
			t.Fatal(err)
		}
		return conn
	}

	withTimeout(time.Minute*1, func() {
		conformance.RunTests(t, newStorage)
	})

	withTimeout(time.Minute*1, func() {
		conformance.RunTransactionTests(t, newStorage)
	})

	// TODO(nabokihms): etcd uses compare-and-swap (txnUpdate) for UpdateRefreshToken,
	// but does not retry on CAS conflicts ("concurrent conflicting update happened").
	// Under high contention virtually all updates fail — only the first writer succeeds.
	// withTimeout(time.Minute*1, func() {
	// 	  conformance.RunConcurrencyTests(t, newStorage)
	// })
}

// TestEtcdReplayGCBacklog: garbage collection collects a backlog of expired
// replay entries larger than one page in one run, keeps live entries, and
// does not remove an entry written again after it was read.
func TestEtcdReplayGCBacklog(t *testing.T) {
	endpointsStr := os.Getenv("DEX_ETCD_ENDPOINTS")
	if endpointsStr == "" {
		t.Skip("test environment variable DEX_ETCD_ENDPOINTS not set, skipping")
	}
	logger := slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelInfo}))
	c, err := (&Etcd{Endpoints: strings.Split(endpointsStr, ",")}).open(logger)
	require.NoError(t, err)
	defer c.Close()
	ctx := t.Context()
	_, err = c.db.Delete(ctx, replayEntryPrefix, clientv3.WithPrefix())
	require.NoError(t, err)

	now := time.Now()
	const expired = 3*gcPageSize + 7
	for i := range expired {
		require.NoError(t, c.CreateReplayEntry(ctx, storage.ReplayEntry{ID: fmt.Sprintf("old-%05d", i), Expiry: now.Add(-time.Minute)}))
	}
	require.NoError(t, c.CreateReplayEntry(ctx, storage.ReplayEntry{ID: "live", Expiry: now.Add(time.Hour)}))

	result, err := c.GarbageCollect(ctx, now)
	require.NoError(t, err)
	require.EqualValues(t, expired, result.ReplayEntries)
	res, err := c.db.Get(ctx, replayEntryPrefix, clientv3.WithPrefix(), clientv3.WithCountOnly())
	require.NoError(t, err)
	require.EqualValues(t, 1, res.Count, "only the live entry is left")

	// An entry written again between read and delete is kept.
	require.NoError(t, c.CreateReplayEntry(ctx, storage.ReplayEntry{ID: "again", Expiry: now.Add(-time.Minute)}))
	page, err := c.db.Get(ctx, keyID(replayEntryPrefix, "again"))
	require.NoError(t, err)
	_, err = c.db.Put(ctx, keyID(replayEntryPrefix, "again"), string(page.Kvs[0].Value))
	require.NoError(t, err)
	n, err := c.deleteUnchanged(ctx, page.Kvs)
	require.NoError(t, err)
	require.Zero(t, n)
}
