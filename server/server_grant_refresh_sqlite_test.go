//go:build cgo

package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/storage"
	dexsql "github.com/dexidp/dex/storage/sql"
)

// TestRefreshGrantStorageBackedPasswordDBSQLite repeats the password-store
// refresh on a real SQLite backend, the deployment shape the deadlock was
// reported on: the pre-fix nested read waits on the single-connection pool
// until the bounded request context expires (#5017).
func TestRefreshGrantStorageBackedPasswordDBSQLite(t *testing.T) {
	sqlite, err := (&dexsql.SQLite3{File: t.TempDir() + "/dex.db"}).Open(newLogger(t))
	require.NoError(t, err)

	httpServer, s := newTestServer(t, func(c *Config) {
		c.PasswordConnector = "local"
		c.Storage = sqlite
	})
	defer httpServer.Close()
	seedLocalPasswordDB(t, s)

	first := doPasswordGrant(t, s)

	rr := doRefreshGrant(t, s, first, 10*time.Second)
	require.Equal(t, http.StatusOK, rr.Code, "refresh grant failed: %s", rr.Body.String())
	var second tokenResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &second))
	require.NotEqual(t, first, second.RefreshToken, "refresh token was not rotated")
}

// TestRefreshReuseRevokesGrantSQLite runs the reuse scenario on two replicas
// with separate connections to one SQLite database: the revocation is made
// in storage, so the other replica sees it.
func TestRefreshReuseRevokesGrantSQLite(t *testing.T) {
	file := t.TempDir() + "/dex.db"
	testRefreshReuseRevokes(t, func(t *testing.T) (storage.Storage, storage.Storage) {
		open := func() storage.Storage {
			s, err := (&dexsql.SQLite3{File: file}).Open(newLogger(t))
			require.NoError(t, err)
			t.Cleanup(func() { s.Close() })
			return s
		}
		return open(), open()
	})
}
