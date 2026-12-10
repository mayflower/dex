//go:build cgo

package tokens

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/storage"
	dexsql "github.com/dexidp/dex/storage/sql"
)

func addSQLiteBackend(backends map[string]func(t *testing.T) storage.Storage) {
	backends["sqlite"] = func(t *testing.T) storage.Storage {
		s, err := (&dexsql.SQLite3{File: t.TempDir() + "/dex.db"}).Open(slog.New(slog.DiscardHandler))
		require.NoError(t, err)
		t.Cleanup(func() { s.Close() })
		return s
	}
}
