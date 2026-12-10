//go:build !cgo

package tokens

import (
	"testing"

	"github.com/dexidp/dex/storage"
)

// addSQLiteBackend adds nothing: SQLite needs cgo.
func addSQLiteBackend(map[string]func(t *testing.T) storage.Storage) {}
