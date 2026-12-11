//go:build cgo
// +build cgo

package sql

import (
	"database/sql"
	"log/slog"
	"slices"
	"strings"
	"testing"

	sqlite3 "github.com/mattn/go-sqlite3"
)

func TestMigrate(t *testing.T) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	logger := slog.New(slog.DiscardHandler)

	errCheck := func(err error) bool {
		sqlErr, ok := err.(sqlite3.Error)
		if !ok {
			return false
		}
		return sqlErr.ExtendedCode == sqlite3.ErrConstraintUnique
	}

	var sqliteMigrations []migration
	for _, m := range migrations {
		if m.flavor == nil || m.flavor == &flavorSQLite3 {
			sqliteMigrations = append(sqliteMigrations, m)
		}
	}

	c := &conn{db, &flavorSQLite3, logger, errCheck}
	for _, want := range []int{len(sqliteMigrations), 0} {
		got, err := c.migrate()
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("expected %d migrations, got %d", want, got)
		}
	}
}

// The migration that binds device codes to their client drops the client
// secrets earlier versions copied into device requests.
func TestMigrateDropsDeviceRequestSecrets(t *testing.T) {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	all := migrations
	t.Cleanup(func() { migrations = all })

	c := &conn{db, &flavorSQLite3, slog.New(slog.DiscardHandler), func(error) bool { return false }}
	// Migrate up to, not including, the migration that drops the secrets.
	binding := slices.IndexFunc(all, func(m migration) bool {
		return slices.ContainsFunc(m.stmts, func(s string) bool { return strings.Contains(s, "device_request set client_secret") })
	})
	if binding < 0 {
		t.Fatal("device binding migration not found")
	}
	migrations = all[:binding]
	if _, err := c.migrate(); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`insert into device_request (user_code, device_code, client_id, client_secret, scopes, expiry)
		values ('ABCD-EFGH', 'device-code', 'client', 'secret', '[]', '2100-01-01 00:00:00');`); err != nil {
		t.Fatal(err)
	}

	migrations = all
	if _, err := c.migrate(); err != nil {
		t.Fatal(err)
	}
	var secret string
	if err := db.QueryRow(`select client_secret from device_request where user_code = 'ABCD-EFGH';`).Scan(&secret); err != nil {
		t.Fatal(err)
	}
	if secret != "" {
		t.Errorf("device request still holds a client secret: %q", secret)
	}
}
