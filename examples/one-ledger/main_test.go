package main

import (
	"context"
	"database/sql"
	"net/url"
	"path/filepath"
	"testing"
)

// TestOneLedger_EverythingOnTheApplicationsLedger runs the release job twice
// on an empty database: the first run creates the shop's table and auth's,
// the second changes nothing, auth's schema check passes on the shared
// ledger, and no second ledger was created beside it.
func TestOneLedger_EverythingOnTheApplicationsLedger(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: filepath.Join(t.TempDir(), dbFile)}).EscapedPath()+"?"+sqlitePragma)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	a, err := newAuth(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	if err := migrateAll(ctx, db, a); err != nil {
		t.Fatalf("first run: %v", err)
	}
	if err := migrateAll(ctx, db, a); err != nil {
		t.Fatalf("second run: %v", err)
	}
	if err := a.RequireSchema(ctx); err != nil {
		t.Fatalf("RequireSchema on the shared ledger: %v", err)
	}
	if st, err := a.MigrationStatus(ctx); err != nil || len(st) != 0 {
		t.Fatalf("status: %v, %v", st, err)
	}
	var owners int
	if err := db.QueryRow("SELECT COUNT(DISTINCT owner) FROM " + appLedger + " WHERE owner IN ('acme/shop', 'ubgo/auth', 'ubgo/auth/plugin/password')").Scan(&owners); err != nil || owners != 3 {
		t.Fatalf("owners on the shared ledger: %d, %v", owners, err)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM shop_order").Scan(new(int)); err != nil {
		t.Fatalf("the shop's table: %v", err)
	}
	if err := db.QueryRow("SELECT COUNT(*) FROM sqlb_migrations").Scan(new(int)); err == nil {
		t.Fatal("a second ledger was created beside the application's")
	}
}
