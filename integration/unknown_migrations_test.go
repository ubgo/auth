package integration

import (
	"context"
	"slices"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/username"
)

// TestUnknownMigrations_NamesWhatANewerReleaseWrote pins UnknownMigrations:
// a current ledger has none; a row a newer release of the core or of a
// configured plugin wrote is named; a plugin taken out of the
// configuration, a configuration-derived index and the core's optional
// migrations are never taken for a newer release; and the call writes
// nothing, not even the ledger table on a database nobody migrated.
func TestUnknownMigrations_NamesWhatANewerReleaseWrote(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		fresh, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithRateStore(auth.NewMemoryRateStore(e.clock.Now)),
			auth.WithPlugins(e.emailPlugin(), e.passwordPlugin()))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := fresh.UnknownMigrations(ctx); err != nil || len(got) != 0 {
			t.Fatalf("a database nobody migrated: %v %v", got, err)
		}
		var n int
		if err := e.db.QueryRow("SELECT COUNT(*) FROM " + tbl(auth.TableNameMigrations)).Scan(&n); err == nil {
			t.Fatal("UnknownMigrations created the ledger table")
		}

		// Migrated with username too, then run without it: not a newer release.
		e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), username.New(username.Login()))
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin())
		if got, err := a.UnknownMigrations(ctx); err != nil || len(got) != 0 {
			t.Fatalf("a current ledger: %v %v", got, err)
		}

		plugin, core := e.passwordPlugin().Name(), auth.CorePluginName
		ins := "INSERT INTO " + tbl(auth.TableNameMigrations) + " (owner, name, checksum, applied_at) VALUES (?, ?, 'x', '2027-01-01 00:00:00')"
		if e.engine == auth.EnginePostgres {
			ins = "INSERT INTO " + tbl(auth.TableNameMigrations) + " (owner, name, checksum, applied_at) VALUES ($1, $2, 'x', '2027-01-01 00:00:00')"
		}
		for _, r := range [][2]string{
			{core, "0099_future"},                  // a newer core
			{plugin, "0099_future"},                // a newer configured plugin
			{plugin, "0000_identity_unique_x_all"}, // derived from configuration
			{core, "0003_delivery_outbox"},         // an optional core migration
			{"phone", "0099_future"},               // a plugin not configured now
		} {
			if _, err := e.db.Exec(ins, r[0], r[1]); err != nil {
				t.Fatal(err)
			}
		}
		got, err := a.UnknownMigrations(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{core + "/0099_future", plugin + "/0099_future"}; !slices.Equal(got, want) {
			t.Fatalf("unknown %v, want %v", got, want)
		}
	})
}
