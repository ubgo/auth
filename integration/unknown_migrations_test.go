package integration

import (
	"context"
	"slices"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/username"
	"github.com/ubgo/sqlb/contrib/migrate"
)

// TestUnknownMigrations_NamesWhatANewerReleaseWrote pins UnknownMigrations:
// a database nobody migrated has none and gets no ledger table; in the old
// ledger, a row a newer numbered release of the core or of a configured
// plugin wrote is named under its owner, while a plugin taken out of the
// configuration and the rows a configured plugin wrote under a former
// configuration (an identity index of another mode, a column it no longer
// extends) are never taken for a newer release, even after Migrate adopted
// the rest; and a generation above
// this release's in the central ledger is named as "owner/generation N".
func TestUnknownMigrations_NamesWhatANewerReleaseWrote(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		app := func(plugins ...auth.Plugin) *auth.Auth {
			a, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithRateStore(auth.NewMemoryRateStore(e.clock.Now)),
				auth.WithPlugins(plugins...))
			if err != nil {
				t.Fatal(err)
			}
			return a
		}
		a := app(e.emailPlugin(), e.passwordPlugin())
		if got, err := a.UnknownMigrations(ctx); err != nil || len(got) != 0 {
			t.Fatalf("a database nobody migrated: %v %v", got, err)
		}
		var n int
		if err := e.db.QueryRow("SELECT COUNT(*) FROM " + tbl(migrate.DefaultLedgerTable)).Scan(&n); err == nil {
			t.Fatal("UnknownMigrations created the ledger table")
		}

		// The last numbered release migrated it with username too; this
		// release runs without it: not a newer release.
		legacyInstall(t, ctx, e.db, app(e.emailPlugin(), e.passwordPlugin(), username.New(username.Login())))
		if got, err := a.UnknownMigrations(ctx); err != nil || len(got) != 0 {
			t.Fatalf("an old ledger of a former configuration: %v %v", got, err)
		}

		plugin, core, identity := e.passwordPlugin().Name(), auth.CorePluginName, e.emailPlugin().Name()
		ins := "INSERT INTO " + tbl(auth.TableNameMigrations) + " (owner, name, checksum, applied_at) VALUES (?, ?, 'x', '2027-01-01 00:00:00')"
		if e.engine == auth.EnginePostgres {
			ins = "INSERT INTO " + tbl(auth.TableNameMigrations) + " (owner, name, checksum, applied_at) VALUES ($1, $2, 'x', '2027-01-01 00:00:00')"
		}
		insert := func(rows ...[2]string) {
			t.Helper()
			for _, r := range rows {
				if _, err := e.db.Exec(ins, r[0], r[1]); err != nil {
					t.Fatal(err)
				}
			}
		}
		// Rows a configured plugin wrote under a former configuration: its
		// identity index in another mode, a column it no longer extends.
		// Neither is a newer release's, and Migrate adopts around them.
		insert(
			[2]string{identity, "0000_identity_unique_email_verified_scoped"},
			[2]string{identity, "0000_column_auth_user_retired_flag"},
			[2]string{plugin, "0000_identity_unique_x_all"},
		)
		if got, err := a.UnknownMigrations(ctx); err != nil || len(got) != 0 {
			t.Fatalf("rows of a former configuration: %v %v", got, err)
		}
		if _, err := a.Migrate(ctx); err != nil {
			t.Fatalf("Migrate beside rows of a former configuration: %v", err)
		}
		insert(
			[2]string{core, "0099_future"},    // a newer core
			[2]string{plugin, "0099_future"},  // a newer configured plugin
			[2]string{"phone", "0099_future"}, // a plugin not configured now
		)
		got, err := a.UnknownMigrations(ctx)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{a.CoreOwnerName() + "/0099_future", a.PluginOwnerName(plugin) + "/0099_future"}
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("unknown %v, want %v", got, want)
		}
	})
}

// TestUnknownMigrations_NamesANewerGeneration: after the switch a newer
// release records a higher generation in the central ledger, and
// UnknownMigrations names it while Migrate starts beside it (additive).
func TestUnknownMigrations_NamesANewerGeneration(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin())
		upd := "UPDATE " + tbl(migrate.DefaultLedgerTable) + " SET generation = 7 WHERE owner = " + placeholder(e, 1)
		if _, err := e.db.Exec(upd, a.CoreOwnerName()); err != nil {
			t.Fatal(err)
		}
		got, err := a.UnknownMigrations(ctx)
		if want := []string{a.CoreOwnerName() + "/generation 7"}; err != nil || !slices.Equal(got, want) {
			t.Fatalf("unknown %v, %v; want %v", got, err, want)
		}
		if done, err := a.Migrate(ctx); err != nil || len(done) != 0 {
			t.Fatalf("Migrate beside a newer additive generation: %v, %v", done, err)
		}
	})
}
