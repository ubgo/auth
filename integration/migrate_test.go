package integration

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/phone"
	"github.com/ubgo/auth/plugin/username"
)

// everyPlugin is the full set, so the migration test creates every table.
func (e *env) everyPlugin() []auth.Plugin {
	return []auth.Plugin{
		e.emailPlugin(), e.phonePlugin(phone.Login(), phone.SignInWithCode()), username.New(username.Login()), e.passwordPlugin(),
		oauth.New(oauth.WithProviders(oauth.Google("id", "secret"))), organization.New(),
	}
}

func TestMigrate_CreatesEverythingAndIsIdempotent(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		a := e.newAuth(t, nil, e.everyPlugin()...)
		again, err := a.Migrate(ctx)
		if err != nil {
			t.Fatalf("second migrate: %v", err)
		}
		if len(again) != 0 {
			t.Fatalf("second migrate applied %v, want nothing", again)
		}
		if st, err := a.MigrationStatus(ctx); err != nil || len(st) != 0 {
			t.Fatalf("status after Migrate: %v, %v", st, err)
		}
	})
}

// TestMigrate_ChangedMigrationStopsTheRun: a row of the old ledger whose
// checksum is not the one the migration had when it ran is refused at
// adoption, and nothing of its owner is adopted.
func TestMigrate_ChangedMigrationStopsTheRun(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		a, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithRateStore(auth.NewMemoryRateStore(e.clock.Now)),
			auth.WithPlugins(e.emailPlugin(), e.passwordPlugin()))
		if err != nil {
			t.Fatal(err)
		}
		legacyInstall(t, ctx, e.db, a)
		if _, err := e.db.Exec("UPDATE " + tbl(auth.TableNameMigrations) + " SET checksum = 'tampered' WHERE owner = 'password'"); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Migrate(ctx); !errors.Is(err, auth.ErrChecksumMismatch) {
			t.Fatalf("err = %v, want ErrChecksumMismatch", err)
		}
	})
}

// TestMigrate_PluginAddedLater is the app that runs for a year and then adds
// a plugin: only what the new plugin needs is made, the username uniqueness
// index on the core's identity table, on every engine (contrib/migrate adds
// an index to an existing table on SQLite and MySQL since v0.1.10).
func TestMigrate_PluginAddedLater(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin())
		later, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithRateStore(auth.NewMemoryRateStore(e.clock.Now)),
			auth.WithPlugins(e.emailPlugin(), e.passwordPlugin(), username.New(username.Login())))
		if err != nil {
			t.Fatal(err)
		}
		applied, err := later.Migrate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// On MySQL the index is on a generated column of the identity table,
		// added first.
		var want []string
		if e.engine == auth.EngineMySQL {
			want = append(want, later.CoreOwnerName()+`: table "`+tbl(auth.TableNameIdentity)+`" column "username_all_uniq_value"`)
		}
		want = append(want, later.CoreOwnerName()+`: table "`+tbl(auth.TableNameIdentity)+`" index "`+tbl(auth.TableNameIdentity)+`_username_all_uniq"`)
		if !slices.Equal(applied, want) {
			t.Fatalf("applied %v, want only %v", applied, want)
		}
	})
}
