package integration

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/sqlb"
	"github.com/ubgo/sqlb/contrib/migrate"
)

// The switch to contrib/migrate's auto mode. Every release up to v0.1.15
// migrated with numbered migrations recorded in <prefix>auth_migrations;
// this one declares its tables and adopts that ledger. These tests build the
// database the last numbered release left, with every table-owning plugin,
// and require the switch to adopt every row and change nothing.

// legacyInstall builds the database the last numbered release (v0.1.15)
// left for a's configuration: its ledger table, every numbered migration as
// that release ran it (a.Migrations is the frozen history, which
// TestDDL_DefaultIsByteIdentical pins to that release's DDL), and one ledger
// row per migration with that release's checksum and time layout. A
// migration skip reports true for is left out, for what that release could
// not make on the engine; the migrations installed are returned.
func legacyInstall(t *testing.T, ctx context.Context, db *sql.DB, a *auth.Auth, skip ...func(auth.Migration) bool) []auth.Migration {
	t.Helper()
	engine := a.Engine()
	ty := a.SQLTypes()
	ledger := a.TableName(auth.TableMigrations)
	if _, err := db.ExecContext(ctx, "CREATE TABLE "+ledger+" (owner "+ty.Key+" NOT NULL, name "+ty.Key+
		" NOT NULL, checksum "+ty.Key+" NOT NULL, applied_at "+ty.Key+" NOT NULL, PRIMARY KEY (owner, name))"+ty.TableSuffix); err != nil {
		t.Fatalf("old ledger: %v", err)
	}
	ms, err := a.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	insert := "INSERT INTO " + ledger + " (owner, name, checksum, applied_at) VALUES (?, ?, ?, ?)"
	if engine == auth.EnginePostgres {
		insert = "INSERT INTO " + ledger + " (owner, name, checksum, applied_at) VALUES ($1, $2, $3, $4)"
	}
	at := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC).Format(time.DateTime)
	for _, s := range skip {
		ms = slices.DeleteFunc(ms, s)
	}
	for _, m := range ms {
		for _, st := range m.Statements {
			if _, err := db.ExecContext(ctx, st); err != nil {
				t.Fatalf("%s/%s: %v\n%s", m.Owner, m.Name, err, st)
			}
		}
		if _, err := db.ExecContext(ctx, insert, m.Owner, m.Name, m.Checksum(), at); err != nil {
			t.Fatalf("ledger row %s/%s: %v", m.Owner, m.Name, err)
		}
	}
	return ms
}

// switchApp is ddlApp, every table-owning built-in plugin with the options
// that add tables, on db, under prefix.
func switchApp(t *testing.T, db *sql.DB, d sqlb.Dialect, prefix string) *auth.Auth {
	t.Helper()
	return ddlApp(t, d, auth.WithDB(db, d), auth.WithTablePrefix(prefix), auth.WithSweepSchedule())
}

// laterChanges are the schema changes declared after the last numbered
// release, which the switch from that release's database makes (and the
// dry run before it lists) on every engine: the oauthprovider client's
// origin and last use (its generation 2), its registration source, the
// lock table and the lock row it seeds (generation 3). Each is "<owner>: <object>" as migrate.Change
// names it.
func laterChanges(a *auth.Auth) []string {
	op, client := a.PluginOwnerName(oauthprovider.PluginName), a.TableName(oauthprovider.TableClient)
	return []string{
		op + `: table "` + client + `" column "` + oauthprovider.ColOrigin + `"`,
		op + `: table "` + client + `" column "` + oauthprovider.ColLastUsedAt + `"`,
		op + `: table "` + client + `" index "` + client + `_origin_idx"`,
		op + `: table "` + client + `" column "` + oauthprovider.ColRegistrationSource + `"`,
		op + `: table "` + client + `" index "` + client + `_source_idx"`,
		op + `: table "` + a.TableName(oauthprovider.TableLock) + `"`,
		op + `: statement "seed_lock_rows"`,
	}
}

// checkSwitchChanges fails t for every schema change the switch made that
// laterChanges does not list, and for every one it lists that the switch
// did not make.
func checkSwitchChanges(t *testing.T, a *auth.Auth, applied migrate.Changes) {
	t.Helper()
	want := laterChanges(a)
	var made []string
	for _, c := range applied {
		if c.Script == nil && strings.HasPrefix(c.Object, "state") {
			continue
		}
		got := c.Owner + ": " + c.Object
		if !slices.Contains(want, got) {
			t.Errorf("the switch changed the schema: %s", got)
		}
		made = append(made, got)
	}
	for _, w := range want {
		if !slices.Contains(made, w) {
			t.Errorf("the switch did not make %s; made %v", w, made)
		}
	}
}

// checkSwitchStatus fails t unless the status before the switch lists
// exactly laterChanges: the rows Legacy will adopt count as applied, so
// only what was declared since the last numbered release is pending.
func checkSwitchStatus(t *testing.T, a *auth.Auth, st []auth.MigrationState) {
	t.Helper()
	later := laterChanges(a)
	for _, s := range st {
		if !slices.Contains(later, s.Owner+": "+s.Name) {
			t.Errorf("status before the switch lists a change not declared since: %+v", s)
		}
	}
	if len(st) != len(later) {
		t.Errorf("status before the switch lists %d changes, want the %d declared since: %+v", len(st), len(later), st)
	}
}

// autoRun is Migrate's own call, made here so the test reads the whole
// Result: what was adopted, applied and found.
func autoRun(t *testing.T, ctx context.Context, db *sql.DB, a *auth.Auth) (migrate.Result, error) {
	t.Helper()
	cfg, err := a.MigrateConfig()
	if err != nil {
		t.Fatal(err)
	}
	cs, err := a.Contributions()
	if err != nil {
		t.Fatal(err)
	}
	return migrate.Auto(ctx, db, cfg, cs...)
}

// TestSwitch_AnInstallOfTheLastNumberedReleaseIsAdoptedUnchanged is the
// switch on every engine, plain and prefixed: every row of the old ledger is
// adopted, nothing is applied but what was declared since (laterChanges),
// nothing is reported, and a second start writes nothing.
func TestSwitch_AnInstallOfTheLastNumberedReleaseIsAdoptedUnchanged(t *testing.T) {
	for _, prefix := range []string{"", "t_"} {
		for _, eng := range engines(t) {
			t.Run(eng.name+"/"+prefix, func(t *testing.T) {
				ctx := context.Background()
				db, d := eng.open(t)
				a := switchApp(t, db, d, prefix)
				ms := legacyInstall(t, ctx, db, a)
				// The dry run and the status gate an operator runs before the
				// first start list exactly what was declared since
				// (laterChanges): the rows Legacy will adopt count as applied,
				// the data steps a numbered migration did
				// (Once(...).IsMigration) included.
				st, err := a.MigrationStatus(ctx)
				if err != nil {
					t.Fatalf("status before the switch: %v", err)
				}
				checkSwitchStatus(t, a, st)
				if err := a.RequireSchema(ctx); !errors.Is(err, auth.ErrSchemaBehind) {
					t.Fatalf("RequireSchema before the switch: %v, want ErrSchemaBehind for the changes declared since", err)
				}

				res, err := autoRun(t, ctx, db, a)
				if err != nil {
					t.Fatalf("switch: %v", err)
				}
				if len(res.Adopted) != len(ms) {
					t.Errorf("adopted %d rows, the old ledger has %d", len(res.Adopted), len(ms))
				}
				checkSwitchChanges(t, a, res.Applied)
				if len(res.Findings) != 0 {
					t.Errorf("the switch reported %d findings:\n%v", len(res.Findings), res.Findings)
				}
				again, err := autoRun(t, ctx, db, a)
				if err != nil || len(again.Applied) != 0 || len(again.Adopted) != 0 {
					t.Fatalf("a second start adopted %d and applied\n%s: %v", len(again.Adopted), again.Applied.Text(), err)
				}
				if done, err := a.Migrate(ctx); err != nil || len(done) != 0 {
					t.Fatalf("Migrate after the switch: %v, %v", done, err)
				}
			})
		}
	}
}

// TestSwitch_AFreshInstallIsCreatedOnceAndThenSilent is a database no
// release migrated: Migrate creates every table, a second Migrate applies
// nothing and MigrationStatus lists nothing pending.
func TestSwitch_AFreshInstallIsCreatedOnceAndThenSilent(t *testing.T) {
	for _, prefix := range []string{"", "t_"} {
		for _, eng := range engines(t) {
			t.Run(eng.name+"/"+prefix, func(t *testing.T) {
				ctx := context.Background()
				db, d := eng.open(t)
				a := switchApp(t, db, d, prefix)
				first, err := a.Migrate(ctx)
				if err != nil || len(first) == 0 {
					t.Fatalf("fresh Migrate applied %d changes: %v", len(first), err)
				}
				again, err := a.Migrate(ctx)
				if err != nil || len(again) != 0 {
					t.Fatalf("a second Migrate applied %v: %v", again, err)
				}
				st, err := a.MigrationStatus(ctx)
				if err != nil || len(st) != 0 {
					t.Fatalf("status after Migrate: %v, %v", st, err)
				}
			})
		}
	}
}

// TestSwitch_AThirdPartyMigratorIsAdopted is a plugin of the app's own that
// still ships hand-written migrations (Migrator) on an install the last
// numbered release made: its row is adopted with the core's, nothing runs
// again, and its migration stays recorded under its owner.
func TestSwitch_AThirdPartyMigratorIsAdopted(t *testing.T) {
	for _, eng := range engines(t) {
		t.Run(eng.name, func(t *testing.T) {
			ctx := context.Background()
			db, d := eng.open(t)
			e := newEnv(t, eng.name, db, d)
			a, err := auth.New(auth.WithDB(db, d), auth.WithBaseURL(testBaseURL), auth.WithRateStore(auth.NewMemoryRateStore(e.clock.Now)),
				auth.WithPlugins(e.emailPlugin(), e.passwordPlugin(), &p2Notes{}))
			if err != nil {
				t.Fatal(err)
			}
			ms := legacyInstall(t, ctx, db, a)
			res, err := autoRun(t, ctx, db, a)
			if err != nil {
				t.Fatalf("switch: %v", err)
			}
			if len(res.Adopted) != len(ms) {
				t.Errorf("adopted %d rows, the old ledger has %d", len(res.Adopted), len(ms))
			}
			for _, c := range res.Applied {
				if c.Script != nil {
					t.Errorf("the switch ran %s: %s", c.Owner, c.Object)
				}
			}
			if st, err := a.MigrationStatus(ctx); err != nil || len(st) != 0 {
				t.Fatalf("status after the switch: %v, %v", st, err)
			}
			if done, err := a.Migrate(ctx); err != nil || len(done) != 0 {
				t.Fatalf("Migrate after the switch: %v, %v", done, err)
			}
		})
	}
}

// TestSwitch_AnOlderNumberedReleaseGetsWhatLaterReleasesAdded is a database
// an older numbered release migrated: without the core's last migration
// (the rotated-token columns and their index on auth_session) and the audit
// plugin's later indexes. Its rows are adopted, auto mode adds the missing
// columns and indexes on every engine, and a second start writes nothing.
func TestSwitch_AnOlderNumberedReleaseGetsWhatLaterReleasesAdded(t *testing.T) {
	for _, eng := range engines(t) {
		t.Run(eng.name, func(t *testing.T) {
			ctx := context.Background()
			db, d := eng.open(t)
			a := switchApp(t, db, d, "")
			later := func(m auth.Migration) bool {
				return (m.Owner == auth.CorePluginName && m.Name == "0009_session_previous_token") ||
					(m.Owner == "audit" && m.Name > "0001")
			}
			all, err := a.Migrations()
			if err != nil {
				t.Fatal(err)
			}
			skipped := slices.ContainsFunc(all, func(m auth.Migration) bool { return m.Owner == "audit" && m.Name > "0001" })
			if !skipped {
				t.Fatal("the audit plugin has no later migration to leave out; pick another")
			}
			ms := legacyInstall(t, ctx, db, a, later)
			res, err := autoRun(t, ctx, db, a)
			if err != nil {
				t.Fatalf("switch from an older release: %v", err)
			}
			if len(res.Adopted) != len(ms) {
				t.Errorf("adopted %d rows, the old ledger has %d", len(res.Adopted), len(ms))
			}
			var made []string
			for _, c := range res.Applied {
				if c.Script != nil {
					made = append(made, c.Owner+": "+c.Object)
				}
			}
			session := a.TableName(auth.TableSession)
			for _, want := range []string{
				a.CoreOwnerName() + `: table "` + session + `" column "previous_token_hash"`,
				a.CoreOwnerName() + `: table "` + session + `" index "` + session + `_previous_token_idx"`,
			} {
				if !slices.Contains(made, want) {
					t.Errorf("the switch did not make %s; made %v", want, made)
				}
			}
			if !slices.ContainsFunc(made, func(m string) bool { return strings.HasPrefix(m, a.PluginOwnerName("audit")+": ") }) {
				t.Errorf("the switch made nothing for the audit plugin; made %v", made)
			}
			again, err := autoRun(t, ctx, db, a)
			if err != nil || len(again.Applied) != 0 {
				t.Fatalf("a second start applied\n%s: %v", again.Applied.Text(), err)
			}
		})
	}
}
