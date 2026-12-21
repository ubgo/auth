package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/apikey"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/sqlb"
	"github.com/ubgo/sqlb/catalog"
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
// lock table and the lock row it seeds (generation 3), and the organization
// member's last_active_at (RestoreActiveOnSignIn, its generation 3), and
// the API key's allowed_cidrs and last_used_ip (apikey generation 3), and
// the audit event's actor_name (audit generation 3). Each is "<owner>:
// <object>" as migrate.Change names it.
func laterChanges(a *auth.Auth) []string {
	op, client := a.PluginOwnerName(oauthprovider.PluginName), a.TableName(oauthprovider.TableClient)
	// The client's indexes under the convention's names: the type, lower case, under
	// the table prefix, and the columns.
	index := strings.TrimSuffix(client, oauthprovider.TableNameClient) + "authoauthclient_"
	return []string{
		op + `: table "` + client + `" column "` + oauthprovider.ColOrigin + `"`,
		op + `: table "` + client + `" column "` + oauthprovider.ColLastUsedAt + `"`,
		op + `: table "` + client + `" index "` + index + oauthprovider.ColOrigin + "_" + oauthprovider.ColLastUsedAt + `"`,
		op + `: table "` + client + `" column "` + oauthprovider.ColRegistrationSource + `"`,
		op + `: table "` + client + `" index "` + index + oauthprovider.ColRegistrationSource + `"`,
		op + `: table "` + a.TableName(oauthprovider.TableLock) + `"`,
		op + `: statement "seed_lock_rows"`,
		a.PluginOwnerName(organization.PluginName) + `: table "` + a.TableName(organization.TableMember) + `" column "` + organization.ColMemberLastActiveAt + `"`,
		a.PluginOwnerName(apikey.PluginName) + `: table "` + a.TableName(apikey.TableKey) + `" column "` + apikey.ColAllowedCIDRs + `"`,
		a.PluginOwnerName(apikey.PluginName) + `: table "` + a.TableName(apikey.TableKey) + `" column "` + apikey.ColLastUsedIP + `"`,
		a.PluginOwnerName(audit.PluginName) + `: table "` + a.TableName(audit.TableEvent) + `" column "` + audit.ColActorName + `"`,
	}
}

// conventionRenames is every rename the dry run before the switch plans, each
// "<owner>: <object>" as migrate.Change names it: a database the numbered
// releases made has every table, index and constraint under the name it had
// before the naming convention, and the switch renames each in place (naming.go in the
// core). Called before the switch; checkSwitchStatus and checkSwitchChanges
// take them beside laterChanges, and sameAsFresh proves where they lead.
func conventionRenames(t *testing.T, ctx context.Context, db *sql.DB, a *auth.Auth) []string {
	t.Helper()
	cfg, err := a.MigrateConfig()
	if err != nil {
		t.Fatal(err)
	}
	cs, err := a.Contributions()
	if err != nil {
		t.Fatal(err)
	}
	plan, err := migrate.PlanDB(ctx, db, cfg, cs...)
	if err != nil {
		t.Fatalf("plan before the switch: %v", err)
	}
	var out []string
	for _, c := range plan {
		switch c.Kind {
		case migrate.ChangeRenameTable, migrate.ChangeRenameIndex, migrate.ChangeRenameConstraint:
			out = append(out, c.Owner+": "+c.Object)
		case migrate.ChangeRenameColumn:
			t.Errorf("the switch renames a column, which the naming convention never does: %s %s", c.Owner, c.Object)
		}
	}
	if len(out) == 0 {
		t.Fatal("the dry run before the switch plans no rename; a database the numbered releases made has every table under its singular name")
	}
	return out
}

// schemaOf is every table of the database as sqlb's catalogue reads it,
// written out so two databases compare as text.
func schemaOf(t *testing.T, ctx context.Context, db *sql.DB, d sqlb.Dialect) string {
	t.Helper()
	names, err := catalog.Tables(ctx, db, d)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := catalog.Read(ctx, db, d, names)
	if err != nil {
		t.Fatal(err)
	}
	keys := slices.Sorted(maps.Keys(snap.Tables))
	var b strings.Builder
	for _, k := range keys {
		// The ledger every numbered release kept stays after the switch
		// (Legacy adopts it in place); a fresh install never had one.
		if strings.HasSuffix(k, auth.TableNameMigrations) {
			continue
		}
		lt := snap.Tables[k]
		// Statistics, not shape.
		lt.EstimatedRows = 0
		js, err := json.Marshal(lt)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s: %s\n", k, js)
	}
	return b.String()
}

// namesOf is every name the switch to the naming convention renames, table by table:
// the table, its primary key, and each index and unique constraint by name
// and columns. A unique constraint a numbered release wrote inline on
// SQLite is the engine's sqlite_autoindex_<table>_<n>, which no statement
// can rename and every release has matched to the declared unique index by
// its columns, so it is written by its columns alone, as the fresh install's
// unique index on the same columns is (autoFrom: the other database's
// autoindexes, by table and columns, which namesOf also returns).
func namesOf(t *testing.T, ctx context.Context, db *sql.DB, d sqlb.Dialect, autoFrom map[string]bool) (string, map[string]bool) {
	t.Helper()
	names, err := catalog.Tables(ctx, db, d)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := catalog.Read(ctx, db, d, names)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	autos := map[string]bool{}
	for k, lt := range snap.Tables {
		if strings.HasSuffix(k, auth.TableNameMigrations) {
			continue
		}
		out = append(out, k+" pk "+lt.PrimaryKeyName)
		for _, ix := range lt.Indexes {
			if strings.HasPrefix(ix.Name, "sqlite_autoindex_") {
				autos[k+" "+strings.Join(ix.Columns, ",")] = true
			}
		}
		for _, ix := range lt.Indexes {
			cols := strings.Join(ix.Columns, ",")
			switch {
			case ix.Unique && (autos[k+" "+cols] || autoFrom[k+" "+cols]):
				out = append(out, k+" unique ("+cols+")")
			case ix.Unique:
				out = append(out, k+" unique "+ix.Name+" ("+cols+")")
			default:
				out = append(out, k+" index "+ix.Name+" ("+cols+")")
			}
		}
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), "\n"), autos
}

// sameAsFresh fails t unless the database the switch left (got, schemaOf
// before this call) is the one a fresh install of this release makes for
// the same configuration: same tables, columns, keys, indexes and
// constraints under the same names. It empties the database to make the
// fresh install.
func sameAsFresh(t *testing.T, ctx context.Context, eng engine, prefix, got string) {
	t.Helper()
	db, d := eng.open(t)
	a := switchApp(t, db, d, prefix)
	if _, err := a.Migrate(ctx); err != nil {
		t.Fatalf("fresh install: %v", err)
	}
	if want := schemaOf(t, ctx, db, d); got != want {
		if dir := os.Getenv("AUTH_SCHEMA_DIFF_DIR"); dir != "" {
			_ = os.WriteFile(filepath.Join(dir, strings.ReplaceAll(t.Name(), "/", "_")+".got"), []byte(got), 0o644)
			_ = os.WriteFile(filepath.Join(dir, strings.ReplaceAll(t.Name(), "/", "_")+".want"), []byte(want), 0o644)
		}
		t.Errorf("the switched database differs from a fresh install at %s", firstDiff(got, want))
	}
}

// statusIsRenames fails t unless st, the status before the switch, lists
// exactly renames (conventionRenames): the rows Legacy will adopt count as applied,
// and the naming convention renames every object in place.
func statusIsRenames(t *testing.T, st []auth.MigrationState, renames []string) {
	t.Helper()
	var got []string
	for _, s := range st {
		got = append(got, s.Owner+": "+s.Name)
	}
	slices.Sort(got)
	want := slices.Sorted(slices.Values(renames))
	if !slices.Equal(got, want) {
		t.Errorf("status before the switch:\n  %s\nwant the renames:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// isRename reports whether c is one of renames: a change the switch makes
// to bring a database the numbered releases made to the convention's names.
func isRename(c migrate.Change, renames []string) bool {
	return slices.Contains(renames, c.Owner+": "+c.Object)
}

// sameNamesAsFresh is sameAsFresh over namesOf: the names a fresh install
// of this release gives every table, index and unique constraint.
func sameNamesAsFresh(t *testing.T, ctx context.Context, eng engine, prefix, got string, autos map[string]bool) {
	t.Helper()
	db, d := eng.open(t)
	a := switchApp(t, db, d, prefix)
	if _, err := a.Migrate(ctx); err != nil {
		t.Fatalf("fresh install: %v", err)
	}
	if want, _ := namesOf(t, ctx, db, d, autos); got != want {
		t.Errorf("the switched database's names differ from a fresh install's at %s", firstDiff(got, want))
	}
}

// checkSwitchChanges fails t for every schema change the switch made that
// laterChanges and renames do not list, and for every one they list that
// the switch did not make.
func checkSwitchChanges(t *testing.T, a *auth.Auth, applied migrate.Changes, renames []string) {
	t.Helper()
	want := append(laterChanges(a), renames...)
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
func checkSwitchStatus(t *testing.T, a *auth.Auth, st []auth.MigrationState, renames []string) {
	t.Helper()
	later := append(laterChanges(a), renames...)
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
				renames := conventionRenames(t, ctx, db, a)
				checkSwitchStatus(t, a, st, renames)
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
				checkSwitchChanges(t, a, res.Applied, renames)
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
				// A numbered release's database keeps the shapes those releases
				// gave it (adoption accepts them); its names are a fresh
				// install's.
				got, autos := namesOf(t, ctx, db, d, nil)
				sameNamesAsFresh(t, ctx, eng, prefix, got, autos)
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
			renames := conventionRenames(t, ctx, db, a)
			res, err := autoRun(t, ctx, db, a)
			if err != nil {
				t.Fatalf("switch: %v", err)
			}
			if len(res.Adopted) != len(ms) {
				t.Errorf("adopted %d rows, the old ledger has %d", len(res.Adopted), len(ms))
			}
			for _, c := range res.Applied {
				if c.Script != nil && !isRename(c, renames) {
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
// (the rotated-token columns and their index on auth_sessions) and the audit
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
				a.CoreOwnerName() + `: table "` + session + `" index "authsession_previous_token_hash"`,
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
