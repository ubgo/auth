package integration

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/sqlb"
	"github.com/ubgo/sqlb/contrib/migrate"
	"github.com/ubgo/sqlb/ddl"
	"github.com/ubgo/sqlb/mysql"
	"github.com/ubgo/sqlb/pg"
	"github.com/ubgo/sqlb/sqlite"
)

// The application that moved its own modules to auto mode first and then
// takes auth onto the same ledger: one migrate.Auto over its own
// contributions and auth's, with auth's old ledger in Config.Legacy, its
// own ledger table and its own lock.

// appLedger is the application's own central ledger table; it starts with
// "app_", so the harness resets it.
const appLedger = "app_schema"

// appWidgets is the application's own table, in its own module.
var appWidgets = sqlb.Table{Name: "app_widgets"}

// appContribution is the application's own module as contrib/migrate's
// auto mode takes it, for engine.
func appContribution(engine string) migrate.Contribution {
	id := ddl.Column(sqlb.Col[string](appWidgets, "id")).As(ddl.RawType[string]("VARCHAR(64)")).NotNull()
	name := ddl.Column(sqlb.Col[string](appWidgets, "name")).As(ddl.RawType[string]("VARCHAR(255)")).NotNull().Default("")
	cols := []ddl.ColumnSpec{id, name}
	key := sqlb.Col[string](appWidgets, "id")
	var t migrate.Table
	switch engine {
	case auth.EnginePostgres:
		t = pg.CreateTable(appWidgets).Columns(cols).Clause(pg.PrimaryKey(key))
	case auth.EngineMySQL:
		t = mysql.CreateTable(appWidgets).Columns(cols).Clause(mysql.PrimaryKey(key))
	default:
		t = sqlite.CreateTable(appWidgets).Columns(cols).Clause(sqlite.PrimaryKey(key))
	}
	return migrate.Contribution{Owner: "acme/shop", Generation: 1, Tables: []migrate.Table{t}}
}

// appAuto is the application's one start-up call: its own module and every
// owner auth contributes, on its own ledger, adopting auth's old ledger.
func appAuto(t *testing.T, ctx context.Context, db *sql.DB, d sqlb.Dialect, a *auth.Auth, engine string) (migrate.Result, error) {
	t.Helper()
	cfg := migrate.Config{Dialect: d, Ledger: migrate.LedgerConfig{Table: appLedger, Lock: migrate.LockConfig{Name: "acme_shop_migrate"}}}
	cs := []migrate.Contribution{appContribution(engine)}
	if a != nil {
		ac, err := a.MigrateConfig()
		if err != nil {
			t.Fatal(err)
		}
		cfg.Legacy = ac.Legacy
		more, err := a.Contributions()
		if err != nil {
			t.Fatal(err)
		}
		cs = append(cs, more...)
	}
	return migrate.Auto(ctx, db, cfg, cs...)
}

// TestSwitch_OneAutoForTheWholeApplication: the application's own module is
// on its ledger already; auth's tables were made by the last numbered
// release. The release that hands auth's contributions to the application's
// one Auto adopts every old row with no schema change and no finding, a
// second start writes nothing, and auth's own status, check and unknown
// list, pointed at the application's ledger with WithMigrationLedger, see a
// current database.
func TestSwitch_OneAutoForTheWholeApplication(t *testing.T) {
	for _, eng := range engines(t) {
		t.Run(eng.name, func(t *testing.T) {
			ctx := context.Background()
			db, d := eng.open(t)
			if _, err := appAuto(t, ctx, db, d, nil, eng.name); err != nil {
				t.Fatalf("the application's own module: %v", err)
			}
			a := switchApp(t, db, d, "")
			ms := legacyInstall(t, ctx, db, a)

			res, err := appAuto(t, ctx, db, d, a, eng.name)
			if err != nil {
				t.Fatalf("the one Auto with auth: %v", err)
			}
			if len(res.Adopted) != len(ms) {
				t.Errorf("adopted %d rows, the old ledger has %d", len(res.Adopted), len(ms))
			}
			for _, c := range res.Applied {
				if c.Script != nil || !strings.HasPrefix(c.Object, "state") {
					t.Errorf("the switch changed the schema: %s: %s", c.Owner, c.Object)
				}
			}
			if len(res.Findings) != 0 {
				t.Errorf("the switch reported %d findings:\n%v", len(res.Findings), res.Findings)
			}
			again, err := appAuto(t, ctx, db, d, a, eng.name)
			if err != nil || len(again.Applied) != 0 || len(again.Adopted) != 0 {
				t.Fatalf("a second start adopted %d and applied\n%s: %v", len(again.Adopted), again.Applied.Text(), err)
			}

			shared := ddlApp(t, d, auth.WithDB(db, d), auth.WithSweepSchedule(), auth.WithMigrationLedger(appLedger))
			if st, err := shared.MigrationStatus(ctx); err != nil || len(st) != 0 {
				t.Fatalf("status on the application's ledger: %v, %v", st, err)
			}
			if r, err := shared.CheckSchema(ctx); err != nil || !r.OK() {
				t.Fatalf("CheckSchema on the application's ledger: %+v, %v", r, err)
			}
			if u, err := shared.UnknownMigrations(ctx); err != nil || len(u) != 0 {
				t.Fatalf("UnknownMigrations on the application's ledger: %v, %v", u, err)
			}
			if o, err := shared.Orphans(ctx); err != nil || len(o) != 0 {
				t.Fatalf("Orphans on the application's ledger: %v, %v", o, err)
			}
			var n int
			if err := db.QueryRow("SELECT COUNT(*) FROM " + migrate.DefaultLedgerTable).Scan(&n); err == nil {
				t.Fatalf("the default ledger was created beside the application's (%d rows)", n)
			}
		})
	}
}

// TestWithMigrationLedger_RefusesABadName: New refuses a ledger name that is
// not a plain identifier.
func TestWithMigrationLedger_RefusesABadName(t *testing.T) {
	db, d := openSQLite(t)
	e := newEnv(t, auth.EngineSQLite, db, d)
	_, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithMigrationLedger("app schema; drop"),
		auth.WithPlugins(e.emailPlugin(), e.passwordPlugin()))
	if !errors.Is(err, auth.ErrBadTableName) || !strings.Contains(err.Error(), "WithMigrationLedger") {
		t.Fatalf("New = %v, want the bad name refused", err)
	}
}
