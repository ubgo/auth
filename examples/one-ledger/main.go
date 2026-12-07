// Command one-ledger is an application that migrates its own modules with
// sqlb's contrib/migrate auto mode and takes auth onto the same ledger: one
// migrate.Auto call at start for the app's own tables and every table auth
// and its plugins declare, under one lock, recorded in one ledger, which
// auth's own status and checks read too.
//
//	go run ./one-ledger   # migrate everything, check auth's schema, exit
//
// It is the release job of a deployment: the servers start with
// a.RequireSchema and never migrate themselves.
package main

import (
	"context"
	"database/sql"
	"log"
	"net/url"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/sqlb"
	"github.com/ubgo/sqlb/contrib/migrate"
	"github.com/ubgo/sqlb/ddl"
	"github.com/ubgo/sqlb/sqlite"
	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

const (
	// dbFile is the SQLite database, created next to where you run the program.
	dbFile = "one-ledger.db"
	// appLedger is the application's ledger table, shared by its modules and
	// auth; auth.WithMigrationLedger points auth's status and checks at it.
	appLedger = "shop_schema"
	// appLock is the lock the application's migrations take.
	appLock = "shop_migrate"
	// baseURL is where the app is served.
	baseURL = "http://localhost:8080"
)

// The application's own module: one table, owned by shopOwner.
const (
	// shopOwner is the module's owner in the ledger.
	shopOwner = "acme/shop"
	// shopVersion is the module's generation; raise it with every change to
	// its tables.
	shopVersion = 1
	// sqlitePragma is WAL and a busy timeout, which every SQLite
	// connection of an app needs.
	sqlitePragma = "_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
)

var (
	orders      = sqlb.Table{Name: "shop_order"}
	orderID     = sqlb.Col[string](orders, "id")
	orderUserID = sqlb.Col[string](orders, "user_id")
	orderTotal  = sqlb.Col[int64](orders, "total_cents")
)

// shopContribution is the application's own module as auto mode takes it.
func shopContribution() migrate.Contribution {
	t := sqlite.CreateTable(orders).Columns([]ddl.ColumnSpec{
		ddl.Column(orderID).As(ddl.RawType[string]("TEXT")).NotNull(),
		ddl.Column(orderUserID).As(ddl.RawType[string]("TEXT")).NotNull(),
		ddl.Column(orderTotal).As(ddl.RawType[int64]("INTEGER")).NotNull().Default(0),
	}).Clause(sqlite.PrimaryKey(orderID))
	return migrate.Contribution{Owner: shopOwner, Generation: shopVersion, Tables: []migrate.Table{t}}
}

func main() {
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: dbFile}).EscapedPath()+"?"+sqlitePragma)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	a, err := newAuth(db)
	if err != nil {
		log.Fatal(err)
	}
	defer a.Close()
	ctx := context.Background()
	if err := migrateAll(ctx, db, a); err != nil {
		log.Fatal(err)
	}
	if err := a.RequireSchema(ctx); err != nil {
		log.Fatal(err)
	}
	log.Print("schema ok")
}

// newAuth wires auth with the application's ledger, so its status, checks
// and orphans read the ledger migrateAll writes.
func newAuth(db *sql.DB) (*auth.Auth, error) {
	return auth.New(
		auth.WithDB(db, sqlb.SQLiteDialect{}),
		auth.WithBaseURL(baseURL),
		auth.WithMigrationLedger(appLedger),
		auth.WithPlugins(email.New(email.Login(), email.Recover(), email.WithMailer(logMailer{})), password.New()),
	)
}

// migrateAll is the application's one migration call: its own module and
// every owner auth contributes, in one migrate.Auto on its own ledger and
// lock. Legacy carries auth's old ledger, so a database the numbered
// releases of auth migrated switches at its first run with nothing run
// again.
//
//ds:def id=oneledger-migrateall-3kq8wn5d owner=@khanakia stability=stable
func migrateAll(ctx context.Context, db *sql.DB, a *auth.Auth) error {
	authCfg, err := a.MigrateConfig()
	if err != nil {
		return err
	}
	authOwners, err := a.Contributions()
	if err != nil {
		return err
	}
	cfg := migrate.Config{
		Dialect: sqlb.SQLiteDialect{},
		Ledger:  migrate.LedgerConfig{Table: appLedger, Lock: migrate.LockConfig{Name: appLock}},
		Legacy:  authCfg.Legacy,
	}
	res, err := migrate.Auto(ctx, db, cfg, append([]migrate.Contribution{shopContribution()}, authOwners...)...)
	for _, c := range res.Applied {
		if c.Script != nil {
			log.Printf("migrated %s: %s", c.Owner, c.Object)
		}
	}
	return err
}

// logMailer prints mail instead of sending it.
type logMailer struct{}

// Send logs the message.
func (logMailer) Send(_ context.Context, m email.Mail) error {
	log.Printf("mail to=%s subject=%q", m.To, m.Subject)
	return nil
}
