package integration

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"sync"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/ubgo/auth"
	"github.com/ubgo/sqlb"
)

// mysqlDatabase creates a database of its own on the server of
// AUTH_TEST_MYSQL_DSN, opens it through the harness (tables reset), and drops
// it when the test ends.
func mysqlDatabase(t *testing.T, dsn, name string) *sql.DB {
	t.Helper()
	admin, _ := openMySQL(t, dsn)
	if _, err := admin.Exec("DROP DATABASE IF EXISTS " + name); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec("DROP DATABASE IF EXISTS " + name) })
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DBName = name
	db, _ := openMySQL(t, cfg.FormatDSN())
	return db
}

// TestLocks_MySQLMigrationLockIsPerDatabase: on MySQL, whose GET_LOCK names
// are the server's, Migrate's default lock is its own database's, so two
// databases on one server migrate at once, each trying the lock once
// (LockNoWait). The server-wide name every earlier release took is still
// taken, but only on a database the numbered releases migrated (it has the
// old ledger): a process holding that name keeps the new release out of such
// a database and nowhere else.
func TestLocks_MySQLMigrationLockIsPerDatabase(t *testing.T) {
	dsn := os.Getenv(EnvMySQLDSN)
	if dsn == "" {
		t.Skipf("set %s", EnvMySQLDSN)
	}
	ctx := context.Background()
	d := sqlb.MySQLDialect{}
	noWait := auth.WithMigrationLock(auth.LockConfig{Wait: auth.LockNoWait})
	app := func(db *sql.DB) *auth.Auth {
		return ddlApp(t, d, auth.WithDB(db, d), auth.WithTablePrefix(tablePrefix()), noWait)
	}
	left, right := mysqlDatabase(t, dsn, "auth_lock_left"), mysqlDatabase(t, dsn, "auth_lock_right")

	// Two databases at once, neither waiting.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, db := range []*sql.DB{left, right} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = app(db).Migrate(ctx)
		}()
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatalf("two databases migrating at once: %v", err)
	}

	// A process holding the old server-wide name: a database the numbered
	// releases migrated waits for it (here refused, LockNoWait), a fresh one
	// does not.
	holder, err := left.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	var got int
	if err := holder.QueryRowContext(ctx, "SELECT GET_LOCK('ubgo_auth_migrate', 0)").Scan(&got); err != nil || got != 1 {
		t.Fatalf("hold the old name: %d, %v", got, err)
	}
	old := mysqlDatabase(t, dsn, "auth_lock_old")
	legacyInstall(t, ctx, old, app(old))
	if _, err := app(old).Migrate(ctx); !errors.Is(err, auth.ErrLocked) {
		t.Fatalf("a database the numbered releases migrated, while the old name is held: %v, want ErrLocked", err)
	}
	fresh := mysqlDatabase(t, dsn, "auth_lock_fresh")
	if _, err := app(fresh).Migrate(ctx); err != nil {
		t.Fatalf("a fresh database while the old name is held: %v", err)
	}
	if _, err := holder.ExecContext(ctx, "SELECT RELEASE_LOCK('ubgo_auth_migrate')"); err != nil {
		t.Fatal(err)
	}
	if _, err := app(old).Migrate(ctx); err != nil {
		t.Fatalf("the switch once the old name is free: %v", err)
	}
	var free int
	if err := holder.QueryRowContext(ctx, "SELECT IS_FREE_LOCK('ubgo_auth_migrate')").Scan(&free); err != nil || free != 1 {
		t.Fatalf("the old name after the switch: free=%d, %v", free, err)
	}
}
