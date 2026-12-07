package authtest

import (
	"database/sql"
	"database/sql/driver"
	"testing"

	"github.com/ubgo/auth"
)

// OpenGuardedDB opens driverName on dsn, as sql.Open does, through an
// auth.PoolGuard, for a test that opens a pool of its own instead of the one
// New opens: an app built by its own constructor, or a pool passed to
// WithDB, which New never wraps. A statement that takes a second connection
// from the pool while the library's transaction for the same request holds
// one fails with auth.ErrSecondPoolConn; when the test ends the pool is
// closed and the test fails for every violation the guard kept, with the
// stack that names the hook. A driver that cannot be opened fails the test at
// once.
//
//ds:def id=authtest-openguardeddb-dk96v4nj owner=@khanakia stability=stable
func OpenGuardedDB(t testing.TB, driverName, dsn string) *sql.DB {
	t.Helper()
	db, g, err := wrappedDB(driverName, dsn, nil, true)
	if err != nil {
		t.Fatalf("authtest.OpenGuardedDB: open %s: %v (import the driver in the test)", driverName, err)
	}
	closeAtEnd(t, db, g)
	return db
}

// GuardDB is OpenGuardedDB for a connector the test built itself (a fault
// or race wrapper around DSNConnector, or a driver's own connector): it
// opens the pool on c through an auth.PoolGuard, closes it when the test
// ends and fails the test then for every violation. A nil c fails the test.
//
//ds:def id=authtest-guarddb-mhavmbr2 owner=@khanakia stability=stable
func GuardDB(t testing.TB, c driver.Connector) *sql.DB {
	t.Helper()
	if c == nil {
		t.Fatal("authtest.GuardDB: the connector is nil")
	}
	g := auth.NewPoolGuard(c)
	db := sql.OpenDB(g)
	closeAtEnd(t, db, g)
	return db
}

// closeAtEnd registers the end of a pool with the test: the test fails for
// every violation g kept (g may be nil), then db is closed.
func closeAtEnd(t testing.TB, db *sql.DB, g *auth.PoolGuard) {
	t.Cleanup(func() {
		if g != nil {
			for _, v := range g.Violations() {
				t.Errorf("authtest: %v\n%s", v, v.Stack)
			}
		}
		_ = db.Close()
	})
}
