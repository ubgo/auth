package auth

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"

	"github.com/ubgo/sqlb"
)

// guardedScriptAuth wires an Auth on the script database through a PoolGuard.
func guardedScriptAuth(t *testing.T, opts ...PoolGuardOption) (*Auth, *sql.DB, *PoolGuard) {
	t.Helper()
	g := NewPoolGuard(&script{}, opts...)
	db := sql.OpenDB(g)
	t.Cleanup(func() { db.Close() })
	a, err := New(WithDB(db, sqlb.PostgresDialect{}), WithPlugins(scriptSignIn{}))
	if err != nil {
		t.Fatal(err)
	}
	return a, db, g
}

// TestPoolGuard_InsideTxOnTheScriptDatabase runs the guard with no database
// server: inside a.Tx the pool's own handle fails for every call kind, the
// transaction's handle and the pool outside the transaction pass, and the
// transaction is forgotten once it ends.
func TestPoolGuard_InsideTxOnTheScriptDatabase(t *testing.T) {
	ctx := context.Background()
	a, db, g := guardedScriptAuth(t)
	var kept context.Context
	err := a.Tx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		kept = ctx
		if _, err := tx.QueryContext(ctx, "SELECT 1"); err != nil {
			return err
		}
		conn, err := a.Conn(ctx)
		if err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, "SELECT 1"); err != nil {
			return err
		}
		if _, err := db.QueryContext(context.Background(), "SELECT 1"); err != nil {
			return err
		}
		if _, err := db.QueryContext(ctx, "SELECT 1"); !errors.Is(err, ErrSecondPoolConn) {
			t.Errorf("query on the pool: %v", err)
		}
		if _, err := db.ExecContext(ctx, "SELECT 1"); !errors.Is(err, ErrSecondPoolConn) {
			t.Errorf("exec on the pool: %v", err)
		}
		if _, err := db.BeginTx(ctx, nil); !errors.Is(err, ErrSecondPoolConn) {
			t.Errorf("begin on the pool: %v", err)
		}
		c, err := db.Conn(context.Background())
		if err != nil {
			return err
		}
		defer c.Close()
		if _, err := c.PrepareContext(ctx, "SELECT 1"); !errors.Is(err, ErrSecondPoolConn) {
			t.Errorf("prepare on a pool connection: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var calls []PoolCall
	for _, v := range g.Violations() {
		calls = append(calls, v.Call)
		if v.Stack == "" || v.Error() == "" {
			t.Errorf("violation %+v has no stack or message", v)
		}
	}
	want := []PoolCall{PoolCallQuery, PoolCallExec, PoolCallBegin, PoolCallPrepare}
	if len(calls) != len(want) {
		t.Fatalf("violations = %v, want %v", calls, want)
	}
	for i := range want {
		if calls[i] != want[i] {
			t.Fatalf("violations = %v, want %v", calls, want)
		}
	}
	g.Reset()
	// Two connections at once: one of them is not the one that held the
	// transaction, and would be flagged if the guard still held it.
	for range 2 {
		c, err := db.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		rows, err := c.QueryContext(kept, "SELECT 1")
		if err != nil {
			t.Fatalf("the ended transaction's context on the pool: %v", err)
		}
		_ = rows.Close()
	}
	if v := g.Violations(); len(v) != 0 {
		t.Fatalf("after Reset and the end of the transaction: %+v", v)
	}
}

// TestPoolGuard_ReportOnlyRunsTheStatement: a report-only guard records and
// calls OnViolation, and the statement runs, a transaction begun inside
// another included.
func TestPoolGuard_ReportOnlyRunsTheStatement(t *testing.T) {
	var seen int
	a, db, g := guardedScriptAuth(t, PoolGuardReportOnly(), PoolGuardOnViolation(func(PoolViolation) { seen++ }))
	err := a.Tx(context.Background(), func(ctx context.Context, _ *sql.Tx) error {
		if _, err := db.QueryContext(ctx, "SELECT 1"); err != nil {
			return err
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		return tx.Commit()
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen != 2 || len(g.Violations()) != 2 {
		t.Fatalf("OnViolation saw %d, Violations %d; want 2 and 2", seen, len(g.Violations()))
	}
}

// TestPoolGuard_KeepsAtMostMaxPoolViolations bounds what a report-only guard
// left on keeps.
func TestPoolGuard_KeepsAtMostMaxPoolViolations(t *testing.T) {
	a, db, g := guardedScriptAuth(t, PoolGuardReportOnly())
	err := a.Tx(context.Background(), func(ctx context.Context, _ *sql.Tx) error {
		for range MaxPoolViolations + 5 {
			if _, err := db.ExecContext(ctx, "SELECT 1"); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(g.Violations()); n != MaxPoolViolations {
		t.Fatalf("kept %d violations, want %d", n, MaxPoolViolations)
	}
}

// plainConn implements only driver.Conn, the way an old driver does.
type plainConn struct{}

func (plainConn) Prepare(string) (driver.Stmt, error) { return plainStmt{}, nil }
func (plainConn) Close() error                        { return nil }
func (plainConn) Begin() (driver.Tx, error)           { return nil, errScript }

type plainStmt struct{}

func (plainStmt) Close() error                               { return nil }
func (plainStmt) NumInput() int                              { return -1 }
func (plainStmt) Exec([]driver.Value) (driver.Result, error) { return driver.RowsAffected(1), nil }
func (plainStmt) Query([]driver.Value) (driver.Rows, error)  { return &scriptRows{}, nil }

// plainDriver opens plainConn; plainCtxDriver adds a connector constructor.
type (
	plainDriver    struct{ openErr error }
	plainCtxDriver struct{ plainDriver }
)

func (d plainDriver) Open(string) (driver.Conn, error) {
	if d.openErr != nil {
		return nil, d.openErr
	}
	return plainConn{}, nil
}

func (d plainCtxDriver) OpenConnector(dsn string) (driver.Connector, error) {
	if dsn == "bad" {
		return nil, errScript
	}
	return dsnConnector{d: d, dsn: dsn}, nil
}

func init() {
	sql.Register("auth-poolguard-plain", plainDriver{})
	sql.Register("auth-poolguard-ctx", plainCtxDriver{})
	sql.Register("auth-poolguard-broken", plainDriver{openErr: errScript})
}

// TestPoolGuard_DriverWithoutContextInterfaces: a wrapped driver that lacks
// the context interfaces behaves as it would unwrapped (statements go
// through Prepare; Ping, ResetSession, IsValid and argument checks take
// database/sql's defaults), except a transaction, which the guard cannot
// follow without ConnBeginTx and refuses by name.
func TestPoolGuard_DriverWithoutContextInterfaces(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"auth-poolguard-plain", "auth-poolguard-ctx"} {
		db, g, err := OpenGuardedDB(name, "")
		if err != nil {
			t.Fatal(err)
		}
		if g.Driver() == nil {
			t.Fatal("no driver")
		}
		if err := db.PingContext(ctx); err != nil {
			t.Fatalf("%s ping: %v", name, err)
		}
		if _, err := db.ExecContext(ctx, "x", 1); err != nil {
			t.Fatalf("%s exec: %v", name, err)
		}
		rows, err := db.QueryContext(ctx, "x", "a")
		if err != nil {
			t.Fatalf("%s query: %v", name, err)
		}
		_ = rows.Close()
		if _, err := db.BeginTx(ctx, nil); !errors.Is(err, errGuardNoBeginTx) {
			t.Fatalf("%s begin: %v", name, err)
		}
		_ = db.Close()
	}
	if _, _, err := OpenGuardedDB("auth-poolguard-no-such-driver", ""); err == nil {
		t.Fatal("an unregistered driver opened")
	}
	if _, _, err := OpenGuardedDB("auth-poolguard-ctx", "bad"); !errors.Is(err, errScript) {
		t.Fatalf("a failing connector constructor: %v", err)
	}
	db, _, err := OpenGuardedDB("auth-poolguard-broken", "")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.PingContext(ctx); !errors.Is(err, errScript) {
		t.Fatalf("a failing connect: %v", err)
	}
}
