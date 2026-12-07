package integration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/sqlb"
)

// guardPlugin has one Mutation whose body stands for an app's hook: it runs
// body inside the library's transaction.
type guardPlugin struct {
	op   *auth.Op[struct{}, auth.Done]
	body func(ctx context.Context) error
}

func newGuardPlugin() *guardPlugin {
	p := &guardPlugin{}
	p.op = auth.Define(auth.OpInfo{ID: "acme.guarded", Kind: auth.Mutation, Require: auth.Public, Path: "/guarded"},
		func(ctx context.Context, _ *auth.Call, _ struct{}) (auth.Done, error) {
			return auth.Done{OK: true}, p.body(ctx)
		})
	return p
}

func (p *guardPlugin) Name() string                 { return "acme" }
func (p *guardPlugin) Operations() []auth.Operation { return []auth.Operation{p.op} }

// queryer is what *sql.DB, *sql.Tx and auth.Conn's answer have in common.
type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func selectOneOn(ctx context.Context, q queryer) error {
	rows, err := q.QueryContext(ctx, "SELECT 1")
	if err != nil {
		return err
	}
	return rows.Close()
}

// TestPoolGuard_CatchesTheAppsOwnPoolInsideATransaction: a hook that reads,
// writes or begins a transaction through the app's own *sql.DB while the
// library's transaction for the request holds a connection fails at that
// statement with auth.ErrSecondPoolConn, and the harness's guard records
// it with the call and the hook's stack. The pool has connections to spare,
// so without the guard each of these would answer, and the deadlock would
// show only under load.
func TestPoolGuard_CatchesTheAppsOwnPoolInsideATransaction(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		g := poolGuard(t, e.db)
		p := newGuardPlugin()
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), p)
		for _, tc := range []struct {
			call auth.PoolCall
			body func(ctx context.Context) error
		}{
			{auth.PoolCallQuery, func(ctx context.Context) error { return selectOneOn(ctx, a.DB()) }},
			{auth.PoolCallExec, func(ctx context.Context) error {
				_, err := a.DB().ExecContext(ctx, "SELECT 1")
				return err
			}},
			{auth.PoolCallBegin, func(ctx context.Context) error {
				tx, err := a.DB().BeginTx(ctx, nil)
				if err != nil {
					return err
				}
				return tx.Rollback()
			}},
		} {
			t.Run(string(tc.call), func(t *testing.T) {
				p.body = tc.body
				_, err := p.op.Call(anon(a), struct{}{})
				if !errors.Is(err, auth.ErrSecondPoolConn) {
					t.Fatalf("call = %v, want auth.ErrSecondPoolConn", err)
				}
				got := g.Violations()
				g.Reset()
				if len(got) != 1 || got[0].Call != tc.call {
					t.Fatalf("violations = %+v, want one %q", got, tc.call)
				}
				if got[0].Stack == "" {
					t.Fatal("the violation carries no stack to find the hook by")
				}
			})
		}
	})
}

// TestPoolGuard_PassesTheTransactionsOwnConnection: reads and writes through
// auth.Conn(ctx), a.One, a nested a.Tx and the library's own Go API inside
// the transaction run on the connection that holds it, and the guard stays
// quiet.
func TestPoolGuard_PassesTheTransactionsOwnConnection(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		g := poolGuard(t, e.db)
		p := newGuardPlugin()
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), p)
		p.body = func(ctx context.Context) error {
			conn, err := a.Conn(ctx)
			if err != nil {
				return err
			}
			if err := selectOneOn(ctx, conn); err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx, "SELECT 1"); err != nil {
				return err
			}
			var n int64
			if err := a.One(ctx, a.Select().Columns(sqlb.Bind(sqlb.Count(), &n)).From(auth.TableSession)); err != nil {
				return err
			}
			if err := a.Tx(ctx, func(ctx context.Context, tx *sql.Tx) error { return selectOneOn(ctx, tx) }); err != nil {
				return err
			}
			_, err = a.CreateUser(ctx, auth.NewUser{Name: "Alice"})
			return err
		}
		if _, err := p.op.Call(anon(a), struct{}{}); err != nil {
			t.Fatalf("call: %v", err)
		}
		if v := g.Violations(); len(v) != 0 {
			t.Fatalf("violations = %+v, want none", v)
		}
	})
}

// TestPoolGuard_ConcurrentRequestsAreNotOneRequest: requests that each hold
// their own transaction, and reads with no transaction in their context,
// running at the same moment on one pool, take several connections at once
// and are not flagged: only a context that carries another connection's
// transaction is.
func TestPoolGuard_ConcurrentRequestsAreNotOneRequest(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		const n = 4
		g := poolGuard(t, e.db)
		p := newGuardPlugin()
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), p)
		// Every call holds its transaction until all n are open, so the
		// pool really has n transactions and n pool reads at once.
		var arrived sync.WaitGroup
		arrived.Add(2 * n)
		wait := func() {
			arrived.Done()
			done := make(chan struct{})
			go func() { arrived.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
			}
		}
		p.body = func(ctx context.Context) error {
			conn, err := a.Conn(ctx)
			if err != nil {
				return err
			}
			wait()
			return selectOneOn(ctx, conn)
		}
		errs := make([]error, 2*n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, errs[i] = p.op.Call(anon(a), struct{}{})
			}()
			go func() {
				defer wg.Done()
				wait()
				errs[n+i] = selectOneOn(context.Background(), a.DB())
			}()
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("call %d: %v", i, err)
			}
		}
		if v := g.Violations(); len(v) != 0 {
			t.Fatalf("violations = %+v, want none", v)
		}
	})
}

// TestPoolGuard_ForgetsATransactionThatEnded: once the library's transaction
// committed or rolled back, its connection is back in the pool, so a context
// that still carries it (an AfterTx function, a goroutine that outlived the
// call) may use the pool, as AfterTx's own doc says it must.
func TestPoolGuard_ForgetsATransactionThatEnded(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		g := poolGuard(t, e.db)
		p := newGuardPlugin()
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), p)
		for _, fail := range []bool{false, true} {
			var kept context.Context
			var afterTx error
			p.body = func(ctx context.Context) error {
				kept = ctx
				a.AfterTx(ctx, func(ctx context.Context) { afterTx = selectOneOn(ctx, a.DB()) })
				if fail {
					return errors.New("acme: refused")
				}
				return nil
			}
			_, _ = p.op.Call(anon(a), struct{}{})
			if afterTx != nil {
				t.Fatalf("AfterTx reading through the pool (failed call %v): %v", fail, afterTx)
			}
			// Two connections held at once: at most one of them is the one
			// that held the transaction, so the other is a second
			// connection the guard would flag if it had not forgotten it.
			for i, c := range twoConns(t, a.DB()) {
				if err := selectOneOn(kept, c); err != nil {
					t.Fatalf("connection %d, a read with the ended transaction's context (failed call %v): %v", i, fail, err)
				}
			}
		}
		if v := g.Violations(); len(v) != 0 {
			t.Fatalf("violations = %+v, want none", v)
		}
	})
}

// TestPoolGuard_ReportOnlyAndAnotherPool: a report-only guard lets the
// statement run and hands every violation to OnViolation; a second pool with
// a guard of its own (another database the hook reads) is not this pool and
// is not flagged.
func TestPoolGuard_ReportOnlyAndAnotherPool(t *testing.T) {
	dir := t.TempDir()
	var seen []auth.PoolViolation
	db, g, err := auth.OpenGuardedDB("sqlite", sqliteDSN(filepath.Join(dir, "auth.db"), sqlitePragmas),
		auth.PoolGuardReportOnly(), auth.PoolGuardOnViolation(func(v auth.PoolViolation) { seen = append(seen, v) }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	other := openGuarded(t, "sqlite", sqliteDSN(filepath.Join(dir, "other.db"), sqlitePragmas))
	e := newEnv(t, auth.EngineSQLite, db, sqlb.SQLiteDialect{})
	p := newGuardPlugin()
	a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), p)

	p.body = func(ctx context.Context) error { return selectOneOn(ctx, other) }
	if _, err := p.op.Call(anon(a), struct{}{}); err != nil {
		t.Fatalf("reading another pool: %v", err)
	}
	if v := g.Violations(); len(v) != 0 {
		t.Fatalf("another pool flagged: %+v", v)
	}

	p.body = func(ctx context.Context) error { return selectOneOn(ctx, a.DB()) }
	if _, err := p.op.Call(anon(a), struct{}{}); err != nil {
		t.Fatalf("report-only guard failed the statement: %v", err)
	}
	if v := g.Violations(); len(v) != 1 || v[0].Call != auth.PoolCallQuery {
		t.Fatalf("violations = %+v, want one query", v)
	}
	if len(seen) != 1 || seen[0].Call != auth.PoolCallQuery {
		t.Fatalf("OnViolation saw %+v, want one query", seen)
	}
}

// twoConns holds two connections of db at once, closed when the test ends.
func twoConns(t *testing.T, db *sql.DB) []*sql.Conn {
	t.Helper()
	var out []*sql.Conn
	for range 2 {
		c, err := db.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		out = append(out, c)
	}
	return out
}

// endTB is a testing.TB that keeps the Cleanup functions and the Errorf
// messages, so a test can end an authtest.Env on purpose and read what the
// harness reported at its end.
type endTB struct {
	testing.TB
	cleanups []func()
	errs     []string
}

func (e *endTB) Helper()                   {}
func (e *endTB) Cleanup(fn func())         { e.cleanups = append(e.cleanups, fn) }
func (e *endTB) Errorf(f string, a ...any) { e.errs = append(e.errs, fmt.Sprintf(f, a...)) }

// end runs the Cleanup functions last first, as testing does, and returns
// what they reported.
func (e *endTB) end() []string {
	for i := len(e.cleanups) - 1; i >= 0; i-- {
		e.cleanups[i]()
	}
	e.cleanups = nil
	return e.errs
}

// TestAuthtest_GuardsItsPoolByDefault: authtest.New opens its SQLite through
// an auth.PoolGuard unless the test opts out, so a hook that reads the app's
// own pool inside the library's transaction fails at that statement with
// auth.ErrSecondPoolConn and fails the test when it ends, with no option
// given. WithoutPoolGuard turns the guard off for a test that takes the
// second connection on purpose; Env.PoolGuard.Reset lets a test that
// asserts the violation end clean; a WithDB pool is the test's own and is
// left as the test opened it, and authtest.OpenGuardedDB and GuardDB give a
// pool the test opens itself the same guard and the same failure at its end.
func TestAuthtest_GuardsItsPoolByDefault(t *testing.T) {
	newEnv := func(tb testing.TB, p *guardPlugin, opts ...authtest.Option) *authtest.Env {
		return authtest.New(tb, append(opts, authtest.WithPlugins(func(e *authtest.Env) []auth.Plugin {
			return append(harnessPlugins(e), p)
		}))...)
	}
	// readOwnPool makes the plugin's hook read e.DB, the app's own pool,
	// instead of auth.Conn(ctx), and runs it.
	readOwnPool := func(e *authtest.Env, p *guardPlugin) error {
		p.body = func(ctx context.Context) error { return selectOneOn(ctx, e.DB) }
		_, err := p.op.Call(anon(e.Auth), struct{}{})
		return err
	}

	t.Run("guarded with no option", func(t *testing.T) {
		tb := &endTB{TB: t}
		p := newGuardPlugin()
		e := newEnv(tb, p)
		if e.PoolGuard == nil {
			t.Fatal("Env.PoolGuard is nil: New did not guard its pool")
		}
		if err := readOwnPool(e, p); !errors.Is(err, auth.ErrSecondPoolConn) {
			t.Fatalf("hook on the app's own pool: %v, want auth.ErrSecondPoolConn", err)
		}
		if errs := tb.end(); len(errs) != 1 || !strings.Contains(errs[0], auth.ErrSecondPoolConn.Error()) {
			t.Fatalf("at the end the harness reported %q, want one violation", errs)
		}
	})

	t.Run("Reset ends clean", func(t *testing.T) {
		tb := &endTB{TB: t}
		p := newGuardPlugin()
		e := newEnv(tb, p)
		if err := readOwnPool(e, p); !errors.Is(err, auth.ErrSecondPoolConn) {
			t.Fatalf("hook on the app's own pool: %v, want auth.ErrSecondPoolConn", err)
		}
		e.PoolGuard.Reset()
		if errs := tb.end(); len(errs) != 0 {
			t.Fatalf("after Reset the harness reported %q", errs)
		}
	})

	t.Run("WithoutPoolGuard", func(t *testing.T) {
		tb := &endTB{TB: t}
		p := newGuardPlugin()
		e := newEnv(tb, p, authtest.WithoutPoolGuard())
		if e.PoolGuard != nil {
			t.Fatal("Env.PoolGuard is set under WithoutPoolGuard")
		}
		if err := readOwnPool(e, p); err != nil {
			t.Fatalf("hook on the app's own pool, unguarded: %v", err)
		}
		if errs := tb.end(); len(errs) != 0 {
			t.Fatalf("unguarded, the harness reported %q", errs)
		}
	})

	t.Run("OpenGuardedDB and GuardDB guard a pool the test opens", func(t *testing.T) {
		for name, open := range map[string]func(tb testing.TB) *sql.DB{
			"OpenGuardedDB": func(tb testing.TB) *sql.DB {
				return authtest.OpenGuardedDB(tb, "sqlite", sqliteDSN(filepath.Join(t.TempDir(), "own.db"), sqlitePragmas))
			},
			"GuardDB": func(tb testing.TB) *sql.DB {
				probe, err := sql.Open("sqlite", "")
				if err != nil {
					t.Fatal(err)
				}
				defer probe.Close()
				return authtest.GuardDB(tb, authtest.DSNConnector(probe.Driver(), sqliteDSN(filepath.Join(t.TempDir(), "own.db"), sqlitePragmas)))
			},
		} {
			tb := &endTB{TB: t}
			p := newGuardPlugin()
			e := newEnv(tb, p, authtest.WithDB(open(tb), sqlb.SQLiteDialect{}))
			if err := readOwnPool(e, p); !errors.Is(err, auth.ErrSecondPoolConn) {
				t.Fatalf("%s: hook on the app's own pool: %v, want auth.ErrSecondPoolConn", name, err)
			}
			if errs := tb.end(); len(errs) != 1 || !strings.Contains(errs[0], auth.ErrSecondPoolConn.Error()) {
				t.Fatalf("%s: at the end the helper reported %q, want one violation", name, errs)
			}
		}
		if msg := fails(t, func(tb testing.TB) { authtest.OpenGuardedDB(tb, "no-such-driver", "x") }); !strings.Contains(msg, "import the driver") {
			t.Fatalf("OpenGuardedDB on an unknown driver: %q", msg)
		}
		if msg := fails(t, func(tb testing.TB) { authtest.GuardDB(tb, nil) }); !strings.Contains(msg, "connector is nil") {
			t.Fatalf("GuardDB(nil): %q", msg)
		}
	})

	t.Run("WithDB is the test's own pool", func(t *testing.T) {
		db, err := sql.Open("sqlite", sqliteDSN(filepath.Join(t.TempDir(), "own.db"), sqlitePragmas))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		for _, opts := range [][]authtest.Option{
			{authtest.WithDB(db, sqlb.SQLiteDialect{})},
			{authtest.WithDB(db, sqlb.SQLiteDialect{}), authtest.WithoutPoolGuard()},
		} {
			tb := &endTB{TB: t}
			p := newGuardPlugin()
			e := newEnv(tb, p, opts...)
			if e.PoolGuard != nil || e.DB != db {
				t.Fatalf("WithDB: PoolGuard=%v, DB replaced=%v", e.PoolGuard, e.DB != db)
			}
			if err := readOwnPool(e, p); err != nil {
				t.Fatalf("hook on the WithDB pool: %v", err)
			}
			if errs := tb.end(); len(errs) != 0 {
				t.Fatalf("WithDB: the harness reported %q", errs)
			}
		}
	})
}
