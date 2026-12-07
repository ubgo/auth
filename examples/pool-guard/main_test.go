package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/sqlb"
)

const (
	alice  = "alice@example.com"
	secret = "correct horse battery"
)

// ownPoolSignInLog is the mistake: the same hook reading through the app's
// own *sql.DB. Inside the sign-in's transaction that read takes a second
// connection from the pool. (A write there would block on SQLite's write
// lock as well, which is the deadlock itself.)
//
//ds:def id=poolguard-ownpoolsigninlog-2wq9kn5m owner=@khanakia stability=stable
func ownPoolSignInLog(a *app, db *sql.DB) auth.OperationHook {
	return auth.OperationHook{
		Match: []auth.EndpointID{password.EndpointSignIn},
		After: func(ctx context.Context, _ *auth.Call, _ any) error {
			var before int
			if err := db.QueryRowContext(ctx, countSignIns).Scan(&before); err != nil {
				return err
			}
			conn, err := a.auth.Conn(ctx)
			if err != nil {
				return err
			}
			_, err = conn.ExecContext(ctx, insertSignIn, a.auth.Now())
			return err
		},
	}
}

// newEnv builds the app on the harness with hook (nil: the app's own) and
// the given harness options, creates the app's table and signs alice up.
func newEnv(t *testing.T, hook func(a *app, db *sql.DB) auth.OperationHook, opts ...authtest.Option) (*authtest.Env, *authtest.Browser) {
	t.Helper()
	a := &app{}
	var e *authtest.Env
	hooks := auth.WithOperationHooks(auth.OperationHook{
		Match: []auth.EndpointID{password.EndpointSignIn},
		After: func(ctx context.Context, c *auth.Call, out any) error { return hook(a, e.DB).After(ctx, c, out) },
	})
	opts = append(opts, authtest.WithOptions(hooks), authtest.WithPlugins(func(e *authtest.Env) []auth.Plugin { return plugins(e.Mail) }))
	e = authtest.New(t, opts...)
	a.auth = e.Auth
	if _, err := e.DB.Exec(createSignInLog); err != nil {
		t.Fatal(err)
	}
	b := e.Browser(newHandler(e.Auth))
	b.Post("/auth/password/sign-up", map[string]string{"identifier": alice, "password": secret}).Expect(http.StatusOK)
	return e, b
}

// signInLogRows counts the app's sign-in log.
func signInLogRows(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM app_sign_in_log`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestPoolGuard_TheAppsHookPasses: the hook writes through Conn(ctx), so the
// guard authtest puts on the pool sees nothing, and the row is written.
//
//ds:def id=testpoolguard-theappshookpasses-5kw8nq2v owner=@khanakia stability=stable
func TestPoolGuard_TheAppsHookPasses(t *testing.T) {
	e, b := newEnv(t, func(a *app, _ *sql.DB) auth.OperationHook { return a.signInLog() })
	b.Post("/auth/password/sign-in", map[string]string{"identifier": alice, "password": secret}).Expect(http.StatusOK)
	if n := signInLogRows(t, e.DB); n != 1 {
		t.Fatalf("sign-in log rows = %d, want 1", n)
	}
	if v := e.PoolGuard.Violations(); len(v) != 0 {
		t.Fatalf("violations = %+v", v)
	}
}

// TestPoolGuard_AHookOnTheAppsOwnPoolFails: the same hook on the app's own
// pool fails the sign-in at its statement in a test, with one sign-in and a
// pool with connections to spare, and leaves no session and no row.
//
//ds:def id=testpoolguard-ahookontheappsownpoolfails-8vn3kq7w owner=@khanakia stability=stable
func TestPoolGuard_AHookOnTheAppsOwnPoolFails(t *testing.T) {
	e, b := newEnv(t, ownPoolSignInLog)
	b.Post("/auth/password/sign-in", map[string]string{"identifier": alice, "password": secret}).Expect(http.StatusInternalServerError)
	v := e.PoolGuard.Violations()
	if len(v) != 1 || v[0].Call != auth.PoolCallQuery || !errors.Is(v[0], auth.ErrSecondPoolConn) {
		t.Fatalf("violations = %+v, want the hook's query", v)
	}
	if n := signInLogRows(t, e.DB); n != 0 {
		t.Fatalf("sign-in log rows = %d, want 0: the sign-in rolled back", n)
	}
	e.PoolGuard.Reset() // provoked on purpose; the harness would fail the test at its end
}

// TestPoolGuard_StagingReportsAndAnswers: the staging pool (openPool with
// staging set) lets the same mistake run and records it, so the server keeps
// answering and the log names the code to fix.
//
//ds:def id=testpoolguard-stagingreportsandanswers-3mq7wk4n owner=@khanakia stability=stable
func TestPoolGuard_StagingReportsAndAnswers(t *testing.T) {
	db, guard, err := openPool("sqlite", sqliteDSN(filepath.Join(t.TempDir(), dbFile)), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	e, b := newEnv(t, ownPoolSignInLog, authtest.WithDB(db, sqlb.SQLiteDialect{}))

	b.Post("/auth/password/sign-in", map[string]string{"identifier": alice, "password": secret}).Expect(http.StatusOK)
	if n := signInLogRows(t, e.DB); n != 1 {
		t.Fatalf("sign-in log rows = %d, want 1", n)
	}
	if v := guard.Violations(); len(v) != 1 || v[0].Stack == "" {
		t.Fatalf("violations = %+v, want one with its stack", v)
	}
}
