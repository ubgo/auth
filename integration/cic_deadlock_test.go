package integration

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
)

// A process starting Migrate, or SweepIfDue, while another process holds the
// same key and runs CREATE INDEX CONCURRENTLY under it: an app's own
// migration tool, a plugin's, or sqlb's contrib/migrate ledger named the
// same. The concurrent build waits, near its end, for every transaction
// whose snapshot is older than its own. A waiter blocked in a lock statement
// (pg_advisory_xact_lock in its transaction, or pg_advisory_lock outside
// one) holds a snapshot for as long as it is blocked, so it was waited for
// by the build it was waiting for: Postgres reported "deadlock detected"
// (40P01) and left the index invalid. A waiter now waits between single
// tries that hold nothing, so the build never waits on it.
//
// The order is held, not raced: a third connection holds a row lock on the
// table, so the build provably stops in its first phase; the waiter is then
// started and observed waiting for the key in pg_stat_activity; only then is
// the row lock released and the build let through to the phase that waited
// on the waiter.

// TestLocks_PostgresConcurrentIndexWithAProcessWaiting runs the scenario for
// Migrate under both Postgres lock kinds and for SweepIfDue under the
// default.
func TestLocks_PostgresConcurrentIndexWithAProcessWaiting(t *testing.T) {
	dsn := os.Getenv(EnvPostgresDSN)
	if dsn == "" {
		t.Skipf("SKIP postgres: set %s (task test:engines does)", EnvPostgresDSN)
	}
	for _, tc := range []struct {
		name string
		key  string
		opts []auth.Option
		run  func(ctx context.Context, a *auth.Auth) error
		// migrated runs Migrate before the scenario, which the sweep needs.
		migrated bool
	}{
		{"migrate, transaction lock", "ubgo_auth_migrate", nil, migrateRun, false},
		{"migrate, session lock", "ubgo_auth_migrate", []auth.Option{auth.WithMigrationLock(auth.LockConfig{Kind: auth.LockSession})}, migrateRun, false},
		{"sweep, transaction lock", "ubgo_auth_sweep", nil, sweepRun, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			concurrentIndexWithAWaiter(t, dsn, tc.key, tc.opts, tc.run, tc.migrated)
		})
	}
}

// migrateRun is the waiting process's Migrate, which must apply everything:
// it makes changes on the empty database, and nothing is pending after it.
func migrateRun(ctx context.Context, a *auth.Auth) error {
	got, err := a.Migrate(ctx)
	if err != nil {
		return err
	}
	st, err := a.MigrationStatus(ctx)
	if err != nil {
		return err
	}
	if len(got) == 0 || len(st) != 0 {
		return fmt.Errorf("applied %d changes, %d still pending", len(got), len(st))
	}
	return nil
}

// sweepRun is the waiting process's SweepIfDue, which must sweep.
func sweepRun(ctx context.Context, a *auth.Auth) error {
	out, err := a.SweepIfDue(ctx, 0, time.Hour)
	if err != nil {
		return err
	}
	if !out.Ran {
		return fmt.Errorf("the sweep did not run: %+v", out)
	}
	return nil
}

// withAppName returns dsn with application_name set, so the waiter's
// connections can be found in pg_stat_activity.
func withAppName(t *testing.T, dsn, name string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme == "" {
		t.Fatalf("%s must be a URL DSN: %v", EnvPostgresDSN, err)
	}
	q := u.Query()
	q.Set("application_name", name)
	u.RawQuery = q.Encode()
	return u.String()
}

func concurrentIndexWithAWaiter(t *testing.T, dsn, key string, opts []auth.Option, run func(context.Context, *auth.Auth) error, migrateFirst bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	db, _ := openPostgres(t, dsn)
	// openPostgres resets the library's tables only; these are the test's.
	drop := func() { _, _ = db.Exec("DROP TABLE IF EXISTS widgets_items, widgets_gate, widgets_after_gate") }
	drop()
	t.Cleanup(drop)
	makeGate(t, db)
	if migrateFirst {
		a, adb := poolerAuth(t, dsn, false)
		if _, err := a.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		_ = a.Close()
		_ = adb.Close()
	}
	if _, err := db.Exec("CREATE TABLE widgets_items (id INTEGER, n INTEGER)"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO widgets_items SELECT g, g FROM generate_series(1, 1000) g"); err != nil {
		t.Fatal(err)
	}

	// The other process: it holds the key, as a migration tool holds it
	// around a migration that cannot run in a transaction, and builds an
	// index concurrently under it.
	holder, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Close() }()
	var holderPID int
	if err := holder.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&holderPID); err != nil {
		t.Fatal(err)
	}
	if _, err := holder.ExecContext(ctx, "SELECT pg_advisory_lock($1)", auth.AdvisoryKey(key)); err != nil {
		t.Fatal(err)
	}

	// The row lock that stops the build in its first phase.
	hold, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback() }()
	if _, err := hold.Exec("INSERT INTO widgets_items VALUES (0, 0)"); err != nil {
		t.Fatal(err)
	}

	build := make(chan error, 1)
	go func() {
		_, err := holder.ExecContext(ctx, "CREATE INDEX CONCURRENTLY widgets_items_n ON widgets_items (n)")
		build <- err
	}()
	// waitUntil polls pg_stat_activity until cond holds; done is a result
	// that must not arrive first.
	waitUntil := func(what, cond string, arg any, done chan error) {
		t.Helper()
		giveUp := time.Now().Add(15 * time.Second)
		for {
			var ok bool
			if err := db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE "+cond+")", arg).Scan(&ok); err != nil {
				t.Fatal(err)
			}
			if ok {
				return
			}
			select {
			case err := <-done:
				t.Fatalf("%s returned before it was seen waiting: %v", what, err)
			default:
			}
			if time.Now().After(giveUp) {
				t.Fatalf("%s never reached the expected state", what)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	waitUntil("the build", "pid = $1 AND wait_event_type = 'Lock' AND query ILIKE 'CREATE INDEX CONCURRENTLY%'", holderPID, build)

	// The waiting process starts and waits for the key. It is seen either
	// blocked on the advisory lock inside a statement, the old behaviour, or
	// as having made an attempt on it: the trying statement, or the rollback
	// that ends a failed attempt's transaction.
	const app = "widgets_waiter"
	a, adb := poolerAuth(t, withAppName(t, dsn, app), false, opts...)
	defer func() { _ = a.Close(); _ = adb.Close() }()
	waiter := make(chan error, 1)
	go func() { waiter <- run(ctx, a) }()
	waitUntil("the waiter", "application_name = $1 AND (wait_event = 'advisory' OR query ILIKE '%pg_try_advisory%' OR query ILIKE 'rollback%')", app, waiter)

	// Let the build through: it must finish while the waiter still waits.
	if err := hold.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-build:
		if err != nil {
			t.Fatalf("the concurrent build, with a process waiting for its key: %v", err)
		}
	case err := <-waiter:
		t.Fatalf("the waiter returned while the key was held: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("the concurrent build did not finish")
	}
	var valid bool
	if err := db.QueryRow("SELECT indisvalid FROM pg_index WHERE indexrelid = 'widgets_items_n'::regclass").Scan(&valid); err != nil {
		t.Fatalf("the index: %v", err)
	}
	if !valid {
		t.Error("the index was left invalid")
	}

	// The other process is done: the waiter gets the key and runs.
	if _, err := holder.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", auth.AdvisoryKey(key)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-waiter:
		if err != nil {
			t.Fatalf("the waiter, once the key was free: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the waiter did not finish")
	}
	var held []string
	rows, err := db.Query("SELECT pid::text || ' ' || granted::text FROM pg_locks WHERE locktype = 'advisory'")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		held = append(held, s)
	}
	_ = rows.Close()
	if len(held) != 0 {
		t.Errorf("advisory locks left held: %s", strings.Join(held, ", "))
	}
}
