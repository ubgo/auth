package integration

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/organization"
)

// lockedCounter is a table of one row a test increments with a read, a
// pause and a write: two increments that overlap lose one, so the final
// count shows whether the runs were serialized.
func lockedCounter(t *testing.T, db *sql.DB, table string) {
	t.Helper()
	for _, q := range []string{
		"DROP TABLE IF EXISTS " + table,
		"CREATE TABLE " + table + " (id INT NOT NULL PRIMARY KEY, n INT NOT NULL)",
		"INSERT INTO " + table + " (id, n) VALUES (1, 0)",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

// incrementLocked runs one increment of table's counter under a's LockedTx.
func incrementLocked(ctx context.Context, a *auth.Auth, c auth.LockConfig, table string) error {
	return a.LockedTx(ctx, c, func(ctx context.Context, tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT n FROM "+table+" WHERE id = 1").Scan(&n); err != nil {
			return err
		}
		time.Sleep(15 * time.Millisecond)
		_, err := tx.ExecContext(ctx, fmt.Sprintf("UPDATE %s SET n = %d WHERE id = 1", table, n+1))
		return err
	})
}

// TestLockedTx_SerializesRuns runs eight increments at once through four
// instances on one database: each must see the one before it, on every
// engine. Without the lock the increments overlap: lost updates on Postgres
// and MySQL, "database is locked" on SQLite.
func TestLockedTx_SerializesRuns(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		auths := make([]*auth.Auth, 4)
		for i := range auths {
			auths[i] = e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin())
		}
		table := tbl("widgets_counter")
		lockedCounter(t, e.db, table)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		const runs = 8
		start := make(chan struct{})
		errs := make(chan error, runs)
		var wg sync.WaitGroup
		for i := range runs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				errs <- incrementLocked(ctx, auths[i%len(auths)], auth.LockConfig{Name: "widgets_counter"}, table)
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("an increment failed: %v", err)
			}
		}
		var n int
		if err := e.db.QueryRow("SELECT n FROM " + table + " WHERE id = 1").Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != runs {
			t.Fatalf("counter = %d after %d locked increments: runs overlapped", n, runs)
		}
	})
}

// TestLockedTx_Settings pins what LockedTx refuses, that LockNone is a plain
// transaction, that a held lock with LockNoWait is ErrLocked with fn never
// run, that the commit runs AfterCommit work, and what it does inside the
// caller's transaction on each engine.
func TestLockedTx_Settings(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin())
		ctx := context.Background()
		noop := func(context.Context, *sql.Tx) error { return nil }
		for _, c := range []auth.LockConfig{{}, {Name: "w", OnTimeout: auth.LockTimeoutSkip}, {Name: "w", Kind: auth.LockKind(9)}} {
			if err := a.LockedTx(ctx, c, noop); !errors.Is(err, auth.ErrBadOperation) {
				t.Fatalf("LockedTx(%+v) = %v, want ErrBadOperation", c, err)
			}
		}
		committed := false
		if err := a.LockedTx(ctx, auth.LockConfig{Kind: auth.LockNone}, func(ctx context.Context, _ *sql.Tx) error {
			a.AfterCommit(ctx, func(context.Context) { committed = true })
			return nil
		}); err != nil || !committed {
			t.Fatalf("LockNone: %v, after-commit ran %v", err, committed)
		}
		committed = false
		if err := a.LockedTx(ctx, auth.LockConfig{Name: "widgets"}, func(ctx context.Context, _ *sql.Tx) error {
			a.AfterCommit(ctx, func(context.Context) { committed = true })
			return nil
		}); err != nil || !committed {
			t.Fatalf("locked: %v, after-commit ran %v", err, committed)
		}
		boom := errors.New("boom")
		if err := a.LockedTx(ctx, auth.LockConfig{Name: "widgets"}, func(context.Context, *sql.Tx) error { return boom }); !errors.Is(err, boom) {
			t.Fatalf("fn's error: %v", err)
		}

		// A held lock: another LockedTx that will not wait gets ErrLocked
		// and never runs its fn.
		held, release := make(chan struct{}), make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- a.LockedTx(ctx, auth.LockConfig{Name: "widgets"}, func(context.Context, *sql.Tx) error {
				close(held)
				<-release
				return nil
			})
		}()
		<-held
		ran := false
		err := a.LockedTx(ctx, auth.LockConfig{Name: "widgets", Wait: auth.LockNoWait}, func(context.Context, *sql.Tx) error { ran = true; return nil })
		if !errors.Is(err, auth.ErrLocked) || ran {
			t.Fatalf("a held lock: %v, fn ran %v", err, ran)
		}
		// Another name is another lock, except on SQLite, whose one write
		// lock is the database's.
		if e.engine != auth.EngineSQLite {
			if err := a.LockedTx(ctx, auth.LockConfig{Name: "gadgets", Wait: auth.LockNoWait}, noop); err != nil {
				t.Fatalf("another name waited for a held lock: %v", err)
			}
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}

		// Inside the caller's transaction.
		err = a.Tx(ctx, func(ctx context.Context, outer *sql.Tx) error {
			return a.LockedTx(ctx, auth.LockConfig{Name: "widgets"}, func(_ context.Context, tx *sql.Tx) error {
				if tx != outer {
					return errors.New("LockedTx opened a second transaction inside the caller's")
				}
				return nil
			})
		})
		if e.engine == auth.EngineMySQL {
			if !errors.Is(err, auth.ErrBadOperation) {
				t.Fatalf("MySQL, inside the caller's transaction: %v, want ErrBadOperation", err)
			}
		} else if err != nil {
			t.Fatalf("inside the caller's transaction: %v", err)
		}
	})
}

// TestOrgPeople_EnsureOwnersTogether starts four instances at once, five
// times, each with the same first owners, under EnsureOwnersLock: every
// start succeeds, each address is made exactly once and one organization is
// created. Without the lock two starts make the same user and the second
// fails on the address's unique index (SQLite: "database is locked").
func TestOrgPeople_EnsureOwnersTogether(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		type instance struct {
			a   *auth.Auth
			org *organization.Plugin
		}
		insts := make([]instance, 4)
		for i := range insts {
			org := organization.New(peopleOptions(organization.EnsureOwnersLock(auth.LockConfig{}))...)
			insts[i] = instance{a: e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), org), org: org}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		var emails []string
		orgs := 0
		for round := range 5 {
			emails = append(emails, fmt.Sprintf("owner%d.a@example.com", round), fmt.Sprintf("owner%d.b@example.com", round))
			fresh := emails[len(emails)-2:]
			in := organization.EnsureOwnersRequest{Emails: slices.Clone(emails), OrgName: "Acme"}
			start := make(chan struct{})
			results := make([]organization.EnsureOwnersResult, len(insts))
			errs := make([]error, len(insts))
			var wg sync.WaitGroup
			for i, inst := range insts {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					results[i], errs[i] = inst.org.EnsureOwners(ctx, in)
				}()
			}
			close(start)
			wg.Wait()
			var created []string
			for i, err := range errs {
				if err != nil {
					t.Fatalf("round %d, start %d: %v", round, i, err)
				}
				created = append(created, results[i].Created...)
				if results[i].OrgID != "" {
					orgs++
				}
				if got := len(results[i].Created) + len(results[i].Existing); got != len(emails) {
					t.Fatalf("round %d, start %d: %d addresses made or found, want %d: %+v", round, i, got, len(emails), results[i])
				}
			}
			slices.Sort(created)
			if !slices.Equal(created, fresh) {
				t.Fatalf("round %d: made %v, want each of %v exactly once", round, created, fresh)
			}
		}
		if orgs != 1 || countRows(t, e, insts[0].a, organization.TableOrg) != 1 {
			t.Fatalf("organizations created: %d reported, %d rows; want 1", orgs, countRows(t, e, insts[0].a, organization.TableOrg))
		}
	})
}

// TestOrgPeople_EnsureOwnersLockNeedsFirstOwners: the option alone is
// refused at New.
func TestOrgPeople_EnsureOwnersLockNeedsFirstOwners(t *testing.T) {
	e := newEnv(t, auth.EngineSQLite, nil, nil)
	db, d := openSQLite(t)
	e.db, e.d = db, d
	_, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithPlugins(e.emailPlugin(), e.passwordPlugin(),
		organization.New(organization.WithoutInvitations(), organization.EnsureOwnersLock(auth.LockConfig{}))))
	if err == nil {
		t.Fatal("EnsureOwnersLock without FirstOwners was accepted")
	}
}

// TestLockedTx_BehindATransactionPooler runs the increments of
// TestLockedTx_SerializesRuns through PgBouncer in transaction mode: the
// default lock is the transaction's own, so the runs are serialized there
// too and no advisory lock outlives them.
func TestLockedTx_BehindATransactionPooler(t *testing.T) {
	p := startPooler(t)
	admin := openPG(t, p.dsn("widgets", false))
	name := freshDatabase(t, admin, "widgets_lockedtx")
	pooled := p.dsn(name, true)
	auths := make([]*auth.Auth, 3)
	for i := range auths {
		a, db := poolerAuth(t, pooled, false)
		t.Cleanup(func() { _ = a.Close(); _ = db.Close() })
		auths[i] = a
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if _, err := auths[0].Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	direct := openPG(t, p.dsn(name, false))
	lockedCounter(t, direct, "widgets_counter")
	const runs = 9
	errs := make(chan error, runs)
	var wg sync.WaitGroup
	for i := range runs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- incrementLocked(ctx, auths[i%len(auths)], auth.LockConfig{Name: "widgets_counter"}, "widgets_counter")
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("an increment behind the pooler failed: %v", err)
		}
	}
	var n int
	if err := direct.QueryRow("SELECT n FROM widgets_counter WHERE id = 1").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != runs {
		t.Fatalf("counter = %d after %d locked increments behind the pooler", n, runs)
	}
	noAdvisoryLocks(t, direct, "after the locked increments")
}
