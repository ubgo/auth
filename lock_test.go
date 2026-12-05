package auth

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ubgo/sqlb"
)

// TestLocks_DefaultsPerEngine pins what New resolves with no option: the
// transaction lock on Postgres under the library's names and the keys of
// earlier releases, MySQL's named lock, and no lock on SQLite.
func TestLocks_DefaultsPerEngine(t *testing.T) {
	pg := newScriptAuth(t, &script{}, sqlb.PostgresDialect{}, WithSweepSchedule())
	if pg.migrationLock != (PostgresXactLock{Key: -6714336731565089748}) {
		t.Fatalf("Postgres migration lock = %#v", pg.migrationLock)
	}
	if pg.sweepLock != (PostgresXactLock{Key: -6077625230550549587}) {
		t.Fatalf("Postgres sweep lock = %#v", pg.sweepLock)
	}
	my := newScriptAuth(t, &script{}, sqlb.MySQLDialect{}, WithSweepSchedule())
	if my.migrationLock != (MySQLNamedLock{Name: "ubgo_auth_migrate"}) || my.sweepLock != (MySQLNamedLock{Name: "ubgo_auth_sweep"}) {
		t.Fatalf("MySQL locks = %#v, %#v", my.migrationLock, my.sweepLock)
	}
	lite := newScriptAuth(t, &script{}, sqlb.SQLiteDialect{}, WithSweepSchedule())
	if lite.migrationLock != nil || lite.sweepLock != nil {
		t.Fatalf("SQLite takes no lock: %#v, %#v", lite.migrationLock, lite.sweepLock)
	}
	if AdvisoryKey("ubgo_auth_migrate") != -6714336731565089748 {
		t.Fatal("AdvisoryKey changed: a deploy of this release and of the last would not exclude each other")
	}
}

// TestLocks_Options pins each kind, the name and the wait reaching the lock,
// and the refusals of New.
func TestLocks_Options(t *testing.T) {
	wait := 3 * time.Second
	for _, tc := range []struct {
		d    sqlb.Dialect
		c    LockConfig
		want Locker
	}{
		{sqlb.PostgresDialect{}, LockConfig{Name: "widgets", Wait: wait}, PostgresXactLock{Key: AdvisoryKey("widgets"), Wait: wait}},
		{sqlb.PostgresDialect{}, LockConfig{Kind: LockSession, Name: "widgets", Wait: wait}, PostgresAdvisoryLock{Key: AdvisoryKey("widgets"), Wait: wait}},
		{sqlb.PostgresDialect{}, LockConfig{Kind: LockNone}, nil},
		{sqlb.MySQLDialect{}, LockConfig{Kind: LockSession, Name: "widgets", Wait: LockNoWait}, MySQLNamedLock{Name: "widgets", Wait: LockNoWait}},
		{sqlb.MySQLDialect{}, LockConfig{Name: "widgets"}, MySQLNamedLock{Name: "widgets"}},
		{sqlb.SQLiteDialect{}, LockConfig{Kind: LockSession}, nil},
		{sqlb.PostgresDialect{}, LockConfig{Locker: MySQLNamedLock{Name: "acme"}, Kind: LockSession}, MySQLNamedLock{Name: "acme"}},
	} {
		a := newScriptAuth(t, &script{}, tc.d, WithMigrationLock(tc.c))
		if a.migrationLock != tc.want {
			t.Errorf("%T %+v: lock %#v, want %#v", tc.d, tc.c, a.migrationLock, tc.want)
		}
	}
	refuse := func(name string, opts ...Option) {
		t.Helper()
		db := sql.OpenDB(&script{})
		defer db.Close()
		if _, err := New(append([]Option{WithDB(db, sqlb.PostgresDialect{}), WithPlugins(scriptSignIn{})}, opts...)...); !errors.Is(err, ErrBadOperation) {
			t.Errorf("%s: New = %v, want ErrBadOperation", name, err)
		}
	}
	refuse("skip on the migration lock", WithMigrationLock(LockConfig{OnTimeout: LockTimeoutSkip}))
	refuse("an unknown kind", WithMigrationLock(LockConfig{Kind: 7}))
	refuse("an unknown timeout", WithSweepSchedule(), WithSweepLock(LockConfig{OnTimeout: 7}))
	refuse("a sweep lock without the schedule", WithSweepLock(LockConfig{}))
	for k, want := range map[LockKind]string{LockTransaction: "transaction", LockSession: "session", LockNone: "none", 7: "LockKind(7)"} {
		if k.String() != want {
			t.Errorf("%d.String() = %q", k, k.String())
		}
	}
	for v, want := range map[LockTimeout]string{LockTimeoutFail: "fail", LockTimeoutSkip: "skip", 7: "LockTimeout(7)"} {
		if v.String() != want {
			t.Errorf("%d.String() = %q", v, v.String())
		}
	}
}

// TestMigrate_LockNoneTakesNoLock pins LockNone: no lock statement at all.
func TestMigrate_LockNoneTakesNoLock(t *testing.T) {
	s := &script{}
	a := newScriptAuth(t, s, sqlb.PostgresDialect{}, WithMigrationLock(LockConfig{Kind: LockNone}))
	if _, err := a.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if indexOf(s.statements(), "advisory") >= 0 {
		t.Fatalf("LockNone took a lock: %v", s.statements())
	}
}

// recordingLock is an app's own lock that records its calls; busy makes it
// another process's.
type recordingLock struct {
	mu    sync.Mutex
	calls []string
	busy  bool
}

func (r *recordingLock) add(s string) { r.mu.Lock(); r.calls = append(r.calls, s); r.mu.Unlock() }
func (r *recordingLock) seen() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.calls, ",")
}
func (r *recordingLock) Lock(context.Context, *sql.Conn) error {
	r.add("lock")
	if r.busy {
		return errors.Join(ErrLocked, errors.New("acme lease held elsewhere"))
	}
	return nil
}
func (r *recordingLock) Unlock(context.Context, *sql.Conn) error { r.add("unlock"); return nil }

// recordingTxLock is the same, tried inside each transaction. heldFor is how
// many tries find it held before it is free; busy is held for ever, and then
// it tries once (TxWait is LockNoWait).
type recordingTxLock struct {
	recordingLock
	heldFor int
}

func (r *recordingTxLock) TryLockTx(ctx context.Context, tx sqlb.DBTX) (bool, error) {
	if _, err := tx.ExecContext(ctx, "SELECT acme_lock()"); err != nil {
		return false, err
	}
	r.add("locktx")
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.busy {
		return false, nil
	}
	if r.heldFor > 0 {
		r.heldFor--
		return false, nil
	}
	return true, nil
}

func (r *recordingTxLock) TxWait() time.Duration {
	if r.busy {
		return LockNoWait
	}
	return 0
}

// TestMigrate_CustomLockers pins LockConfig.Locker: a plain Locker wraps the
// run once; a TxLocker is taken first in each transaction, never as a
// session; a busy one fails with ErrLocked before any DDL.
func TestMigrate_CustomLockers(t *testing.T) {
	plain := &recordingLock{}
	a := newScriptAuth(t, &script{}, sqlb.PostgresDialect{}, WithMigrationLock(LockConfig{Locker: plain}))
	if _, err := a.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if plain.seen() != "lock,unlock" {
		t.Fatalf("a plain Locker saw %q", plain.seen())
	}

	s := &script{}
	tx := &recordingTxLock{}
	a = newScriptAuth(t, s, sqlb.PostgresDialect{}, WithMigrationLock(LockConfig{Locker: tx}))
	done, err := a.Migrate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Count(tx.seen(), "locktx"), len(done)+1; got != want || strings.Contains(tx.seen(), "unlock") {
		t.Fatalf("a TxLocker saw %q, want %d locktx and nothing else", tx.seen(), want)
	}
	log := s.statements()
	for i, q := range log {
		if q == scriptBegin && (i+1 >= len(log) || log[i+1] != "SELECT acme_lock()") {
			t.Fatalf("statement %d: the custom lock must come first in its transaction: %v", i, log)
		}
	}

	// Held for two tries: each try is a transaction of its own, the lock
	// its first statement, and the run goes on once it is free.
	s = &script{}
	held := &recordingTxLock{heldFor: 2}
	a = newScriptAuth(t, s, sqlb.PostgresDialect{}, WithMigrationLock(LockConfig{Locker: held}))
	done, err = a.Migrate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Count(held.seen(), "locktx"), len(done)+1+2; got != want {
		t.Fatalf("a TxLocker held for two tries saw %q, want %d tries", held.seen(), want)
	}
	log = s.statements()
	if begins := strings.Count(strings.Join(log, "\n"), scriptBegin+"\n"); begins != len(done)+1+2 {
		t.Fatalf("%d transactions, want one per try (%d): %v", begins, len(done)+1+2, log)
	}
	for i, q := range log {
		if q == scriptBegin && (i+1 >= len(log) || log[i+1] != "SELECT acme_lock()") {
			t.Fatalf("statement %d: every try must be a transaction of its own, the lock first: %v", i, log)
		}
	}

	s = &script{}
	busy := &recordingTxLock{recordingLock: recordingLock{busy: true}}
	a = newScriptAuth(t, s, sqlb.PostgresDialect{}, WithMigrationLock(LockConfig{Locker: busy}))
	if _, err := a.Migrate(context.Background()); !errors.Is(err, ErrLocked) {
		t.Fatalf("a busy lock: %v, want ErrLocked", err)
	}
	if indexOf(s.statements(), "CREATE TABLE IF NOT EXISTS "+TableNameUser) >= 0 {
		t.Fatal("DDL ran without the lock")
	}
}

// TestSweepIfDue_LockTimeout pins what a sweep does when another process
// holds its lock: an error wrapping ErrLocked by default, and under
// LockTimeoutSkip an outcome with Skipped set and no error, for a plain
// Locker and a TxLocker alike, without reading or sweeping anything.
func TestSweepIfDue_LockTimeout(t *testing.T) {
	for _, l := range []Locker{&recordingLock{busy: true}, &recordingTxLock{recordingLock: recordingLock{busy: true}}} {
		s := &script{}
		a := newScriptAuth(t, s, sqlb.PostgresDialect{}, WithSweepSchedule(), WithSweepLock(LockConfig{Locker: l}))
		if _, err := a.SweepIfDue(context.Background(), time.Hour, time.Hour); !errors.Is(err, ErrLocked) {
			t.Fatalf("%T busy, fail: %v, want ErrLocked", l, err)
		}
		a = newScriptAuth(t, s, sqlb.PostgresDialect{}, WithSweepSchedule(), WithSweepLock(LockConfig{Locker: l, OnTimeout: LockTimeoutSkip}))
		out, err := a.SweepIfDue(context.Background(), time.Hour, time.Hour)
		if err != nil || !out.Skipped || out.Ran {
			t.Fatalf("%T busy, skip: %+v, %v; want Skipped and no error", l, out, err)
		}
		if indexOf(s.statements(), TableNameSweepRun) >= 0 {
			t.Fatalf("%T: a sweep without its lock read the last run: %v", l, s.statements())
		}
	}
}

// TestMySQLNamedLock_WaitSeconds pins the wait GET_LOCK is given: 60 seconds
// by default, as before, the wait rounded up to whole seconds, and none for
// LockNoWait.
func TestMySQLNamedLock_WaitSeconds(t *testing.T) {
	for _, tc := range []struct {
		wait time.Duration
		want string
	}{{0, "60"}, {1500 * time.Millisecond, "2"}, {LockNoWait, "0"}} {
		s := &script{answers: []scriptAnswer{mysqlLock(int64(1))}}
		db := sql.OpenDB(s)
		conn, err := db.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if err := (MySQLNamedLock{Name: "widgets", Wait: tc.wait}).Lock(context.Background(), conn); err != nil {
			t.Fatalf("wait %s: %v", tc.wait, err)
		}
		_ = conn.Close()
		_ = db.Close()
		if a := s.lastArgs("GET_LOCK"); len(a) != 2 || a[1] != tc.want {
			t.Fatalf("wait %s: GET_LOCK given %v, want seconds %s", tc.wait, a, tc.want)
		}
	}
}
