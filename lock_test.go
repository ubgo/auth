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
	"github.com/ubgo/sqlb/contrib/migrate"
)

// TestLocks_DefaultsPerEngine pins what New resolves with no option: the
// transaction lock on Postgres under the library's names and the keys of
// earlier releases, MySQL's named lock, and no lock on SQLite.
func TestLocks_DefaultsPerEngine(t *testing.T) {
	pg := newScriptAuth(t, &script{}, sqlb.PostgresDialect{}, WithSweepSchedule())
	// Migrate's lock is contrib/migrate's ledger lock under the name every
	// earlier release locked, which AdvisoryKey turns into the same key.
	if pg.migrationLock != (migrate.LockConfig{Name: "ubgo_auth_migrate"}) || migrate.AdvisoryKey("ubgo_auth_migrate") != -6714336731565089748 {
		t.Fatalf("Postgres migration lock = %#v", pg.migrationLock)
	}
	if pg.sweepLock != (PostgresXactLock{Key: -6077625230550549587}) {
		t.Fatalf("Postgres sweep lock = %#v", pg.sweepLock)
	}
	my := newScriptAuth(t, &script{}, sqlb.MySQLDialect{}, WithSweepSchedule())
	// On MySQL the ledger's default lock is contrib/migrate's, its own
	// database's (no name here), and the old server-wide name goes on the
	// old ledger's adoption, taken where that ledger exists.
	if my.migrationLock != (migrate.LockConfig{}) || my.sweepLock != (MySQLNamedLock{Name: "ubgo_auth_sweep"}) {
		t.Fatalf("MySQL locks = %#v, %#v", my.migrationLock, my.sweepLock)
	}
	if got := my.legacyLockConfig(); got != (migrate.LockConfig{Locker: legacyMySQLLock{Name: "ubgo_auth_migrate", Table: "auth_migrations"}}) {
		t.Fatalf("MySQL old-ledger lock = %#v", got)
	}
	named := newScriptAuth(t, &script{}, sqlb.MySQLDialect{}, WithMigrationLock(LockConfig{Name: "app_migrate"}))
	if named.migrationLock != (migrate.LockConfig{Name: "app_migrate"}) || named.legacyLockConfig() != (migrate.LockConfig{}) {
		t.Fatalf("an explicit MySQL lock name is taken as given: %#v, %#v", named.migrationLock, named.legacyLockConfig())
	}
	if pg.legacyLockConfig() != (migrate.LockConfig{}) {
		t.Fatalf("Postgres needs no old-ledger lock: %#v", pg.legacyLockConfig())
	}
	lite := newScriptAuth(t, &script{}, sqlb.SQLiteDialect{}, WithSweepSchedule())
	if lite.migrationLock != (migrate.LockConfig{Name: "ubgo_auth_migrate"}) || lite.sweepLock != nil {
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
		want migrate.LockConfig
	}{
		{sqlb.PostgresDialect{}, LockConfig{Name: "widgets", Wait: wait}, migrate.LockConfig{Name: "widgets", Wait: wait}},
		{sqlb.PostgresDialect{}, LockConfig{Kind: LockSession, Name: "widgets", Wait: wait}, migrate.LockConfig{Kind: migrate.LockSession, Name: "widgets", Wait: wait}},
		{sqlb.PostgresDialect{}, LockConfig{Kind: LockNone}, migrate.LockConfig{Kind: migrate.LockNone, Name: "ubgo_auth_migrate"}},
		{sqlb.MySQLDialect{}, LockConfig{Kind: LockSession, Name: "widgets", Wait: LockNoWait}, migrate.LockConfig{Kind: migrate.LockSession, Name: "widgets", Wait: LockNoWait}},
		{sqlb.SQLiteDialect{}, LockConfig{Kind: LockSession}, migrate.LockConfig{Kind: migrate.LockSession, Name: "ubgo_auth_migrate"}},
		{sqlb.PostgresDialect{}, LockConfig{Locker: MySQLNamedLock{Name: "acme"}, Kind: LockSession}, migrate.LockConfig{Kind: migrate.LockSession, Locker: MySQLNamedLock{Name: "acme"}, Name: "ubgo_auth_migrate"}},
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
