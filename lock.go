package auth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/ubgo/sqlb"
)

// The cross-process locks of Migrate and SweepIfDue. Migrate takes one so two
// processes starting at once (two containers of a rolling deploy) never apply
// the same migration; SweepIfDue so of several processes exactly one sweeps.
// Which lock, under which name, how long it waits and what a sweep does when
// it cannot get it are options to New (WithMigrationLock, WithSweepLock); the
// default needs none.
//
// github.com/ubgo/sqlb/contrib/migrate has the same shape for its migration
// ledger (migrate.LockConfig, LockKind, Locker, TxLocker, LockNoWait,
// ErrLocked, AdvisoryKey), and the Locker and TxLocker method sets are the
// same, so one lock type of an app's can serve both libraries.

// LockKind is how Migrate or SweepIfDue is serialized across processes. The
// zero value is LockTransaction, the default.
//
//ds:def id=core-lockkind-q7w2zn4c owner=@khanakia stability=stable
type LockKind uint8

// The kinds of lock. MySQL and SQLite have no transaction-level lock, so on
// them LockTransaction and LockSession are the same lock as before these
// options existed: MySQL's named lock (GET_LOCK) held for the whole run, and
// on SQLite none, since SQLite has one writer at a time already.
const (
	// LockTransaction takes Postgres's transaction-level advisory lock
	// (pg_advisory_xact_lock, PostgresXactLock) inside the transaction that
	// does the work, and the server ends it with that transaction. It
	// cannot outlive its transaction or be released on another server
	// connection, so it works on a direct connection and behind a
	// connection pooler in transaction mode (PgBouncer's pool_mode =
	// transaction) alike.
	LockTransaction LockKind = iota
	// LockSession holds Postgres's session-level advisory lock
	// (pg_advisory_lock, PostgresAdvisoryLock) on a pinned connection for the
	// whole run, the lock of v0.1.11 and earlier. Only for a direct
	// connection or a session pool: behind a transaction pooler the lock and
	// its unlock can land on two server connections and the lock stays held.
	LockSession
	// LockNone takes no lock, for a caller that serializes its own way, for
	// example an app that runs one process only or migrates from a single
	// release job.
	LockNone
)

// String names the kind as the documentation does.
func (k LockKind) String() string {
	switch k {
	case LockTransaction:
		return "transaction"
	case LockSession:
		return "session"
	case LockNone:
		return "none"
	default:
		return fmt.Sprintf("LockKind(%d)", uint8(k))
	}
}

// LockTimeout is what SweepIfDue does when it cannot get its lock in time.
// Migrate always fails: a deploy that skipped its migrations would start on
// a schema it was not written for.
//
//ds:def id=core-locktimeout-5hc8vr2e owner=@khanakia stability=stable
type LockTimeout uint8

// What a lock not got in time does.
const (
	// LockTimeoutFail returns an error wrapping ErrLocked; the default.
	LockTimeoutFail LockTimeout = iota
	// LockTimeoutSkip makes SweepIfDue return SweepOutcome{Skipped: true}
	// and no error: another process holds the sweep's lock, so it is
	// sweeping or about to, and this one looks again at its next turn.
	// Only WithSweepLock accepts it.
	LockTimeoutSkip
)

// String names the value as the documentation does.
func (t LockTimeout) String() string {
	switch t {
	case LockTimeoutFail:
		return "fail"
	case LockTimeoutSkip:
		return "skip"
	default:
		return fmt.Sprintf("LockTimeout(%d)", uint8(t))
	}
}

// LockNoWait as a LockConfig's Wait, or a built-in lock's, tries the lock
// once.
const LockNoWait time.Duration = -1

// LockConfig chooses the lock of Migrate (WithMigrationLock) or SweepIfDue
// (WithSweepLock). Its zero value is the default.
//
//ds:def id=core-lockconfig-8m3dkt6x owner=@khanakia stability=stable
type LockConfig struct {
	// Kind is the lock of the engine to use; zero is LockTransaction.
	Kind LockKind
	// Locker, when set, is used instead of a built-in lock, and Kind, Name
	// and Wait are not read: an app's own lock, such as a lease in a
	// coordination service. A plain Locker is held for the whole run on a
	// connection of its own; one that also implements TxLocker is taken
	// inside the transaction that does the work, as LockTransaction is. It
	// reports a lock it could not get in time with an error wrapping
	// ErrLocked.
	Locker Locker
	// Name names the lock; empty is the library's own name,
	// "ubgo_auth_migrate" for Migrate and "ubgo_auth_sweep" for SweepIfDue.
	// On Postgres it becomes the advisory key through AdvisoryKey, on MySQL
	// it is GET_LOCK's name. Two apps with their own tables in one database
	// (WithTablePrefix) can give each its own name so they do not wait for
	// each other.
	Name string
	// Wait is how long to wait for another process's lock: zero keeps the
	// default (Postgres waits until ctx ends; MySQL 60 seconds), a positive
	// duration gives up after it, and LockNoWait tries once. A lock not got
	// in time is an error wrapping ErrLocked, or a skipped sweep under
	// LockTimeoutSkip.
	Wait time.Duration
	// OnTimeout is what a lock not got in time does: LockTimeoutFail, the
	// default, or LockTimeoutSkip, for the sweep only. A sweep that never
	// waits for another process is LockConfig{Wait: LockNoWait,
	// OnTimeout: LockTimeoutSkip}.
	OnTimeout LockTimeout
}

// ErrLocked is a cross-process lock another process held for longer than
// the caller would wait: Migrate's, or SweepIfDue's under LockTimeoutFail.
//
//ds:def id=core-errlocked-2v6pxk9h owner=@khanakia stability=stable
var ErrLocked = errors.New("auth: another process holds the lock")

// Locker serializes Migrate or SweepIfDue across processes. Lock waits until
// the lock is held or gives up, and Unlock releases it; both run on a
// connection pinned for the run. A Locker that is only a Locker is held for
// the whole run. Its method set is the one of
// github.com/ubgo/sqlb/contrib/migrate's Locker.
//
//ds:def id=core-locker-6t4rbw8n owner=@khanakia stability=stable
type Locker interface {
	Lock(ctx context.Context, conn *sql.Conn) error
	Unlock(ctx context.Context, conn *sql.Conn) error
}

// TxLocker is a Locker whose lock is taken inside a transaction and ends with
// it: commit, rollback, a cancelled context or a dropped connection all end
// it, and nothing has to be unlocked. Migrate takes it as the first
// statement of every transaction it opens and reads the ledger after it;
// SweepIfDue holds it in a transaction of its own for the whole sweep. On
// MySQL, whose migrations do not run in a transaction, a TxLocker is held
// with Lock and Unlock instead. Its method set is the one of
// github.com/ubgo/sqlb/contrib/migrate's TxLocker.
//
//ds:def id=core-txlocker-9c2fyh5m owner=@khanakia stability=stable
type TxLocker interface {
	Locker
	// LockTx takes the lock inside tx, waiting as the lock's settings say,
	// and fails with an error wrapping ErrLocked when it is not got in time.
	LockTx(ctx context.Context, tx sqlb.DBTX) error
}

// AdvisoryKey is a lock name as Postgres's bigint advisory key: the first
// eight bytes of its SHA-256 read big-endian, so every process derives the
// same key with no configuration. sqlb's contrib/migrate derives its keys the
// same way.
func AdvisoryKey(name string) int64 {
	sum := sha256.Sum256([]byte(name))
	return int64(binary.BigEndian.Uint64(sum[:]))
}

// PostgresXactLock is pg_advisory_xact_lock, the default lock on Postgres:
// taken inside a transaction and released by the server when that
// transaction ends, never by a statement of the client's, so behind a
// transaction pooler it is taken and ended on the same server connection and
// cannot be left held. Lock and Unlock are the session lock under the same
// key (pg_advisory_lock), which the two forms share, so either excludes the
// other; Migrate and SweepIfDue use LockTx.
//
//ds:def id=core-postgresxactlock-4k8nds3w owner=@khanakia stability=stable
type PostgresXactLock struct {
	Key int64
	// Wait is how long to wait for another holder: zero waits until ctx
	// ends, a positive duration gives up after it with ErrLocked, and
	// LockNoWait tries once (pg_try_advisory_xact_lock).
	Wait time.Duration
}

// LockTx takes pg_advisory_xact_lock in tx.
func (p PostgresXactLock) LockTx(ctx context.Context, tx sqlb.DBTX) error {
	return pgLock(ctx, tx, pgXactLock, p.Key, p.Wait)
}

// Lock takes the session lock under the same key on conn.
func (p PostgresXactLock) Lock(ctx context.Context, conn *sql.Conn) error {
	return pgLock(ctx, conn, pgSessionLock, p.Key, p.Wait)
}

// Unlock releases the session lock Lock took.
func (p PostgresXactLock) Unlock(ctx context.Context, conn *sql.Conn) error {
	return PostgresAdvisoryLock{Key: p.Key}.Unlock(ctx, conn)
}

// PostgresAdvisoryLock is pg_advisory_lock, a session-level lock held on the
// pinned connection until Unlock or until the session ends: LockSession, for
// a direct connection. Behind a transaction pooler the unlock can run on
// another server connection than the lock, which leaves it held.
//
//ds:def id=core-postgresadvisorylock-7w5ejq2r owner=@khanakia stability=stable
type PostgresAdvisoryLock struct {
	Key int64
	// Wait is how long Lock waits for another holder: zero waits until ctx
	// ends, a positive duration gives up after it with ErrLocked, and
	// LockNoWait tries once.
	Wait time.Duration
}

// Lock takes the lock on conn.
func (p PostgresAdvisoryLock) Lock(ctx context.Context, conn *sql.Conn) error {
	return pgLock(ctx, conn, pgSessionLock, p.Key, p.Wait)
}

// Unlock releases it.
func (p PostgresAdvisoryLock) Unlock(ctx context.Context, conn *sql.Conn) error {
	_, err := conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", p.Key)
	return err
}

// MySQLNamedLock is GET_LOCK, MySQL's named lock, released by the server if
// the session ends. MySQL has no transaction-level lock, so it is MySQL's
// lock for every kind but LockNone, held on the pinned connection for the
// whole run, as before.
//
//ds:def id=core-mysqlnamedlock-3p9gzc6v owner=@khanakia stability=stable
type MySQLNamedLock struct {
	Name string
	// Wait is how long Lock waits for another holder, in whole seconds
	// rounded up: zero is 60 seconds, the wait of earlier releases, and
	// LockNoWait tries once.
	Wait time.Duration
}

// Lock takes the lock on conn, or fails with ErrLocked when the wait runs
// out.
func (m MySQLNamedLock) Lock(ctx context.Context, conn *sql.Conn) error {
	secs := int64(mysqlLockTimeoutSeconds)
	if m.Wait != 0 {
		secs = int64((max(m.Wait, 0) + time.Second - 1) / time.Second)
	}
	var got sql.NullInt64
	if err := conn.QueryRowContext(ctx, "SELECT GET_LOCK(?, ?)", m.Name, secs).Scan(&got); err != nil {
		return err
	}
	if !got.Valid || got.Int64 != 1 {
		return fmt.Errorf("%w: %s", ErrLocked, m.Name)
	}
	return nil
}

// Unlock releases it.
func (m MySQLNamedLock) Unlock(ctx context.Context, conn *sql.Conn) error {
	_, err := conn.ExecContext(ctx, "SELECT RELEASE_LOCK(?)", m.Name)
	return err
}

// noLock is LockNone.
type noLock struct{}

func (noLock) Lock(context.Context, *sql.Conn) error   { return nil }
func (noLock) Unlock(context.Context, *sql.Conn) error { return nil }

// pgLockFuncs are the blocking and the trying form of one advisory lock.
type pgLockFuncs struct{ block, try string }

var (
	pgXactLock    = pgLockFuncs{block: "pg_advisory_xact_lock", try: "pg_try_advisory_xact_lock"}
	pgSessionLock = pgLockFuncs{block: "pg_advisory_lock", try: "pg_try_advisory_lock"}
)

// lockPoll is how often a lock with a wait tries again.
const lockPoll = 50 * time.Millisecond

// pgLock takes the advisory lock key with f on q. A zero wait blocks in the
// server until the lock is free or ctx ends; otherwise it tries, and tries
// again every lockPoll, until wait has passed (once for LockNoWait). Trying
// rather than blocking under a statement deadline keeps the transaction
// usable when the wait runs out, sends no cancel request through a pooler,
// and leaves the server's lock_timeout to the work's own statements.
func pgLock(ctx context.Context, q sqlb.DBTX, f pgLockFuncs, key int64, wait time.Duration) error {
	if wait == 0 {
		_, err := q.ExecContext(ctx, "SELECT "+f.block+"($1)", key)
		if err != nil && ctx.Err() != nil {
			return fmt.Errorf("%w: %w", ErrLocked, ctx.Err())
		}
		return err
	}
	giveUp := time.Now().Add(max(wait, 0))
	for {
		got, err := tryLock(ctx, q, f.try, key)
		if err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("%w: %w", ErrLocked, ctx.Err())
			}
			return err
		}
		if got {
			return nil
		}
		if !time.Now().Before(giveUp) {
			return fmt.Errorf("%w: advisory lock %d still held after %s", ErrLocked, key, max(wait, 0))
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", ErrLocked, ctx.Err())
		case <-time.After(min(lockPoll, time.Until(giveUp))):
		}
	}
}

// tryLock runs the trying form of a lock and reports whether it was got.
func tryLock(ctx context.Context, q sqlb.DBTX, fn string, key int64) (bool, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+fn+"($1)", key)
	if err != nil {
		return false, err
	}
	var got bool
	if rows.Next() {
		err = rows.Scan(&got)
	}
	return got, errors.Join(err, rows.Err(), rows.Close())
}

// WithMigrationLock chooses the lock Migrate takes. The default, without the
// option, is LockTransaction: on Postgres pg_advisory_xact_lock inside each
// of Migrate's transactions, safe behind a connection pooler in transaction
// mode; MySQL's named lock; none on SQLite. New refuses an unknown Kind and
// LockTimeoutSkip, since a deploy that skipped its migrations would start on
// a schema it was not written for.
//
//ds:def id=opt-withmigrationlock-6r8vbx4n owner=@khanakia stability=stable
func WithMigrationLock(c LockConfig) Option {
	return func(s *settings) { s.migrationLock = &c }
}

// WithSweepLock chooses the lock SweepIfDue takes, and what it does when
// another process holds it. The default, without the option, is
// LockTransaction, waiting as Migrate's lock does and failing with ErrLocked
// when the wait runs out. LockConfig{Wait: LockNoWait, OnTimeout:
// LockTimeoutSkip} never waits: a process that finds another sweeping skips
// its turn. New refuses it without WithSweepSchedule, which SweepIfDue
// needs, and refuses an unknown Kind or OnTimeout.
//
//ds:def id=opt-withsweeplock-2d7kfm9s owner=@khanakia stability=stable
func WithSweepLock(c LockConfig) Option {
	return func(s *settings) { s.sweepLock = &c }
}

// resolveLock builds the lock c describes for engine, under the library's
// name for it when c names none. option names the option in the errors. A nil Locker is no
// lock: LockNone, or a built-in kind on SQLite.
func resolveLock(engine string, c LockConfig, defaultName, option string, skipAllowed bool) (Locker, error) {
	switch c.OnTimeout {
	case LockTimeoutFail:
	case LockTimeoutSkip:
		if !skipAllowed {
			return nil, fmt.Errorf("%w: %s: LockTimeoutSkip is for the sweep only", ErrBadOperation, option)
		}
	default:
		return nil, fmt.Errorf("%w: %s: OnTimeout %s", ErrBadOperation, option, c.OnTimeout)
	}
	if c.Locker != nil {
		return c.Locker, nil
	}
	switch c.Kind {
	case LockNone:
		return nil, nil
	case LockTransaction, LockSession:
	default:
		return nil, fmt.Errorf("%w: %s: kind %s", ErrBadOperation, option, c.Kind)
	}
	name := c.Name
	if name == "" {
		name = defaultName
	}
	switch engine {
	case EnginePostgres:
		if c.Kind == LockSession {
			return PostgresAdvisoryLock{Key: AdvisoryKey(name), Wait: c.Wait}, nil
		}
		return PostgresXactLock{Key: AdvisoryKey(name), Wait: c.Wait}, nil
	case EngineMySQL:
		return MySQLNamedLock{Name: name, Wait: c.Wait}, nil
	default:
		// SQLite has one writer at a time, and each migration runs in its
		// own transaction, so two processes cannot interleave one; a sweep
		// is idempotent. No lock, as before.
		return nil, nil
	}
}

// wireLocks resolves the migration and sweep locks at New.
func (a *Auth) wireLocks(s *settings) error {
	if s.sweepLock != nil && !s.sweepSchedule {
		return fmt.Errorf("%w: WithSweepLock needs WithSweepSchedule", ErrBadOperation)
	}
	engine := a.Engine()
	var mc, sc LockConfig
	if s.migrationLock != nil {
		mc = *s.migrationLock
	}
	if s.sweepLock != nil {
		sc = *s.sweepLock
	}
	var err error
	if a.migrationLock, err = resolveLock(engine, mc, migrationLockName, "WithMigrationLock", false); err != nil {
		return err
	}
	if a.sweepLock, err = resolveLock(engine, sc, sweepLockName, "WithSweepLock", true); err != nil {
		return err
	}
	a.sweepSkip = sc.OnTimeout == LockTimeoutSkip
	return nil
}

// holdLock takes l with Lock on conn and returns its release, which runs on
// a context that cannot end: one that ended may be why the run is ending,
// and the lock must still be released. A failed release is not reported:
// the run's result is already decided, and the server ends the lock with the
// session at the latest. A nil l is no lock.
func holdLock(ctx context.Context, conn *sql.Conn, l Locker, what string) (func(), error) {
	if l == nil {
		return func() {}, nil
	}
	if err := l.Lock(ctx, conn); err != nil {
		return nil, fmt.Errorf("auth: take %s lock: %w", what, err)
	}
	return func() { _ = l.Unlock(context.WithoutCancel(ctx), conn) }, nil
}
