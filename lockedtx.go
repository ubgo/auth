package auth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ubgo/sqlb"
	"github.com/ubgo/sqlb/contrib/migrate"
)

// LockedTx runs fn in one transaction, like Tx, while a cross-process lock
// named c.Name is held, so several processes running the same work at once
// (two containers of a deploy starting together, each seeding the same rows)
// run it one after another, and each sees what the one before it committed.
// It is for an app's own start-up work and for a plugin's, such as the
// organization plugin's EnsureOwners under EnsureOwnersLock.
//
// The lock, by engine, with the zero Kind (LockTransaction):
//
//   - Postgres: the transaction-level advisory lock under AdvisoryKey(c.Name)
//     (pg_try_advisory_xact_lock, PostgresXactLock), taken as the first
//     statement of the transaction and ended by the server with it, so it
//     works on a direct connection and behind a transaction pooler
//     (PgBouncer's pool_mode = transaction) alike. A process that finds it
//     held waits between single tries, each in a transaction of its own that
//     is rolled back at once, so it holds nothing while it waits.
//   - MySQL: GET_LOCK, qualified by the connection's database the way
//     contrib/migrate's MySQLNamedLock.PerDatabase is, so two databases on
//     one server never wait on each other. It is a session lock: it is taken
//     on a connection pinned for the run before the transaction begins and
//     released after it commits or rolls back.
//   - SQLite: the database's write lock, taken by a write that changes
//     nothing (a DELETE matching no row of the migration ledger) as the
//     first statement of the transaction, so the transaction holds SQLite's
//     one write lock from its start and ends it with its commit. A try that
//     finds the database locked after the connection's busy_timeout is
//     rolled back and tried again. It needs the ledger, which Migrate makes.
//
// c.Kind LockSession is Postgres's session lock on a pinned connection
// (direct connections only, as for Migrate), LockNone takes no lock (LockedTx
// is then Tx), and c.Locker, when set, is used instead of a built-in lock: a
// TxLocker inside the transaction, a plain Locker held on the pinned
// connection around it. c.Wait is how long to wait for another holder (zero:
// until ctx ends on Postgres and SQLite, 60 seconds on MySQL; LockNoWait
// tries once); a lock not got in time is an error wrapping ErrLocked, and fn
// has not run.
//
// When ctx carries a transaction already, LockedTx joins it, as Tx does, and
// takes the lock inside it: a TxLocker only (the default on Postgres and
// SQLite), tried in the caller's transaction until c.Wait has passed, and
// held until the caller's transaction ends. A session lock (MySQL's,
// LockSession, a plain Locker) cannot be held for a transaction LockedTx did
// not open, so it is refused with ErrBadOperation: call LockedTx outside the
// transaction.
//
// New does not see the lock, so its settings are checked at each call: an
// empty Name (with no Locker and a kind other than LockNone), an unknown
// Kind and LockTimeoutSkip are ErrBadOperation.
//
//ds:def id=core-lockedtx-6p3wk8zn owner=@khanakia stability=stable
func (a *Auth) LockedTx(ctx context.Context, c LockConfig, fn func(ctx context.Context, tx *sql.Tx) error) error {
	if c.Name == "" && c.Locker == nil && c.Kind != LockNone {
		return fmt.Errorf("%w: LockedTx: the lock needs a Name", ErrBadOperation)
	}
	l, err := a.lockedTxLock(c)
	if err != nil {
		return err
	}
	if l == nil {
		return a.Tx(ctx, fn)
	}
	what := "lock " + c.Name
	if st := txFrom(ctx); st != nil {
		tl, ok := l.(TxLocker)
		if !ok {
			return fmt.Errorf("%w: LockedTx: the %s is a session lock and cannot be held inside the caller's transaction; call LockedTx outside it", ErrBadOperation, what)
		}
		wait := tl.TxWait()
		if _, ok := tl.(sqliteWriteLock); ok {
			// One try: the connection's busy_timeout is the wait, and a
			// transaction that read before it cannot get the write lock
			// later (SQLITE_BUSY_SNAPSHOT), so trying again cannot help.
			wait = LockNoWait
		}
		if err := retryLock(ctx, wait, "the "+what, func() (bool, error) { return tl.TryLockTx(ctx, st.tx) }); err != nil {
			return fmt.Errorf("auth: take %s: %w", what, err)
		}
		return fn(ctx, st.tx)
	}
	if a.db == nil {
		return ErrNoDatabase
	}
	conn, err := a.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("auth: %s: a connection: %w", what, err)
	}
	defer conn.Close()
	if tl, ok := l.(TxLocker); ok {
		return a.runTx(ctx, func(txCtx context.Context) (*sql.Tx, error) {
			tx, err := beginLocked(txCtx, conn, tl)
			if err != nil {
				return nil, fmt.Errorf("auth: take %s: %w", what, err)
			}
			return tx, nil
		}, fn)
	}
	release, err := holdLock(ctx, conn, l, c.Name)
	if err != nil {
		return err
	}
	// Released after the transaction ended: the next holder must find
	// everything this one committed.
	defer release()
	return a.runTx(ctx, func(txCtx context.Context) (*sql.Tx, error) {
		tx, err := conn.BeginTx(txCtx, nil)
		if err != nil {
			return nil, fmt.Errorf("auth: begin transaction: %w", err)
		}
		return tx, nil
	}, fn)
}

// lockedTxLock is the lock LockedTx takes for c on this Auth's engine; nil
// is none (LockNone).
func (a *Auth) lockedTxLock(c LockConfig) (Locker, error) {
	l, err := resolveLock(a.Engine(), c, c.Name, "LockedTx", false)
	if err != nil || c.Locker != nil || c.Kind == LockNone {
		return l, err
	}
	switch a.Engine() {
	case EngineMySQL:
		return perDatabaseMySQLLock{migrate.MySQLNamedLock{Name: c.Name, Wait: c.Wait, PerDatabase: true}}, nil
	case EngineSQLite:
		return sqliteWriteLock{table: a.ledgerTable, wait: c.Wait}, nil
	}
	return l, nil
}

// perDatabaseMySQLLock is contrib/migrate's GET_LOCK qualified by the
// connection's database, reporting a lock not got as this package's
// ErrLocked.
type perDatabaseMySQLLock struct{ m migrate.MySQLNamedLock }

func (p perDatabaseMySQLLock) Lock(ctx context.Context, conn *sql.Conn) error {
	err := p.m.Lock(ctx, conn)
	if errors.Is(err, migrate.ErrLocked) {
		return fmt.Errorf("%w: %w", ErrLocked, err)
	}
	return err
}

func (p perDatabaseMySQLLock) Unlock(ctx context.Context, conn *sql.Conn) error {
	return p.m.Unlock(ctx, conn)
}

// sqliteWriteLock is SQLite's write lock as a TxLocker: a DELETE that
// matches no row takes the database's one write lock for the rest of the
// transaction, since SQLite locks for writing when a write statement starts,
// not when it changes a row.
type sqliteWriteLock struct {
	table string
	wait  time.Duration
}

// TryLockTx runs the write once; a database locked by another writer past
// the connection's busy_timeout is the lock not got.
func (s sqliteWriteLock) TryLockTx(ctx context.Context, tx sqlb.DBTX) (bool, error) {
	_, err := tx.ExecContext(ctx, "DELETE FROM "+sqlb.SQLiteDialect{}.QuoteIdent(s.table)+" WHERE 1 = 0")
	if err != nil && isSQLiteBusy(err) {
		return false, nil
	}
	return err == nil, err
}

// TxWait is the wait LockedTx was given.
func (s sqliteWriteLock) TxWait() time.Duration { return s.wait }

// errNoSQLiteSessionLock: SQLite's write lock belongs to a transaction, so
// it has no session form; LockedTx only ever calls TryLockTx.
var errNoSQLiteSessionLock = errors.New("auth: SQLite's write lock is held by a transaction only")

func (sqliteWriteLock) Lock(context.Context, *sql.Conn) error   { return errNoSQLiteSessionLock }
func (sqliteWriteLock) Unlock(context.Context, *sql.Conn) error { return errNoSQLiteSessionLock }

// isSQLiteBusy reports SQLITE_BUSY by its text, as dberr.go recognizes the
// drivers' other errors: "database is locked" from both common drivers, with
// modernc's "(SQLITE_BUSY)" suffix, and SQLITE_BUSY_SNAPSHOT's code name.
func isSQLiteBusy(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "database is locked") || strings.Contains(msg, "SQLITE_BUSY")
}
