package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/ubgo/sqlb"
)

// Sweep on a schedule. Sweep itself runs whenever it is called; an app with
// several processes (two web servers, a worker) wants it to run once a day
// whichever of them looks first, and to know when it last ran. SweepIfDue is
// that decision, kept in the database so every process sees the same answer.
// The library still starts nothing by itself: the app calls SweepIfDue from
// its own loop or scheduled job, as often as it likes.

// The table SweepIfDue keeps its last run in, and its columns.
const (
	TableNameSweepRun = "auth_sweep_runs"

	colSweepRunName      = "name"
	colSweepRunLastRanAt = "last_ran_at"
	colSweepRunDeleted   = "deleted"
	colSweepRunCounts    = "counts"

	// sweepRunName is the one row of the table: the library's own sweep.
	sweepRunName = "sweep"
	// sweepRunMigrationName names the migration that creates the table.
	sweepRunMigrationName = "0010_sweep_run"
	// sweepLockName serializes SweepIfDue across processes, the way
	// migrationLockName does Migrate, under a name of its own so a sweep
	// never makes a deployment's Migrate wait. WithSweepLock can name
	// another.
	sweepLockName = "ubgo_auth_sweep"
)

// TableSweepRun declares the table of SweepIfDue's last run, so an app can
// rename it (RenameTable) and name it in its own queries. It exists only
// under WithSweepSchedule.
var TableSweepRun = sqlb.Table{Name: TableNameSweepRun}

// Typed columns of auth_sweep_runs.
var (
	sweepRunNameCol   = sqlb.Col[string](TableSweepRun, colSweepRunName)
	sweepRunLastRanAt = sqlb.Col[time.Time](TableSweepRun, colSweepRunLastRanAt)
	sweepRunDeleted   = sqlb.Col[int64](TableSweepRun, colSweepRunDeleted)
	sweepRunCounts    = sqlb.Col[string](TableSweepRun, colSweepRunCounts)
)

// DefaultSweepEvery is the interval an app that sweeps on a schedule
// usually wants: once a day. SweepIfDue takes the interval as an argument;
// this is the value the guides and examples pass.
//
//ds:def id=core-defaultsweepevery-5h2wq8nc owner=@khanakia stability=stable
const DefaultSweepEvery = 24 * time.Hour

// ErrSweepTimeout is a run of Sweep that SweepIfDue started and that ran
// out of the time WithSweepTimeout gives it: the run stopped, what it
// deleted so far stays deleted (SweepOutcome.Deleted), it is not recorded,
// and the next call runs it again.
//
//ds:def id=core-errsweeptimeout-6k3pw9vd owner=@khanakia stability=stable
var ErrSweepTimeout = errors.New("auth: the sweep ran out of its time (WithSweepTimeout)")

// ErrSweepScheduleOff is SweepIfDue without WithSweepSchedule: there is no
// table to keep the last run in, and running anyway would sweep on every
// call while reporting a schedule.
var ErrSweepScheduleOff = fmt.Errorf("%w: SweepIfDue needs WithSweepSchedule", ErrBadOperation)

// WithSweepSchedule turns SweepIfDue on: it keeps in auth_sweep_runs, a
// one-row table, when the sweep last ran and what it removed. Off by
// default: an app that calls Sweep from its own scheduler, or runs "auth
// sweep" from cron, needs neither. The table is declared whatever the
// option (Migrate creates it, empty, for every app), so turning the option
// on later needs no schema change. New refuses the option without a
// database.
//
//ds:def id=opt-withsweepschedule-7n4kx2qm owner=@khanakia stability=stable
func WithSweepSchedule() Option {
	return func(s *settings) { s.sweepSchedule = true }
}

// WithSweepTimeout limits each run of Sweep that SweepIfDue starts to d, so
// a run stuck on a lock or a slow statement gives its connections (and the
// sweep's lock) back after d instead of holding them until the process
// ends. Such a run stops with an error wrapping ErrSweepTimeout and an
// outcome with TimedOut set and what it deleted so far; it is not recorded,
// so the next call runs it again. The limit is the sweep's own: a caller's
// context that ends first is the caller's error, not a timeout. Default 0:
// no limit, as before. It needs WithSweepSchedule; a negative d fails New.
// Sweep called directly takes the caller's context only.
//
//ds:def id=opt-withsweeptimeout-8r4mz2tj owner=@khanakia stability=stable
func WithSweepTimeout(d time.Duration) Option {
	return func(s *settings) { s.sweepTimeout, s.sweepTimeoutSet = d, true }
}

// SweepOutcome is what one SweepIfDue did.
//
//ds:def id=core-sweepoutcome-3v9tq6wd owner=@khanakia stability=stable
type SweepOutcome struct {
	// Ran is false when the last sweep was less than the interval ago:
	// nothing was deleted by this call.
	Ran bool
	// LastRanAt is when the sweep last ran: now when Ran, the recorded time
	// otherwise, the zero time when it never ran and this call failed.
	LastRanAt time.Time
	// Deleted is Sweep's result, by its owner.table keys: when Ran, what the
	// run deleted; when the run failed or timed out, what it deleted before
	// it stopped (those rows stay deleted).
	Deleted SweepResult
	// TimedOut is true when the run stopped at its own limit
	// (WithSweepTimeout); the error then wraps ErrSweepTimeout. A run that
	// failed for another reason, or whose caller's context ended, leaves it
	// false.
	TimedOut bool
	// Skipped is true when another process held the sweep's lock and this
	// call, under WithSweepLock's LockTimeoutSkip, did nothing instead of
	// failing; Ran is false and LastRanAt is the zero time.
	Skipped bool
}

// Total is the number of rows the sweep removed, over every key of Deleted.
func (o SweepOutcome) Total() int64 {
	var n int64
	for _, v := range o.Deleted {
		n += v
	}
	return n
}

// SweepIfDue runs Sweep(ctx, retention) when it last ran every ago or
// longer, or never, and records the run; otherwise it does nothing and
// reports when it last ran. It needs WithSweepSchedule (ErrSweepScheduleOff
// without it). An every of zero or less is always due.
//
// The decision and the run happen under a lock, so of several callers at
// once exactly one sweeps and the others find it done: within a process a
// mutex, across processes the sweep lock (WithSweepLock), held on a
// connection of its own for the whole run, so the pool needs a second
// connection for the sweep itself. On Postgres the default is
// pg_advisory_xact_lock, taken in a transaction of the sweep's own that
// reads the last run, stays open while Sweep runs on other connections, and
// records the run before it commits; the server ends the lock with that
// transaction, so it works behind a connection pooler in transaction mode
// and is gone the moment a killed process's connection is; a process that
// finds it held waits between single tries, each in a transaction of its own
// rolled back at once, so it holds no snapshot while it waits. On MySQL it is
// GET_LOCK held on the connection for the whole run (a caller that waits a
// minute gives up), and LockSession on Postgres is pg_advisory_lock held the
// same way. On SQLite there is no cross-process lock, as for Migrate: two
// processes on one file may both sweep, which is harmless, since Sweep is
// idempotent. A lock not got in time is an error wrapping ErrLocked, or,
// under LockTimeoutSkip, an outcome with Skipped set and no error.
//
// The run is recorded only after Sweep succeeded: a failed sweep leaves the
// last run as it was, so the next call tries again. The library starts no
// timer: call it from the app's own loop, at any interval shorter than
// every.
//
//ds:def id=core-sweepifdue-8k3wm5tq owner=@khanakia stability=stable
func (a *Auth) SweepIfDue(ctx context.Context, every, retention time.Duration) (SweepOutcome, error) {
	var out SweepOutcome
	if a.db == nil {
		return out, ErrNoDatabase
	}
	if !a.sweepSchedule {
		return out, ErrSweepScheduleOff
	}
	a.sweepMu.Lock()
	defer a.sweepMu.Unlock()
	if a.sweepLock == nil {
		return a.sweepDue(ctx, ctx, every, retention)
	}
	conn, err := a.db.Conn(ctx)
	if err != nil {
		return out, fmt.Errorf("auth: sweep schedule: a connection: %w", err)
	}
	defer conn.Close()
	busy := func(err error) (SweepOutcome, error) {
		if a.sweepSkip && errors.Is(err, ErrLocked) {
			return SweepOutcome{Skipped: true}, nil
		}
		return out, fmt.Errorf("auth: take sweep lock: %w", err)
	}
	tl, ok := a.sweepLock.(TxLocker)
	if !ok {
		if err := a.sweepLock.Lock(ctx, conn); err != nil {
			return busy(err)
		}
		defer func() { _ = a.sweepLock.Unlock(context.WithoutCancel(ctx), conn) }()
		return a.sweepDue(ctx, ctx, every, retention)
	}
	// The lock's transaction: it reads the last run and records this one,
	// and its commit ends the lock; Sweep itself runs outside it.
	// beginLocked waits between single tries, each in a transaction of its
	// own, so a waiting sweep holds no snapshot while another process holds
	// the key.
	tx, err := beginLocked(ctx, conn, tl)
	if err != nil {
		return busy(err)
	}
	out, err = a.sweepDue(ctx, context.WithValue(ctx, txKey{}, &txState{tx: tx}), every, retention)
	if err != nil {
		_ = tx.Rollback()
		return out, err
	}
	if err := tx.Commit(); err != nil {
		// The server ended the transaction under the sweep, for example
		// with idle_in_transaction_session_timeout: the rows are deleted,
		// the run is not recorded, and the next call sweeps again, which
		// Sweep's idempotence makes harmless.
		return out, fmt.Errorf("auth: sweep schedule: record the run: %w", err)
	}
	return out, nil
}

// sweepDue is SweepIfDue under its lock: it reads the last run and records
// this one on rec, which holds the lock's transaction under a TxLocker, and
// runs Sweep on ctx, outside that transaction, so the sweep's own statements
// commit as Sweep commits them.
func (a *Auth) sweepDue(ctx, rec context.Context, every, retention time.Duration) (SweepOutcome, error) {
	var out SweepOutcome
	now := a.now()
	var last time.Time
	q := a.Select().Columns(sqlb.Bind(sweepRunLastRanAt, &last)).From(TableSweepRun).Where(sqlb.Eq(sweepRunNameCol, sweepRunName))
	recorded := true
	switch err := a.One(rec, q); {
	case err == nil:
		out.LastRanAt = last.UTC()
		if now.Sub(last) < every {
			return out, nil
		}
	case errors.Is(err, sqlb.ErrNoRows):
		recorded = false
	default:
		return out, fmt.Errorf("auth: sweep schedule: last run: %w", err)
	}
	sctx := ctx
	if a.sweepTimeout > 0 {
		var cancel context.CancelFunc
		sctx, cancel = context.WithTimeout(ctx, a.sweepTimeout)
		defer cancel()
	}
	res, err := a.Sweep(sctx, retention)
	if err != nil {
		out.Deleted = res
		// Its own limit, not the caller's context.
		if a.sweepTimeout > 0 && ctx.Err() == nil && errors.Is(sctx.Err(), context.DeadlineExceeded) {
			out.TimedOut = true
			return out, fmt.Errorf("%w after %s: %w", ErrSweepTimeout, a.sweepTimeout, err)
		}
		return out, err
	}
	out.Ran, out.LastRanAt, out.Deleted = true, now, res
	counts, err := json.Marshal(sortedSweepCounts(res))
	if err != nil {
		return out, fmt.Errorf("auth: sweep schedule: record the run: %w", err)
	}
	d := a.cfg.Dialect
	var st Statement = sqlb.NewInsert(d).Into(TableSweepRun).Row(sqlb.Set(sweepRunNameCol, sweepRunName),
		sqlb.Set(sweepRunLastRanAt, now), sqlb.Set(sweepRunDeleted, out.Total()), sqlb.Set(sweepRunCounts, string(counts)))
	if recorded {
		st = sqlb.NewUpdate(d).Table(TableSweepRun).Set(sqlb.Set(sweepRunLastRanAt, now), sqlb.Set(sweepRunDeleted, out.Total()),
			sqlb.Set(sweepRunCounts, string(counts))).Where(sqlb.Eq(sweepRunNameCol, sweepRunName))
	}
	if _, err := a.Exec(rec, st); err != nil {
		return out, fmt.Errorf("auth: sweep schedule: record the run: %w", err)
	}
	return out, nil
}

// sweepCount is one key of a sweep's result in the stored JSON.
type sweepCount struct {
	Owner   string `json:"owner"`
	Deleted int64  `json:"deleted"`
}

// sortedSweepCounts is r in key order, so the stored JSON is stable.
func sortedSweepCounts(r SweepResult) []sweepCount {
	out := make([]sweepCount, 0, len(r))
	for _, k := range slices.Sorted(maps.Keys(r)) {
		out = append(out, sweepCount{Owner: k, Deleted: r[k]})
	}
	return out
}
