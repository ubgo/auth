package auth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"sync/atomic"
	"time"
)

// The database rate store's table. Counters live in the app's own database,
// so every app instance shares them with no new infrastructure.
const (
	TableNameRateLimit = "auth_rate_limits"
	colRateKeyHash     = "key_hash"
	colRateHits        = "hits"
	colRateExpiresAt   = "expires_at"
)

// rateSweepEvery is how many hits pass between two deletions of finished
// windows. Counted per process; the sweep is idempotent, so two instances
// sweeping at once is harmless.
const rateSweepEvery = 1000

// WithDBRateStore counts rate limits in the auth database, in the table
// auth_rate_limits, which Migrate creates. It is the store to pick when an app
// runs more than one instance and has no shared cache: every instance sees the
// same counters.
//
//ds:def id=opt-withdbratestore-9gffdmh4 owner=@khanakia stability=stable
func WithDBRateStore() Option { return func(s *settings) { s.dbRateStore = true } }

// dbRateStore is a fixed-window counter in a table: one row per key and
// window, incremented with one upsert.
//
// A count must survive the failure it counts, so it is never written on a
// transaction in ctx. Outside a transaction it is written at once on the
// database handle. Inside one (an operation's own, which a plugin's guard
// counts from, or an app's a.Tx around a call) it never takes a second
// connection from the pool either: the request already holds one for its
// transaction, and N requests each waiting for a second connection on a pool
// of N wait for each other forever (a pool of one hangs on the first). There
// the store reads through the transaction and writes the hit once the
// transaction ends, committed or rolled back, on the handle (hitAfterTx).
type dbRateStore struct {
	a    *Auth
	hits atomic.Int64
}

// rowQuerier is what the store reads a counter through: the database handle,
// or the transaction in ctx.
type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// rateSlot is key's counter in the window that contains now: the row's key
// hash and when the window ends.
func (s *dbRateStore) rateSlot(key string, window time.Duration) (hash []byte, expires time.Time) {
	slot := s.a.now().UnixNano() / int64(window)
	sum := sha256.Sum256([]byte(key + "|" + strconv.FormatInt(slot, 10)))
	return sum[:], time.Unix(0, (slot+1)*int64(window)).UTC()
}

// Hit adds one to key's counter for the window that contains now.
func (s *dbRateStore) Hit(ctx context.Context, key string, window time.Duration) (int, error) {
	hash, expires := s.rateSlot(key, window)
	if st := txFrom(ctx); st != nil {
		return s.hitAfterTx(ctx, st, hash, expires)
	}
	return s.hit(ctx, hash, expires)
}

// hit writes one hit on the database handle and returns the new count.
func (s *dbRateStore) hit(ctx context.Context, hash []byte, expires time.Time) (int, error) {
	table := s.a.TableName(TableRateLimit)
	var upsert string
	switch s.a.Engine() {
	case EngineMySQL:
		upsert = "INSERT INTO " + table + " (" + colRateKeyHash + ", " + colRateHits + ", " + colRateExpiresAt +
			") VALUES (?, 1, ?) ON DUPLICATE KEY UPDATE " + colRateHits + " = " + colRateHits + " + 1"
	default:
		upsert = placeholders(s.a.Engine(), "INSERT INTO "+table+" ("+colRateKeyHash+", "+colRateHits+", "+colRateExpiresAt+
			") VALUES (?, 1, ?) ON CONFLICT ("+colRateKeyHash+") DO UPDATE SET "+colRateHits+" = "+table+"."+colRateHits+" + 1")
	}
	if _, err := s.a.db.ExecContext(ctx, upsert, hash, expires); err != nil {
		return 0, fmt.Errorf("auth: rate count: %w", err)
	}
	n, err := s.read(ctx, s.a.db, hash)
	if err != nil {
		return 0, err
	}
	if s.hits.Add(1)%rateSweepEvery == 0 {
		if _, err := s.Sweep(ctx); err != nil {
			s.a.logger.Warn("auth: rate sweep failed", "error", err)
		}
	}
	return n, nil
}

// hitAfterTx counts a hit made inside the transaction st: the count is the
// committed one, read through the transaction, plus the hits this
// transaction has made on the same counter, this one included; the write
// waits for the transaction to end (AfterTx), when its connection is back in
// the pool, and lands whether it committed or rolled back. The write's
// context is not cancelled with the request's, so a client that hangs up
// once its guess failed does not take the count with it.
//
// Counted this way, requests in flight at the same moment do not see each
// other's hits until their transactions end, so a limit can be passed by at
// most the number of such requests; a request taking a second connection to
// see them is what deadlocked the pool.
func (s *dbRateStore) hitAfterTx(ctx context.Context, st *txState, hash []byte, expires time.Time) (int, error) {
	n, err := s.read(ctx, st.tx, hash)
	if err != nil {
		return 0, err
	}
	pending := st.addPendingHit(string(hash))
	later := context.WithoutCancel(ctx)
	st.mu.Lock()
	st.afterEnd = append(st.afterEnd, func(context.Context) {
		if _, err := s.hit(later, hash, expires); err != nil {
			s.a.logger.Error("auth: rate count after the transaction", "error", err)
		}
	})
	st.mu.Unlock()
	return n + pending, nil
}

// read returns the counter's hits through q, 0 when the window has no row.
func (s *dbRateStore) read(ctx context.Context, q rowQuerier, hash []byte) (int, error) {
	var n int
	sel := placeholders(s.a.Engine(), "SELECT "+colRateHits+" FROM "+s.a.TableName(TableRateLimit)+" WHERE "+colRateKeyHash+" = ?")
	err := q.QueryRowContext(ctx, sel, hash).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("auth: rate read: %w", err)
	}
	return n, nil
}

// addPendingHit records one hit on the counter hash that waits for st to end,
// and returns how many this transaction has made on it.
func (st *txState) addPendingHit(hash string) int {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.pendingHits == nil {
		st.pendingHits = map[string]int{}
	}
	st.pendingHits[hash]++
	return st.pendingHits[hash]
}

// pendingHit is how many hits st has made on the counter hash that wait for
// it to end.
func (st *txState) pendingHit(hash string) int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.pendingHits[hash]
}

// Sweep deletes finished windows and returns how many. Hit calls it now and
// then; Auth.Sweep calls it whenever the table exists.
func (s *dbRateStore) Sweep(ctx context.Context) (int64, error) {
	del := placeholders(s.a.Engine(), "DELETE FROM "+s.a.TableName(TableRateLimit)+" WHERE "+colRateExpiresAt+" < ?")
	res, err := s.a.db.ExecContext(ctx, del, s.a.now())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// rateLimitMigrationName names the migration that creates auth_rate_limit;
// the ledger row with this name is how Sweep knows the table exists.
const rateLimitMigrationName = "0002_rate_limit"
