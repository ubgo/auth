package auth

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
)

// ErrSecondPoolConn is what a PoolGuard returns for a statement that took a
// second connection from the pool while the library's transaction for the
// same request holds one. A PoolViolation wraps it, so errors.Is finds it
// whatever the hook that ran the statement did to the error.
//
//ds:def id=core-errsecondpoolconn-8vk2qm4t owner=@khanakia stability=stable
var ErrSecondPoolConn = errors.New("auth: a second pool connection was taken while this request's transaction holds one; read through auth.Conn(ctx)")

// MaxPoolViolations is how many violations a PoolGuard keeps for
// Violations. A guard left on in a staging server in report-only mode would
// otherwise grow without bound; OnViolation still sees every one.
//
//ds:def id=core-maxpoolviolations-5ht7wx3n owner=@khanakia stability=stable
const MaxPoolViolations = 100

// PoolCall names the database call a PoolGuard caught: the closed set of
// calls database/sql makes on a connection with the caller's context.
type PoolCall string

// The calls a PoolGuard checks.
const (
	// PoolCallQuery is a read (QueryContext).
	PoolCallQuery PoolCall = "query"
	// PoolCallExec is a write (ExecContext).
	PoolCallExec PoolCall = "exec"
	// PoolCallPrepare is a prepared statement (PrepareContext), which is
	// also how database/sql runs a statement on a driver with no
	// QueryerContext or ExecerContext.
	PoolCallPrepare PoolCall = "prepare"
	// PoolCallBegin is a transaction of the caller's own (BeginTx).
	PoolCallBegin PoolCall = "begin"
)

// PoolViolation is one statement a PoolGuard caught: which call it was and
// the stack of the goroutine that made it, which names the hook. It holds no
// SQL text and no argument, so logging it leaks no data.
//
//ds:def id=core-poolviolation-3qx9nd6w owner=@khanakia stability=stable
type PoolViolation struct {
	Call  PoolCall
	Stack string
}

// Error says what was caught; the stack is in Stack, not in the message.
func (v PoolViolation) Error() string {
	return fmt.Sprintf("%v (%s)", ErrSecondPoolConn, v.Call)
}

// Unwrap is ErrSecondPoolConn.
func (v PoolViolation) Unwrap() error { return ErrSecondPoolConn }

// PoolGuardOption configures NewPoolGuard.
type PoolGuardOption func(*PoolGuard)

// PoolGuardReportOnly records a violation and lets the statement run, for a
// staging server that should log the fault (OnViolation) rather than fail
// the request. The default fails the statement with the violation, which is
// what a test wants: the hook's error reaches the call.
func PoolGuardReportOnly() PoolGuardOption { return func(g *PoolGuard) { g.reportOnly = true } }

// PoolGuardOnViolation calls fn for every violation, at the moment it is
// caught and on the goroutine that made the call, for a log line or a test
// that fails at once. fn must not use the database. Nil is refused:
// OpenGuardedDB returns the error, and a pool opened on NewPoolGuard fails
// its first connection with it.
func PoolGuardOnViolation(fn func(PoolViolation)) PoolGuardOption {
	return func(g *PoolGuard) {
		if g.optErrs.RefuseNil("auth.PoolGuardOnViolation", fn) {
			return
		}
		g.onViolation = fn
	}
}

// PoolGuard catches the deadlock of docs/concepts/transactions.md Step 6
// while it is still one statement: code that takes a second connection from
// the pool while the library's transaction for the same request holds one.
// With a pool of N, N requests doing that each hold one connection and wait
// for another, and the server stops answering; the guard fails the first
// such statement with a PoolViolation instead, in a test with a pool that
// has connections to spare.
//
// It is a driver.Connector: wrap the connector the app's pool is opened
// with, and open that pool with sql.OpenDB (OpenGuardedDB does both for a
// driver registered by name). It is off unless an app wraps its pool, and
// meant for tests and staging: it adds a map lookup under a mutex to every
// statement.
//
// How it knows. Auth.Tx begins its transaction with a context that carries
// the transaction's marker, so the guard learns which of its connections
// holds which request transaction, and forgets it at commit or rollback.
// Every later statement reaches the driver with the caller's context: one
// that carries the marker of a transaction held on another connection of
// this pool is the second connection. Reads through Auth.Conn(ctx) (and
// a.One, a.Each, a.Exec, the library's own Go API) run on the holding
// connection and pass; requests that each hold their own transaction, and
// calls whose context has no transaction, pass.
//
// What it cannot see: a statement that waits for a connection when the pool
// has none free never reaches the driver (that is the deadlock itself; the
// Step 6 test with a pool of N catches it), a *sql.Stmt prepared earlier and
// run on a connection where it is already prepared, and a pool it does not
// wrap. Use one guard per pool: a second pool on the same guard would look
// like a second connection.
//
//ds:def id=core-poolguard-7mw4kc2r owner=@khanakia stability=stable
type PoolGuard struct {
	base        driver.Connector
	reportOnly  bool
	onViolation func(PoolViolation)
	// optErrs holds the options given nil; Connect fails with them.
	optErrs OptionErrors

	mu         sync.Mutex
	held       map[*txState]*guardConn
	violations []PoolViolation
}

// NewPoolGuard wraps base, the connector of the pool the library runs on.
func NewPoolGuard(base driver.Connector, opts ...PoolGuardOption) *PoolGuard {
	g := &PoolGuard{base: base, held: map[*txState]*guardConn{}}
	for _, o := range opts {
		o(g)
	}
	return g
}

// OpenGuardedDB opens driverName's pool on dsn through a new PoolGuard, for
// a driver registered with database/sql by name (sql.Open's arguments). A
// driver with a connector constructor of its own (mysql.NewConnector, pgx's
// stdlib.GetConnector) goes through NewPoolGuard and sql.OpenDB instead.
func OpenGuardedDB(driverName, dsn string, opts ...PoolGuardOption) (*sql.DB, *PoolGuard, error) {
	g := NewPoolGuard(nil, opts...)
	if err := g.optErrs.OptionErr(); err != nil {
		return nil, nil, err
	}
	probe, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, nil, err
	}
	d := probe.Driver()
	_ = probe.Close() // sql.Open connects lazily; the probe held nothing
	g.base = dsnConnector{d: d, dsn: dsn}
	if dc, ok := d.(driver.DriverContext); ok {
		if g.base, err = dc.OpenConnector(dsn); err != nil {
			return nil, nil, err
		}
	}
	return sql.OpenDB(g), g, nil
}

// dsnConnector opens dsn with a driver that has no connector of its own.
type dsnConnector struct {
	d   driver.Driver
	dsn string
}

func (c dsnConnector) Connect(context.Context) (driver.Conn, error) { return c.d.Open(c.dsn) }
func (c dsnConnector) Driver() driver.Driver                        { return c.d }

// Connect opens one of base's connections, wrapped.
func (g *PoolGuard) Connect(ctx context.Context) (driver.Conn, error) {
	if err := g.optErrs.OptionErr(); err != nil {
		return nil, err
	}
	c, err := g.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &guardConn{Conn: c, g: g}, nil
}

// Driver is base's driver.
func (g *PoolGuard) Driver() driver.Driver { return g.base.Driver() }

// Violations returns the violations caught since the guard was made or last
// Reset, at most MaxPoolViolations of them. A test fails when it is not
// empty.
func (g *PoolGuard) Violations() []PoolViolation {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]PoolViolation(nil), g.violations...)
}

// Reset forgets the violations caught so far, for a test that provoked one
// on purpose and checked it.
func (g *PoolGuard) Reset() {
	g.mu.Lock()
	g.violations = nil
	g.mu.Unlock()
}

// check is the guard: an error when ctx carries a library transaction that
// another connection of this pool holds.
func (g *PoolGuard) check(ctx context.Context, c *guardConn, call PoolCall) error {
	st := txFrom(ctx)
	if st == nil {
		return nil
	}
	g.mu.Lock()
	holder, held := g.held[st]
	if !held || holder == c {
		g.mu.Unlock()
		return nil
	}
	v := PoolViolation{Call: call, Stack: string(debug.Stack())}
	if len(g.violations) < MaxPoolViolations {
		g.violations = append(g.violations, v)
	}
	g.mu.Unlock()
	if g.onViolation != nil {
		g.onViolation(v)
	}
	if g.reportOnly {
		return nil
	}
	return v
}

// hold records that c began the transaction st marks; it reports false when
// another connection already holds st, which only a report-only guard lets
// happen (a transaction of the caller's own, begun inside the library's).
func (g *PoolGuard) hold(st *txState, c *guardConn) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, held := g.held[st]; held {
		return false
	}
	g.held[st] = c
	return true
}

// release forgets st once its transaction ended.
func (g *PoolGuard) release(st *txState) {
	g.mu.Lock()
	delete(g.held, st)
	g.mu.Unlock()
}

// releaseConn forgets every transaction c holds, for a connection closed
// with its transaction still open (a broken connection).
func (g *PoolGuard) releaseConn(c *guardConn) {
	g.mu.Lock()
	for st, holder := range g.held {
		if holder == c {
			delete(g.held, st)
		}
	}
	g.mu.Unlock()
}

// guardConn checks every call database/sql makes with the caller's context,
// then forwards it. It implements the context interfaces database/sql
// prefers; for one the wrapped connection lacks it answers as database/sql
// does for a driver without it (driver.ErrSkip, or the default), so the
// driver behaves as it would unwrapped.
type guardConn struct {
	driver.Conn
	g *PoolGuard
}

// errGuardNoBeginTx is a wrapped connection without ConnBeginTx; Begin, its
// only alternative, is deprecated and ignores the context the guard reads.
var errGuardNoBeginTx = errors.New("auth: PoolGuard: the wrapped connection does not implement driver.ConnBeginTx")

func (c *guardConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	qu, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	if err := c.g.check(ctx, c, PoolCallQuery); err != nil {
		return nil, err
	}
	return qu.QueryContext(ctx, q, args)
}

func (c *guardConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	ex, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	if err := c.g.check(ctx, c, PoolCallExec); err != nil {
		return nil, err
	}
	return ex.ExecContext(ctx, q, args)
}

func (c *guardConn) PrepareContext(ctx context.Context, q string) (driver.Stmt, error) {
	if err := c.g.check(ctx, c, PoolCallPrepare); err != nil {
		return nil, err
	}
	if p, ok := c.Conn.(driver.ConnPrepareContext); ok {
		return p.PrepareContext(ctx, q)
	}
	return c.Conn.Prepare(q)
}

func (c *guardConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	b, ok := c.Conn.(driver.ConnBeginTx)
	if !ok {
		return nil, errGuardNoBeginTx
	}
	if err := c.g.check(ctx, c, PoolCallBegin); err != nil {
		return nil, err
	}
	tx, err := b.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	st := txFrom(ctx)
	if st == nil || !c.g.hold(st, c) {
		return tx, nil
	}
	return &guardTx{Tx: tx, end: func() { c.g.release(st) }}, nil
}

func (c *guardConn) Ping(ctx context.Context) error {
	if p, ok := c.Conn.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *guardConn) ResetSession(ctx context.Context) error {
	if r, ok := c.Conn.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (c *guardConn) IsValid() bool {
	if v, ok := c.Conn.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

func (c *guardConn) CheckNamedValue(nv *driver.NamedValue) error {
	if ch, ok := c.Conn.(driver.NamedValueChecker); ok {
		return ch.CheckNamedValue(nv)
	}
	return driver.ErrSkip
}

func (c *guardConn) Close() error {
	c.g.releaseConn(c)
	return c.Conn.Close()
}

// guardTx ends the guard's record of its transaction once it commits or
// rolls back.
type guardTx struct {
	driver.Tx
	end func()
}

func (t *guardTx) Commit() error {
	defer t.end()
	return t.Tx.Commit()
}

func (t *guardTx) Rollback() error {
	defer t.end()
	return t.Tx.Rollback()
}
