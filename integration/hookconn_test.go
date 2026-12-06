package integration

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/sqlb"
)

// hookConnPlugin has one Mutation whose body stands for an app's hook: it
// waits until every concurrent call is inside its transaction, then reads
// through read.
type hookConnPlugin struct {
	op      *auth.Op[struct{}, auth.Done]
	read    func(ctx context.Context) error
	arrived atomic.Int32
	all     chan struct{}
	once    sync.Once
	n       int32
}

func newHookConnPlugin(n int32) *hookConnPlugin {
	p := &hookConnPlugin{n: n, all: make(chan struct{})}
	p.op = auth.Define(auth.OpInfo{ID: "acme.hold", Kind: auth.Mutation, Require: auth.Public, Path: "/hold"},
		func(ctx context.Context, _ *auth.Call, _ struct{}) (auth.Done, error) {
			if p.arrived.Add(1) == p.n {
				p.once.Do(func() { close(p.all) })
			}
			select {
			case <-p.all:
			case <-time.After(time.Second):
			}
			return auth.Done{OK: true}, p.read(ctx)
		})
	return p
}

func (p *hookConnPlugin) Name() string                 { return "acme" }
func (p *hookConnPlugin) Operations() []auth.Operation { return []auth.Operation{p.op} }

// TestHookConn_PoolOfNDoesNotDeadlock pins docs/concepts/transactions.md
// Step 6: N concurrent mutations on a pool of N connections, each running a
// hook that reads, all finish when the hook reads through auth.Conn(ctx),
// and all hang until their deadline when it reads through the app's own
// *sql.DB, which needs a second connection while the transaction holds the
// first.
func TestHookConn_PoolOfNDoesNotDeadlock(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		const n = 3
		prev := e.db.Stats().MaxOpenConnections
		e.db.SetMaxOpenConns(n)
		t.Cleanup(func() { e.db.SetMaxOpenConns(prev) })

		run := func(read func(a *auth.Auth) func(context.Context) error) []error {
			p := newHookConnPlugin(n)
			a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), p)
			p.read = read(a)
			errs := make([]error, n)
			var wg sync.WaitGroup
			for i := range n {
				wg.Add(1)
				go func() {
					defer wg.Done()
					ctx, cancel := context.WithTimeout(anon(a), 3*time.Second)
					defer cancel()
					_, errs[i] = p.op.Call(ctx, struct{}{})
				}()
			}
			wg.Wait()
			return errs
		}
		selectOne := func(ctx context.Context, q interface {
			QueryContext(context.Context, string, ...any) (*sql.Rows, error)
		}) error {
			rows, err := q.QueryContext(ctx, "SELECT 1")
			if err != nil {
				return err
			}
			return rows.Close()
		}

		for i, err := range run(func(a *auth.Auth) func(context.Context) error {
			return func(ctx context.Context) error {
				conn, err := a.Conn(ctx)
				if err != nil {
					return err
				}
				var _ sqlb.DBTX = conn
				return selectOne(ctx, conn)
			}
		}) {
			if err != nil {
				t.Fatalf("call %d reading through auth.Conn: %v", i, err)
			}
		}

		for i, err := range run(func(a *auth.Auth) func(context.Context) error {
			return func(ctx context.Context) error { return selectOne(ctx, a.DB()) }
		}) {
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("call %d reading through its own pool: %v, want it stuck until its deadline", i, err)
			}
		}
	})
}
