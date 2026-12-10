package auth

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/ubgo/sqlb"
)

// slowSweeper is a plugin whose sweep deletes n rows and then waits for its
// context to end (a statement stuck on a lock), or, with fail, returns an
// error of its own at once.
type slowSweeper struct {
	n    int64
	fail error
}

func (slowSweeper) Name() string { return "slow" }

func (p slowSweeper) Sweep(ctx context.Context, _ time.Time) (int64, error) {
	if p.fail != nil {
		return 0, p.fail
	}
	<-ctx.Done()
	return p.n, ctx.Err()
}

// TestSweepIfDue_Timeout: under WithSweepTimeout a run stuck past the limit
// stops with an error wrapping ErrSweepTimeout and an outcome with TimedOut
// and the counts so far, and records nothing; a run that fails for another
// reason, or whose caller's context ends first, is not a timeout; without
// the option a run takes the caller's context only.
func TestSweepIfDue_Timeout(t *testing.T) {
	ctx := context.Background()
	s := &script{}
	a := newScriptAuth(t, s, sqlb.PostgresDialect{}, WithSweepSchedule(), WithSweepLock(LockConfig{Kind: LockNone}), WithSweepTimeout(20*time.Millisecond), WithPlugins(slowSweeper{}))
	start := time.Now()
	out, err := a.SweepIfDue(ctx, time.Hour, time.Hour)
	if !errors.Is(err, ErrSweepTimeout) || !errors.Is(err, context.DeadlineExceeded) || !out.TimedOut || out.Ran {
		t.Fatalf("a stuck run: %+v, %v; want TimedOut and ErrSweepTimeout", out, err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("the run took %s; the limit is 20ms", time.Since(start))
	}
	if _, ok := out.Deleted["core.auth_sessions"]; !ok {
		t.Fatalf("the counts so far are not in the outcome: %v", out.Deleted)
	}
	for _, q := range s.statements() {
		if indexOf([]string{q}, "INSERT") >= 0 && indexOf([]string{q}, TableNameSweepRun) >= 0 {
			t.Fatalf("a timed-out run was recorded: %s", q)
		}
	}

	// Another failure: not a timeout.
	boom := errors.New("disk full")
	a = newScriptAuth(t, &script{}, sqlb.PostgresDialect{}, WithSweepSchedule(), WithSweepLock(LockConfig{Kind: LockNone}), WithSweepTimeout(time.Minute), WithPlugins(slowSweeper{fail: boom}))
	if out, err := a.SweepIfDue(ctx, time.Hour, time.Hour); !errors.Is(err, boom) || errors.Is(err, ErrSweepTimeout) || out.TimedOut {
		t.Fatalf("a failed run: %+v, %v", out, err)
	}

	// The caller's context ends first: the caller's error, not a timeout.
	a = newScriptAuth(t, &script{}, sqlb.PostgresDialect{}, WithSweepSchedule(), WithSweepLock(LockConfig{Kind: LockNone}), WithSweepTimeout(time.Minute), WithPlugins(slowSweeper{}))
	cctx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if out, err := a.SweepIfDue(cctx, time.Hour, time.Hour); errors.Is(err, ErrSweepTimeout) || out.TimedOut || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the caller's deadline: %+v, %v", out, err)
	}

	// Without the option: only the caller's context ends the run.
	a = newScriptAuth(t, &script{}, sqlb.PostgresDialect{}, WithSweepSchedule(), WithSweepLock(LockConfig{Kind: LockNone}), WithPlugins(slowSweeper{}))
	cctx2, cancel2 := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel2()
	if out, err := a.SweepIfDue(cctx2, time.Hour, time.Hour); errors.Is(err, ErrSweepTimeout) || out.TimedOut {
		t.Fatalf("no limit: %+v, %v", out, err)
	}
}

// TestWithSweepTimeout_Refused: the option needs WithSweepSchedule, and a
// negative limit fails New; 0 is no limit.
func TestWithSweepTimeout_Refused(t *testing.T) {
	db := sql.OpenDB(&script{})
	t.Cleanup(func() { db.Close() })
	for name, opts := range map[string][]Option{
		"without the schedule": {WithSweepTimeout(time.Minute)},
		"negative":             {WithSweepSchedule(), WithSweepTimeout(-time.Second)},
	} {
		if _, err := New(append([]Option{WithDB(db, sqlb.PostgresDialect{}), WithPlugins(scriptSignIn{})}, opts...)...); !errors.Is(err, ErrBadOperation) {
			t.Errorf("%s: %v, want ErrBadOperation", name, err)
		}
	}
	a := newScriptAuth(t, &script{}, sqlb.PostgresDialect{}, WithSweepSchedule(), WithSweepTimeout(0))
	if a.sweepTimeout != 0 {
		t.Fatalf("0: %s", a.sweepTimeout)
	}
}
