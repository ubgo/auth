package main

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
)

// The probe plugin's names: one FreshSignIn operation, standing in for a
// password change or an account deletion.
const (
	probeName                     = "probe"
	endpointProbe auth.EndpointID = "probe.sensitive"
	probeRoute                    = "/sensitive"
	probePath                     = "/auth/probe/sensitive"
)

// probe serves one FreshSignIn operation that does nothing.
type probe struct{ op *auth.Op[struct{}, auth.Done] }

func newProbe() *probe {
	return &probe{op: auth.Define(auth.OpInfo{ID: endpointProbe, Kind: auth.Mutation, Require: auth.FreshSignIn, Path: probeRoute},
		func(context.Context, *auth.Call, struct{}) (auth.Done, error) { return auth.Done{OK: true}, nil })}
}

func (*probe) Name() string                   { return probeName }
func (p *probe) Operations() []auth.Operation { return []auth.Operation{p.op} }

// testClock is a clock the test moves by hand.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }

func (c *testClock) advance(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }

// TestCompletingTheTask_KeepsTheSessionsFreshness: whoever holds a session
// that still has a task (a laptop left open, a copied token) can finish the
// task, but finishing it proves nothing about the user, so the session it
// yields passes FreshSignIn only if the session it replaced would have. A
// task finished right after signing up keeps the session fresh as before.
func TestCompletingTheTask_KeepsTheSessionsFreshness(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)}
	app := newTestApp(t, []auth.Plugin{newProbe()}, auth.WithClock(clock.Now))

	stale := app.signUp(t, "alice@example.com")
	clock.advance(48 * time.Hour)
	full := app.call(t, http.MethodPost, "/auth/workspace/choose", stale, chooseBody("Acme"), http.StatusOK).Header.Get(authhttp.SetTokenHeader)
	if full == "" {
		t.Fatal("completing the task issued no token")
	}
	res := app.call(t, http.MethodPost, probePath, full, []byte("{}"), http.StatusForbidden)
	if code := errorCode(t, res); code != auth.ErrFreshSessionRequired.Code {
		t.Fatalf("a 48-hour-old sign-in after its task: code %q, want %q", code, auth.ErrFreshSessionRequired.Code)
	}

	fresh := app.signUp(t, "bob@example.com")
	clock.advance(time.Minute)
	full = app.call(t, http.MethodPost, "/auth/workspace/choose", fresh, chooseBody("Bobco"), http.StatusOK).Header.Get(authhttp.SetTokenHeader)
	app.call(t, http.MethodPost, probePath, full, []byte("{}"), http.StatusOK)
}

// TestCompletingTheTask_KeepsTheSessionsHardStop: the session that replaces
// one with a task ends when the sign-in would have ended (30 days by
// default), not 30 days after the task was finished.
func TestCompletingTheTask_KeepsTheSessionsHardStop(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)}
	app := newTestApp(t, nil, auth.WithClock(clock.Now))

	pending := app.signUp(t, "alice@example.com")
	// Stay active, within the idle timeout, until a day before the hard stop.
	for range 29 {
		clock.advance(24 * time.Hour)
		app.call(t, http.MethodGet, sessionPath, pending, nil, http.StatusOK)
	}
	full := app.call(t, http.MethodPost, "/auth/workspace/choose", pending, chooseBody("Acme"), http.StatusOK).Header.Get(authhttp.SetTokenHeader)
	app.call(t, http.MethodGet, "/me", full, nil, http.StatusOK)
	clock.advance(2 * 24 * time.Hour)
	app.call(t, http.MethodGet, "/me", full, nil, http.StatusUnauthorized)
}
