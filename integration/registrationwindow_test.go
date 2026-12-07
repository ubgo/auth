package integration

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/ubgo/auth/plugin/oauthprovider"
)

// MaxNewRegistrations: a total of new self-registered clients within a
// window (a daily total), counted in the database whether or not they were
// used; at the cap the window's oldest never-used client makes room, and a
// registration is refused only when every client of the window is used or
// in use. A client registered before the window counts for nothing and is
// never evicted by it.

// day is the window the tests use: a daily total.
const day = 24 * time.Hour

// inWindow counts the self-registered clients nobody owns registered within
// the last day: what MaxNewRegistrations counts.
func (x accessEnv) inWindow(t *testing.T) int64 {
	t.Helper()
	since := x.e.clock.Now().Add(-day)
	return must[int64](t)(x.op.Store().CountClients(context.Background(), oauthprovider.ClientFilter{Origins: oauthprovider.SelfRegisteredOrigins, Unowned: true, CreatedSince: &since}))
}

// TestRegistrationWindow_EvictsTheWindowsOldestUnused: at the cap the
// oldest never-used client of the window goes; a used one is counted and
// kept; the count never passes the cap.
//
//ds:def id=testregistrationwindow-evicts-2pw7kq4n owner=@khanakia stability=stable
func TestRegistrationWindow_EvictsTheWindowsOldestUnused(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		log := &sweptLog{}
		x := newBudgetEnv(t, e, log, oauthprovider.MaxNewRegistrations(3, day))
		first := x.mustRegisterFrom(t, "198.51.100.1")
		used := x.mustRegisterFrom(t, "198.51.100.2")
		x.use(t, used)
		third := x.mustRegisterFrom(t, "198.51.100.3")
		fourth := x.mustRegisterFrom(t, "198.51.100.4")
		if x.exists(t, first.ClientID) || !x.exists(t, used.ClientID) || !x.exists(t, third.ClientID) || !x.exists(t, fourth.ClientID) {
			t.Fatalf("after the fourth: first %t used %t third %t fourth %t", x.exists(t, first.ClientID), x.exists(t, used.ClientID), x.exists(t, third.ClientID), x.exists(t, fourth.ClientID))
		}
		if n := x.inWindow(t); n != 3 {
			t.Fatalf("%d clients in the window, want the cap of 3", n)
		}
		if got := log.ids(); len(got) != 1 || got[0] != first.ClientID {
			t.Fatalf("OnClientSwept heard %v, want the first client", got)
		}
	})
}

// TestRegistrationWindow_UsedClientsCountAndRefuse: when every client of
// the window was used, nothing can make room and the registration is
// ErrRegistrationLimit; nothing is deleted.
//
//ds:def id=testregistrationwindow-refuses-6nv3wk8q owner=@khanakia stability=stable
func TestRegistrationWindow_UsedClientsCountAndRefuse(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		log := &sweptLog{}
		x := newBudgetEnv(t, e, log, oauthprovider.MaxNewRegistrations(2, day))
		a := x.mustRegisterFrom(t, "198.51.100.1")
		x.use(t, a)
		b := x.mustRegisterFrom(t, "198.51.100.2")
		x.use(t, b)
		if _, err := x.registerFrom(t, "198.51.100.3"); !errors.Is(err, oauthprovider.ErrRegistrationLimit) {
			t.Fatalf("a registration with only used clients in the window: %v, want ErrRegistrationLimit", err)
		}
		if !x.exists(t, a.ClientID) || !x.exists(t, b.ClientID) || len(log.ids()) != 0 {
			t.Fatalf("a used client was evicted: %v", log.ids())
		}
		// A day later both are outside the window: registration opens again.
		e.clock.Advance(day + time.Minute)
		if _, err := x.registerFrom(t, "198.51.100.3"); err != nil {
			t.Fatalf("a day later: %v", err)
		}
	})
}

// TestRegistrationWindow_OlderClientsNeitherCountNorGo: a client registered
// before the window is not counted and is never the one evicted, even when
// it is the oldest never-used client stored.
//
//ds:def id=testregistrationwindow-older-9kw2mv5r owner=@khanakia stability=stable
func TestRegistrationWindow_OlderClientsNeitherCountNorGo(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newBudgetEnv(t, e, &sweptLog{}, oauthprovider.MaxNewRegistrations(2, day))
		old := x.mustRegisterFrom(t, "198.51.100.1")
		e.clock.Advance(day + time.Minute)
		a := x.mustRegisterFrom(t, "198.51.100.2")
		b := x.mustRegisterFrom(t, "198.51.100.3")
		c := x.mustRegisterFrom(t, "198.51.100.4")
		if !x.exists(t, old.ClientID) || x.exists(t, a.ClientID) || !x.exists(t, b.ClientID) || !x.exists(t, c.ClientID) {
			t.Fatalf("old %t a %t b %t c %t: want the window's oldest (a) evicted, the older client kept", x.exists(t, old.ClientID), x.exists(t, a.ClientID), x.exists(t, b.ClientID), x.exists(t, c.ClientID))
		}
	})
}

// TestRegistrationWindow_TheSourcesOwnGoFirst: with
// MaxUnusedRegistrationsPerSource also set (the source is tagged), the
// registering address's own oldest never-used client of the window makes
// room before an older one of another address.
func TestRegistrationWindow_TheSourcesOwnGoFirst(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newBudgetEnv(t, e, &sweptLog{}, oauthprovider.MaxNewRegistrations(3, day), oauthprovider.MaxUnusedRegistrationsPerSource(10))
		other := x.mustRegisterFrom(t, "198.51.100.1")
		mine := x.mustRegisterFrom(t, "198.51.100.2")
		x.mustRegisterFrom(t, "198.51.100.3")
		x.mustRegisterFrom(t, "198.51.100.2")
		if !x.exists(t, other.ClientID) || x.exists(t, mine.ClientID) {
			t.Fatalf("other %t mine %t: want the source's own evicted", x.exists(t, other.ClientID), x.exists(t, mine.ClientID))
		}
	})
}

// TestRegistrationWindow_ParallelRegistrationsNeverExceedIt: registrations
// at once from many addresses, through the registration lock: the window
// never holds more than the cap.
//
//ds:def id=testregistrationwindow-parallel-4qm8vk2w owner=@khanakia stability=stable
func TestRegistrationWindow_ParallelRegistrationsNeverExceedIt(t *testing.T) {
	const limit, racers = 3, 16
	eachEngine(t, func(t *testing.T, e *env) {
		x := newBudgetEnv(t, e, &sweptLog{}, oauthprovider.MaxNewRegistrations(limit, day))
		var wg sync.WaitGroup
		errs := make([]error, racers)
		for i := range racers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = x.op.Register(from(x.a, fmt.Sprintf("198.51.100.%d", i)), oauthprovider.ClientMetadata{Name: "Agent", RedirectURIs: []string{acmeCallback}, AuthMethod: oauthprovider.AuthMethodNone, ApplicationType: "native"})
			}()
		}
		wg.Wait()
		ok := 0
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case !errors.Is(err, oauthprovider.ErrRegistrationLimit):
				t.Errorf("a parallel registration failed with %v", err)
			}
		}
		if ok == 0 {
			t.Fatal("no parallel registration succeeded")
		}
		if n := x.inWindow(t); n > limit {
			t.Fatalf("%d clients in the window, over the cap of %d", n, limit)
		}
	})
}
