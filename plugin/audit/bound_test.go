package audit

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ubgo/auth"
)

// boundSink keeps every event it is given.
type boundSink struct {
	mu     sync.Mutex
	events []Event
}

func (s *boundSink) Record(_ context.Context, e Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, e)
	return nil
}

// count is how many events of op with ok were recorded.
func (s *boundSink) count(op auth.EndpointID, ok bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, e := range s.events {
		if e.Op == op && e.OK == ok {
			n++
		}
	}
	return n
}

// errBogus and errOther are two refusals of one operation.
var (
	errBogus = auth.NewError("acme.bogus", 400, "Bogus.")
	errOther = auth.NewError("acme.other", 400, "Other.")
)

// outcome tells the stub operations how to end.
type outcome struct {
	Fail    bool   `json:"fail"`
	Other   bool   `json:"other"`
	Subject string `json:"subject"`
}

// boundStub is a sign-in plugin with a public mutation and a public query
// that succeed or refuse as their input says, naming a person when told.
type boundStub struct {
	mut, qry *auth.Op[outcome, auth.Done]
}

func newBoundStub() *boundStub {
	run := func(_ context.Context, c *auth.Call, in outcome) (auth.Done, error) {
		if in.Subject != "" {
			c.Annotate(auth.AnnotationSubject, in.Subject)
		}
		switch {
		case in.Other:
			return auth.Done{}, errOther
		case in.Fail:
			return auth.Done{}, errBogus
		}
		return auth.Done{OK: true}, nil
	}
	return &boundStub{
		mut: auth.Define(auth.OpInfo{ID: "acme.token", Kind: auth.Mutation, Require: auth.Public, Path: "/token"}, run),
		qry: auth.Define(auth.OpInfo{ID: "acme.callback", Kind: auth.Query, Require: auth.Public, Path: "/callback"}, run),
	}
}

func (*boundStub) Name() string                   { return "acme" }
func (*boundStub) SignsIn() bool                  { return true }
func (s *boundStub) Operations() []auth.Operation { return []auth.Operation{s.mut, s.qry} }

// boundEnv is an Auth with the stub and the audit plugin on a sink, a clock
// the test moves, and a logger the test reads.
type boundEnv struct {
	a    *auth.Auth
	stub *boundStub
	sink *boundSink
	now  time.Time
	log  *bytes.Buffer
	mu   sync.Mutex
}

func newBoundEnv(t *testing.T, opts ...Option) *boundEnv {
	t.Helper()
	return newBoundEnvCore(t, nil, opts...)
}

// newBoundEnvCore is newBoundEnv with core options added to auth.New.
func newBoundEnvCore(t *testing.T, core []auth.Option, opts ...Option) *boundEnv {
	t.Helper()
	env := &boundEnv{stub: newBoundStub(), sink: &boundSink{}, now: time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC), log: &bytes.Buffer{}}
	clock := func() time.Time { env.mu.Lock(); defer env.mu.Unlock(); return env.now }
	a, err := auth.New(append([]auth.Option{
		auth.WithClock(clock), auth.WithRateStore(auth.NewMemoryRateStore(clock)),
		auth.WithLogger(slog.New(slog.NewTextHandler(env.log, nil))),
		auth.WithPlugins(env.stub, New(append([]Option{To(env.sink)}, opts...)...)),
	}, core...)...)
	if err != nil {
		t.Fatal(err)
	}
	env.a = a
	return env
}

func (env *boundEnv) advance(d time.Duration) {
	env.mu.Lock()
	env.now = env.now.Add(d)
	env.mu.Unlock()
}

// from is a signed-out HTTP request from ip.
func (env *boundEnv) from(ip string) context.Context {
	return env.a.WithRequest(context.Background(), auth.Request{Transport: auth.TransportHTTP, Client: auth.Client{IP: ip, UserAgent: "test"}})
}

// times runs op n times from ip with in.
func (env *boundEnv) times(t *testing.T, op *auth.Op[outcome, auth.Done], ip string, in outcome, n int) {
	t.Helper()
	for range n {
		if _, err := op.Call(env.from(ip), in); (err != nil) != (in.Fail || in.Other) {
			t.Fatalf("call %+v: %v", in, err)
		}
	}
}

// TestAnonymousRefusals_BoundedPerAddressOperationAndCode: 200 refused
// anonymous calls from one address leave at most the bound (plus one) rows;
// another address, another code and another operation each have their own
// budget; two addresses of one IPv6 /64 share one; the next window records
// again; the first dropped refusal of a window is logged once without the
// address. A refusal that names a person and every success are recorded
// whatever their number.
func TestAnonymousRefusals_BoundedPerAddressOperationAndCode(t *testing.T) {
	env := newBoundEnv(t)
	tok, cb := env.stub.mut, env.stub.qry
	const flood = 200
	env.times(t, tok, "203.0.113.7", outcome{Fail: true}, flood)
	if got := env.sink.count("acme.token", false); got > DefaultAnonymousRefusalLimit+1 || got < DefaultAnonymousRefusalLimit {
		t.Fatalf("%d refusals from one address wrote %d rows, want the bound %d", flood, got, DefaultAnonymousRefusalLimit)
	}
	base := env.sink.count("acme.token", false)
	// Another address, another code: each its own budget.
	env.times(t, tok, "198.51.100.9", outcome{Fail: true}, 1)
	env.times(t, tok, "203.0.113.7", outcome{Other: true}, 1)
	if got := env.sink.count("acme.token", false); got != base+2 {
		t.Fatalf("another address and another code: %d rows, want %d", got, base+2)
	}
	// Another operation (a query, recorded through FailuresOnly below, not
	// here): not watched, so nothing; the bound never adds rows.
	env.times(t, cb, "203.0.113.7", outcome{Fail: true}, 3)
	if got := env.sink.count("acme.callback", false); got != 0 {
		t.Fatalf("an unwatched query wrote %d rows", got)
	}
	// One /64 is one client.
	env.times(t, tok, "2001:db8:1:2::1", outcome{Fail: true}, DefaultAnonymousRefusalLimit)
	env.times(t, tok, "2001:db8:1:2::ffff", outcome{Fail: true}, 5)
	if got := env.sink.count("acme.token", false); got != base+2+DefaultAnonymousRefusalLimit {
		t.Fatalf("one /64: %d rows, want %d", got, base+2+DefaultAnonymousRefusalLimit)
	}
	// A refusal that names a person is never bounded, nor is a success.
	env.times(t, tok, "203.0.113.7", outcome{Fail: true, Subject: "usr_alice"}, 50)
	env.times(t, tok, "203.0.113.7", outcome{}, 50)
	if got := env.sink.count("acme.token", true); got != 50 {
		t.Fatalf("successes: %d rows, want 50", got)
	}
	named := 0
	for _, e := range env.sink.events {
		if e.SubjectID == "usr_alice" {
			named++
		}
	}
	if named != 50 {
		t.Fatalf("refusals about a person: %d rows, want 50", named)
	}
	// The drop was logged once per (op, code, address) window, without the
	// address.
	if n := strings.Count(env.log.String(), "over the bound"); n != 2 {
		t.Fatalf("drop logged %d times, want 2 (one per flooded key):\n%s", n, env.log)
	}
	if strings.Contains(env.log.String(), "203.0.113.7") || strings.Contains(env.log.String(), "2001:db8") {
		t.Fatalf("the log names the address:\n%s", env.log)
	}
	// The next window records again.
	before := env.sink.count("acme.token", false)
	env.advance(DefaultAnonymousRefusalWindow)
	env.times(t, tok, "203.0.113.7", outcome{Fail: true}, 1)
	if got := env.sink.count("acme.token", false); got != before+1 {
		t.Fatalf("next window: %d rows, want %d", got, before+1)
	}
}

// TestAnonymousRefusals_OptionsAndOptBack: AnonymousRefusals sets the bound,
// UnboundedAnonymousRefusals records every refusal as before the bound
// existed, a limit or window that is not positive fails auth.New, and a Go
// call with no client address is never bounded.
func TestAnonymousRefusals_OptionsAndOptBack(t *testing.T) {
	env := newBoundEnv(t, AnonymousRefusals(5, time.Minute))
	env.times(t, env.stub.mut, "203.0.113.7", outcome{Fail: true}, 40)
	if got := env.sink.count("acme.token", false); got != 5 {
		t.Fatalf("AnonymousRefusals(5): %d rows", got)
	}
	env.advance(time.Minute)
	env.times(t, env.stub.mut, "203.0.113.7", outcome{Fail: true}, 1)
	if got := env.sink.count("acme.token", false); got != 6 {
		t.Fatalf("AnonymousRefusals window: %d rows", got)
	}

	open := newBoundEnv(t, UnboundedAnonymousRefusals())
	open.times(t, open.stub.mut, "203.0.113.7", outcome{Fail: true}, 200)
	if got := open.sink.count("acme.token", false); got != 200 {
		t.Fatalf("UnboundedAnonymousRefusals: %d rows, want 200", got)
	}

	goCalls := newBoundEnv(t, AnonymousRefusals(1, time.Minute))
	for range 3 {
		if _, err := goCalls.stub.mut.Call(context.Background(), outcome{Fail: true}); !errors.Is(err, errBogus) {
			t.Fatal(err)
		}
	}
	if got := goCalls.sink.count("acme.token", false); got != 3 {
		t.Fatalf("Go calls without an address: %d rows, want 3", got)
	}

	for _, o := range []Option{AnonymousRefusals(0, time.Minute), AnonymousRefusals(5, 0), AnonymousRefusals(-1, time.Minute)} {
		_, err := auth.New(auth.WithPlugins(newBoundStub(), New(To(&boundSink{}), o)))
		if err == nil || !strings.Contains(err.Error(), "audit.AnonymousRefusals") {
			t.Fatalf("a bound that removes the protection must fail auth.New naming the option, got %v", err)
		}
	}
}

// TestFailuresOnly_RecordsRefusalsNotSuccesses: a listed mutation records a
// refusal and not a success; a listed query records its refusals though
// queries are not recorded by default; Skip wins; an unlisted mutation
// still records both.
func TestFailuresOnly_RecordsRefusalsNotSuccesses(t *testing.T) {
	env := newBoundEnv(t, FailuresOnly("acme.token", "acme.callback"))
	env.times(t, env.stub.mut, "203.0.113.7", outcome{}, 3)
	env.times(t, env.stub.mut, "203.0.113.7", outcome{Fail: true}, 2)
	env.times(t, env.stub.qry, "203.0.113.7", outcome{}, 3)
	env.times(t, env.stub.qry, "203.0.113.7", outcome{Fail: true, Subject: "usr_alice"}, 2)
	if got := env.sink.count("acme.token", true); got != 0 {
		t.Fatalf("FailuresOnly recorded %d successes", got)
	}
	if got := env.sink.count("acme.token", false); got != 2 {
		t.Fatalf("FailuresOnly recorded %d of 2 refusals", got)
	}
	if ok, failed := env.sink.count("acme.callback", true), env.sink.count("acme.callback", false); ok != 0 || failed != 2 {
		t.Fatalf("listed query: %d successes, %d refusals; want 0 and 2", ok, failed)
	}

	skipped := newBoundEnv(t, FailuresOnly("acme.token"), Skip("acme.token"))
	skipped.times(t, skipped.stub.mut, "203.0.113.7", outcome{Fail: true}, 2)
	if n := len(skipped.sink.events); n != 0 {
		t.Fatalf("Skip must win over FailuresOnly, got %d rows", n)
	}

	plain := newBoundEnv(t)
	plain.times(t, plain.stub.mut, "203.0.113.7", outcome{}, 1)
	plain.times(t, plain.stub.mut, "203.0.113.7", outcome{Fail: true}, 1)
	if plain.sink.count("acme.token", true) != 1 || plain.sink.count("acme.token", false) != 1 {
		t.Fatalf("unlisted mutation: %+v", plain.sink.events)
	}
}

// TestAnonymousRefusals_FollowWithIPv6Prefix: the bound groups addresses as
// the app's ByIP rules do (auth.WithIPv6Prefix through
// auth.Auth.RateAddressKey). Under a /48 two addresses in different /64s of
// one site share one budget; under IPv6PrefixBits two addresses of one /64
// each have their own.
func TestAnonymousRefusals_FollowWithIPv6Prefix(t *testing.T) {
	site := newBoundEnvCore(t, []auth.Option{auth.WithIPv6Prefix(48)})
	site.times(t, site.stub.mut, "2001:db8:1:2::1", outcome{Fail: true}, DefaultAnonymousRefusalLimit)
	site.times(t, site.stub.mut, "2001:db8:1:3::1", outcome{Fail: true}, 5)
	if got := site.sink.count("acme.token", false); got != DefaultAnonymousRefusalLimit {
		t.Fatalf("WithIPv6Prefix(48): two /64s of one /48 wrote %d rows, want one budget of %d", got, DefaultAnonymousRefusalLimit)
	}
	each := newBoundEnvCore(t, []auth.Option{auth.WithIPv6Prefix(auth.IPv6PrefixBits)})
	each.times(t, each.stub.mut, "2001:db8:1:2::1", outcome{Fail: true}, DefaultAnonymousRefusalLimit)
	each.times(t, each.stub.mut, "2001:db8:1:2::2", outcome{Fail: true}, 5)
	if got := each.sink.count("acme.token", false); got != DefaultAnonymousRefusalLimit+5 {
		t.Fatalf("WithIPv6Prefix(IPv6PrefixBits): two addresses of one /64 wrote %d rows, want %d (a budget each)", got, DefaultAnonymousRefusalLimit+5)
	}
}

// brokenRates is a rate store that always fails.
type brokenRates struct{}

func (brokenRates) Hit(context.Context, string, time.Duration) (int, error) {
	return 0, errors.New("store down")
}

// TestAnonymousRefusals_StoreFailureRecords: when the rate store cannot
// count, every refusal is recorded and the failure logged: a broken counter
// must not hide refusals.
func TestAnonymousRefusals_StoreFailureRecords(t *testing.T) {
	sink, log := &boundSink{}, &bytes.Buffer{}
	stub := newBoundStub()
	a, err := auth.New(auth.WithRateStore(brokenRates{}), auth.WithLogger(slog.New(slog.NewTextHandler(log, nil))),
		auth.WithPlugins(stub, New(To(sink), AnonymousRefusals(1, time.Minute))))
	if err != nil {
		t.Fatal(err)
	}
	ctx := a.WithRequest(context.Background(), auth.Request{Transport: auth.TransportHTTP, Client: auth.Client{IP: "203.0.113.7"}})
	for range 4 {
		if _, err := stub.mut.Call(ctx, outcome{Fail: true}); !errors.Is(err, errBogus) {
			t.Fatal(err)
		}
	}
	if got := sink.count("acme.token", false); got != 4 {
		t.Fatalf("store down: %d rows, want 4", got)
	}
	if !strings.Contains(log.String(), "counting an anonymous refusal failed") {
		t.Fatalf("the store failure was not logged:\n%s", log)
	}
}
