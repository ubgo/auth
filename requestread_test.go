package auth_test

import (
	"context"
	"errors"
	"testing"

	"github.com/ubgo/auth"
)

// readPlugin has one Query and two Mutations that read through
// auth.RequestRead, so a test can count how often the loader runs and see
// what each operation was answered.
type readPlugin struct {
	query, write, failWrite *auth.Op[struct{}, echoOut]
	loads                   int
	// value is what the loader reads, standing in for a row in the database.
	value string
	// sawInWrite is what the Mutation read, before it wrote.
	sawInWrite string
}

type readKey struct{ id string }

var errWriteFailed = auth.NewError("readp.failed", 409, "It failed.")

func (p *readPlugin) load(ctx context.Context) (string, error) {
	return auth.RequestRead(ctx, readKey{"x"}, func(context.Context) (string, error) {
		p.loads++
		return p.value, nil
	})
}

func newReadPlugin() *readPlugin {
	p := &readPlugin{value: "admin"}
	p.query = auth.Define(auth.OpInfo{ID: "readp.query", Kind: auth.Query, Require: auth.Public, Path: "/query"},
		func(ctx context.Context, _ *auth.Call, _ struct{}) (echoOut, error) {
			v, err := p.load(ctx)
			return echoOut{Text: v}, err
		})
	p.write = auth.Define(auth.OpInfo{ID: "readp.write", Kind: auth.Mutation, Require: auth.Public, Path: "/write"},
		func(ctx context.Context, _ *auth.Call, _ struct{}) (echoOut, error) {
			v, err := p.load(ctx) // the check a mutation makes before it writes
			p.sawInWrite = v
			p.value = "member" // the write
			return echoOut{Text: v}, err
		})
	p.failWrite = auth.Define(auth.OpInfo{ID: "readp.failwrite", Kind: auth.Mutation, Require: auth.Public, Path: "/failwrite"},
		func(ctx context.Context, _ *auth.Call, _ struct{}) (echoOut, error) {
			p.value = "owner" // written, then the call fails
			return echoOut{}, errWriteFailed
		})
	return p
}

func (p *readPlugin) Name() string  { return "readp" }
func (p *readPlugin) SignsIn() bool { return true }
func (p *readPlugin) Operations() []auth.Operation {
	return []auth.Operation{p.query, p.write, p.failWrite}
}

func wireReads(t *testing.T, opts ...auth.Option) (*auth.Auth, *readPlugin) {
	t.Helper()
	p := newReadPlugin()
	a, err := newAuth(append([]auth.Option{auth.WithPlugins(p)}, opts...)...)
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	return a, p
}

func request(a *auth.Auth) context.Context {
	return a.WithRequest(context.Background(), auth.Request{Transport: auth.TransportGo})
}

func query(t *testing.T, p *readPlugin, ctx context.Context) string {
	t.Helper()
	out, err := p.query.Call(ctx, struct{}{})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	return out.Text
}

func TestRequestRead_OffByDefault(t *testing.T) {
	a, p := wireReads(t)
	ctx := request(a)
	query(t, p, ctx)
	query(t, p, ctx)
	if p.loads != 2 {
		t.Fatalf("loads = %d, want 2: without WithRequestReadCache every read goes to the database", p.loads)
	}
}

func TestRequestRead_OncePerRequest(t *testing.T) {
	a, p := wireReads(t, auth.WithRequestReadCache())
	ctx := request(a)
	for range 3 {
		if got := query(t, p, ctx); got != "admin" {
			t.Fatalf("query = %q, want admin", got)
		}
	}
	if p.loads != 1 {
		t.Fatalf("loads = %d in one request, want 1", p.loads)
	}
	query(t, p, request(a)) // another request never sees this one's reads
	if p.loads != 2 {
		t.Fatalf("loads = %d after a second request, want 2", p.loads)
	}
	query(t, p, context.Background()) // outside a request nothing is cached
	query(t, p, context.Background())
	if p.loads != 4 {
		t.Fatalf("loads = %d after two reads outside a request, want 4", p.loads)
	}
}

// A read cached before a Mutation must not answer a read after it: the
// Mutation may have changed it. Break-verify: remove the dropRequestReads
// defer in executeCall and the second query answers the stale "admin".
func TestRequestRead_MutationDropsTheCache(t *testing.T) {
	a, p := wireReads(t, auth.WithRequestReadCache())
	ctx := request(a)
	query(t, p, ctx)
	if _, err := p.write.Call(ctx, struct{}{}); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got := query(t, p, ctx); got != "member" {
		t.Fatalf("query after the mutation = %q, want member (the cached admin was served)", got)
	}
}

// A Mutation that fails may still have changed something the cache holds (a
// row outside its transaction, a store without one): its failure drops the
// cache too.
func TestRequestRead_FailedMutationDropsTheCache(t *testing.T) {
	a, p := wireReads(t, auth.WithRequestReadCache())
	ctx := request(a)
	query(t, p, ctx)
	if _, err := p.failWrite.Call(ctx, struct{}{}); !errors.Is(err, errWriteFailed) {
		t.Fatalf("failWrite: %v, want errWriteFailed", err)
	}
	if got := query(t, p, ctx); got != "owner" {
		t.Fatalf("query after the failed mutation = %q, want owner", got)
	}
}

// The check a Mutation makes before it writes reads the database, never a
// value an earlier read of the request cached: here the role changed (another
// request demoted the caller) after the page read it, and the Mutation must
// see the demotion. Break-verify: remove the Mutation bypass in RequestRead
// and the Mutation decides on the stale "admin".
func TestRequestRead_MutationNeverReadsTheCache(t *testing.T) {
	a, p := wireReads(t, auth.WithRequestReadCache())
	ctx := request(a)
	query(t, p, ctx) // caches admin
	p.value = "member"
	if _, err := p.write.Call(ctx, struct{}{}); err != nil {
		t.Fatalf("write: %v", err)
	}
	if p.sawInWrite != "member" {
		t.Fatalf("the mutation read %q, want member: it decided on the request's cached read", p.sawInWrite)
	}
}

func TestRequestRead_ErrorsAreNotCached(t *testing.T) {
	a, _ := wireReads(t, auth.WithRequestReadCache())
	ctx := request(a)
	calls := 0
	boom := errors.New("boom")
	for range 2 {
		_, err := auth.RequestRead(ctx, readKey{"e"}, func(context.Context) (int, error) { calls++; return 0, boom })
		if !errors.Is(err, boom) {
			t.Fatalf("err = %v, want boom", err)
		}
	}
	if calls != 2 {
		t.Fatalf("loader ran %d times, want 2: a failed read was cached", calls)
	}
}

func TestRequestRead_KeysDoNotMix(t *testing.T) {
	a, _ := wireReads(t, auth.WithRequestReadCache())
	ctx := request(a)
	one := func(context.Context) (string, error) { return "one", nil }
	two := func(context.Context) (string, error) { return "two", nil }
	if v, _ := auth.RequestRead(ctx, readKey{"1"}, one); v != "one" {
		t.Fatalf("key 1 = %q", v)
	}
	if v, _ := auth.RequestRead(ctx, readKey{"2"}, two); v != "two" {
		t.Fatalf("key 2 = %q, want two", v)
	}
	// The same key read as another type is a miss, never a panic.
	if v, _ := auth.RequestRead(ctx, readKey{"1"}, func(context.Context) (int, error) { return 7, nil }); v != 7 {
		t.Fatalf("key 1 as int = %d, want 7", v)
	}
}
