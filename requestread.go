package auth

import (
	"context"
	"sync"
)

// WithRequestReadCache lets a plugin answer the same read once per request
// (RequestRead). A page that shows the caller's organizations, members and
// role from several components then asks the database once for each, not
// once per component.
//
// What a reader can see: a read made earlier in the same request, unchanged
// by anything the request did since. Every Mutation (whether it succeeded or
// not) and every transaction (Tx) that ends clears the request's cached
// reads, and a read made inside a Mutation or a transaction always goes to
// the database, so a check an operation makes before it writes never uses a
// cached answer. A change another request commits while this one runs is not
// seen by a read this request already made: the window is one request, the
// same a reader has that loads a value once and passes it around. Outside a
// request (a job, a direct Go call with no WithRequest) nothing is cached.
// Off by default.
//
//ds:def id=opt-withrequestreadcache-7kq2vz9m owner=@khanakia stability=stable
func WithRequestReadCache() Option { return func(s *settings) { s.requestReads = true } }

// RequestRead returns load's answer for key, reusing the answer an earlier
// call with an equal key made in the same request when WithRequestReadCache
// is on. key must be comparable; use an unexported key type of your own
// package so two plugins never share an entry, and put in it everything the
// answer depends on (the ids it reads by). An error is never cached.
//
// load runs every time when the option is off, outside a request, inside a
// transaction (Tx, and every Mutation's own) and inside a Mutation, so a
// plugin can call RequestRead from every path and still read its own writes.
// Two concurrent calls with the same key may both run load; the last answer
// is kept.
//
//ds:def id=core-requestread-3wq8nd5c owner=@khanakia stability=stable
func RequestRead[T any](ctx context.Context, key any, load func(context.Context) (T, error)) (T, error) {
	st := stateFrom(ctx)
	if st == nil || st.a == nil || !st.a.requestReads || txFrom(ctx) != nil {
		return load(ctx)
	}
	if op, ok := OperationOf(ctx); ok && op.Kind == Mutation {
		return load(ctx)
	}
	if v, ok := st.reads.get(key); ok {
		if t, ok := v.(T); ok {
			return t, nil
		}
	}
	v, err := load(ctx)
	if err != nil {
		return v, err
	}
	st.reads.put(key, v)
	return v, nil
}

// requestReads holds one request's cached reads (RequestRead).
type requestReads struct {
	mu sync.Mutex
	m  map[any]any
}

func (r *requestReads) get(key any) (any, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.m[key]
	return v, ok
}

func (r *requestReads) put(key, v any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m == nil {
		r.m = map[any]any{}
	}
	r.m[key] = v
}

func (r *requestReads) clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.m)
}

// dropRequestReads forgets the cached reads of the request in ctx, after
// something that may have written: a Mutation or a transaction.
func dropRequestReads(ctx context.Context) {
	if st := stateFrom(ctx); st != nil {
		st.reads.clear()
	}
}
