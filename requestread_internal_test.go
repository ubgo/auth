package auth

import (
	"context"
	"testing"
)

// A read inside a transaction goes to the database: the transaction may have
// written what an earlier read of the request cached, and only it can see its
// own writes. Break-verify: drop the txFrom check in RequestRead.
func TestRequestRead_TransactionBypassesTheCache(t *testing.T) {
	a := &Auth{requestReads: true}
	ctx := a.WithRequest(context.Background(), Request{Transport: TransportGo})
	loads := 0
	load := func(context.Context) (int, error) { loads++; return loads, nil }
	if v, _ := RequestRead(ctx, "k", load); v != 1 {
		t.Fatalf("first read = %d, want 1", v)
	}
	txCtx := context.WithValue(ctx, txKey{}, &txState{})
	if v, _ := RequestRead(txCtx, "k", load); v != 2 {
		t.Fatalf("read inside a transaction = %d, want 2 (it was served from the cache)", v)
	}
	// What the transaction read is not cached for the request either.
	if v, _ := RequestRead(ctx, "k", load); v != 1 {
		t.Fatalf("read after = %d, want the request's own 1", v)
	}
	dropRequestReads(ctx)
	if v, _ := RequestRead(ctx, "k", load); v != 3 {
		t.Fatalf("read after a drop = %d, want 3", v)
	}
}
