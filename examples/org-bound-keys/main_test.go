package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/ubgo/auth/authtest"
)

// The program runs end to end: the keys bound to acme, the departed
// member's included, stop verifying once acme is deleted; widgets' key
// keeps working.
//
//ds:def id=testorgboundkeys-run-3vk9mw2x owner=@khanakia stability=stable
func TestOrgBoundKeys_Run(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"before: alice@acme key valid=true", "before: bob (left acme) key valid=true",
		"after: alice@acme key valid=false", "after: bob (left acme) key valid=false", "after: carol@widgets key valid=true",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, out.String())
		}
	}
}

// The keys' delete joins the organization delete's transaction: when the
// app's own transaction around the delete rolls back, the organization and
// its keys both stay.
//
//ds:def id=testorgboundkeys-rollback-6xq2nw8m owner=@khanakia stability=stable
func TestOrgBoundKeys_RollbackKeepsKeys(t *testing.T) {
	ctx := context.Background()
	db := authtest.OpenGuardedDB(t, "sqlite", memoryDSN)
	db.SetMaxOpenConns(1)
	a, ak, org, err := newAuth(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); db.Close() })
	if _, err := a.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	w, err := setup(ctx, a, ak, org)
	if err != nil {
		t.Fatal(err)
	}
	later := errors.New("a later step of the app's delete failed")
	err = a.Tx(ctx, func(ctx context.Context, _ *sql.Tx) error {
		if err := org.DeleteFor(ctx, w.acme.ID); err != nil {
			return err
		}
		if ok, err := w.valid(ctx, w.aliceKey.Secret); err != nil || ok {
			t.Errorf("inside the transaction alice's key is valid=%v (%v), want gone", ok, err)
		}
		return later
	})
	if !errors.Is(err, later) {
		t.Fatalf("Tx = %v", err)
	}
	if _, err := org.GetFor(ctx, w.acme.ID); err != nil {
		t.Fatalf("acme after the rollback: %v", err)
	}
	for _, secret := range []string{w.aliceKey.Secret, w.bobKey.Secret} {
		if ok, err := w.valid(ctx, secret); err != nil || !ok {
			t.Fatalf("a bound key did not come back with the rollback: valid=%v %v", ok, err)
		}
	}
}
