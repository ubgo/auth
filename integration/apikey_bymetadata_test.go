package integration

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/ubgo/auth/plugin/apikey"
	"github.com/ubgo/auth/plugin/organization"
)

// bmValid reports whether secret still verifies, through the cache when the
// plugin has one.
func bmValid(t *testing.T, ak *apikey.Plugin, secret string) bool {
	t.Helper()
	v, err := ak.Verify(context.Background(), secret)
	if err != nil {
		t.Fatal(err)
	}
	return v.Valid
}

// TestAPIKey_DeleteKeysByMetadata: every key whose metadata has the named
// top-level string members goes with its cache entry, so a cached key stops
// at once; near misses (another value, a number, a nested member, no
// metadata) stay; an empty match is refused; a cache entry that cannot be
// dropped fails the call and deletes nothing.
func TestAPIKey_DeleteKeysByMetadata(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		c := &r6FailingCache{inner: apikey.NewMemoryCacheAt(e.clock.Now)}
		a, ak, up := r6Keyed(t, e, apikey.Scopes("read"), apikey.WithCache(c, 0))
		bg := context.Background()
		mk := func(meta string) apikey.CreateResult {
			in := apikey.CreateRequest{Name: "k"}
			if meta != "" {
				in.Metadata = json.RawMessage(meta)
			}
			return must[apikey.CreateResult](t)(ak.CreateFor(bg, up.User.ID, in, apikey.Limits{}))
		}
		bound := mk(`{"workspace":"ws_1"}`)
		boundToo := mk(`{"env":"prod", "workspace":"ws_1"}`)
		stay := []apikey.CreateResult{
			mk(`{"workspace":"ws_10"}`),
			mk(`{"workspace":"WS_1"}`),
			mk(`{"other":{"workspace":"ws_1"}}`),
			mk(`{"workspace":1}`),
			mk(`{"work_space":"ws_1"}`),
			mk(""),
		}
		odd := mk(`{"workspace":"<a&b>"}`)
		if !bmValid(t, ak, bound.Secret) {
			t.Fatal("the bound key does not verify before the delete")
		}

		if n, err := ak.DeleteKeysByMetadata(bg, nil); !errors.Is(err, apikey.ErrEmptyMetadataMatch) || n != 0 {
			t.Fatalf("empty match = %d, %v", n, err)
		}
		c.del = true
		if n, err := ak.DeleteKeysByMetadata(bg, map[string]string{"workspace": "ws_1"}); !errors.Is(err, errCacheDown) || n != 0 {
			t.Fatalf("delete with a failing cache = %d, %v", n, err)
		}
		if !r6Exists(t, a, bound.Key.ID) || !r6Exists(t, a, boundToo.Key.ID) {
			t.Fatal("a key went although its cache entry stayed")
		}
		c.del = false

		if n, err := ak.DeleteKeysByMetadata(bg, map[string]string{"workspace": "ws_1"}); err != nil || n != 2 {
			t.Fatalf("delete ws_1 = %d, %v", n, err)
		}
		if r6Exists(t, a, bound.Key.ID) || r6Exists(t, a, boundToo.Key.ID) {
			t.Fatal("a bound key survived")
		}
		if bmValid(t, ak, bound.Secret) {
			t.Fatal("the cached key still verifies after its delete")
		}
		for _, k := range append(stay, odd) {
			if !r6Exists(t, a, k.Key.ID) {
				t.Fatalf("key %s went although its metadata does not match", k.Key.ID)
			}
		}
		// Every named member must match; the stored HTML escapes decode.
		if n, err := ak.DeleteKeysByMetadata(bg, map[string]string{"workspace": "<a&b>", "env": "prod"}); err != nil || n != 0 {
			t.Fatalf("two members, one missing = %d, %v", n, err)
		}
		if n, err := ak.DeleteKeysByMetadata(bg, map[string]string{"workspace": "<a&b>"}); err != nil || n != 1 || r6Exists(t, a, odd.Key.ID) {
			t.Fatalf("escaped value = %d, %v", n, err)
		}
	})
}

// TestAPIKey_DeleteKeysByMetadataInOrgDeleteHook: called from
// organization's AfterDeleteOrg with the hook's ctx, the delete joins the
// organization delete's transaction: a hook that fails after it rolls the
// keys back with the organization, and a delete that goes through removes
// the keys of every user bound to it, members or not.
func TestAPIKey_DeleteKeysByMetadataInOrgDeleteHook(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		veto := errors.New("vetoed")
		var fail bool
		var seen int64
		ak := apikey.New(apikey.Scopes("read"), apikey.WithCache(apikey.NewMemoryCacheAt(e.clock.Now), 0))
		org := organization.New(organization.WithHooks(organization.Hooks{
			AfterDeleteOrg: func(ctx context.Context, o organization.Org) error {
				n, err := ak.DeleteKeysByMetadata(ctx, map[string]string{"tenant": o.ID})
				if err != nil {
					return err
				}
				seen = n
				if fail {
					return veto
				}
				return nil
			},
		}))
		w := orgSetupWith(t, e, org, ak)
		bob := w.orgUser(t, e, "bob@example.com") // never a member, or one who left
		bg := context.Background()
		meta := json.RawMessage(`{"tenant":"` + w.o.ID + `"}`)
		mine := must[apikey.CreateResult](t)(ak.CreateFor(bg, w.owner.User.ID, apikey.CreateRequest{Name: "o", Metadata: meta}, apikey.Limits{}))
		bobs := must[apikey.CreateResult](t)(ak.CreateFor(bg, bob.User.ID, apikey.CreateRequest{Name: "b", Metadata: meta}, apikey.Limits{}))
		other := must[apikey.CreateResult](t)(ak.CreateFor(bg, w.owner.User.ID, apikey.CreateRequest{Name: "x", Metadata: json.RawMessage(`{"tenant":"org_other"}`)}, apikey.Limits{}))
		if !bmValid(t, ak, mine.Secret) || !bmValid(t, ak, bobs.Secret) {
			t.Fatal("bound keys do not verify before the delete")
		}

		fail = true
		if err := w.org.Delete(request(w.a, w.owner.Token), w.o.ID); !errors.Is(err, veto) {
			t.Fatalf("vetoed delete: %v", err)
		}
		if seen != 2 {
			t.Fatalf("the hook's delete saw %d keys, want 2", seen)
		}
		if !r6Exists(t, w.a, mine.Key.ID) || !r6Exists(t, w.a, bobs.Key.ID) || !bmValid(t, ak, mine.Secret) {
			t.Fatal("the keys' delete did not roll back with the organization's")
		}

		fail = false
		if err := w.org.Delete(request(w.a, w.owner.Token), w.o.ID); err != nil {
			t.Fatal(err)
		}
		if r6Exists(t, w.a, mine.Key.ID) || r6Exists(t, w.a, bobs.Key.ID) || bmValid(t, ak, mine.Secret) || bmValid(t, ak, bobs.Secret) {
			t.Fatal("a key bound to the deleted organization survived")
		}
		if !r6Exists(t, w.a, other.Key.ID) {
			t.Fatal("another organization's key went")
		}
	})
}

// TestAPIKey_DeleteKeysByMetadataFaults: every database failure reaches the
// caller.
func TestAPIKey_DeleteKeysByMetadataFaults(t *testing.T) {
	sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error {
		em, pw := e.emailPlugin(), e.passwordPlugin()
		ak := apikey.New(apikey.Scopes("read"), apikey.WithCache(apikey.NewMemoryCache(), 0))
		a := e.newAuth(t, nil, em, pw, ak)
		up := signUpVerified(t, e.env, a, pw, em)
		must[apikey.CreateResult](t)(ak.CreateFor(context.Background(), up.User.ID, apikey.CreateRequest{Name: "k", Metadata: json.RawMessage(`{"tenant":"t1"}`)}, apikey.Limits{}))
		return func(ctx context.Context) error {
			_, err := ak.DeleteKeysByMetadata(ctx, map[string]string{"tenant": "t1"})
			return err
		}
	})
}
