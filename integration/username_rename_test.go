package integration

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/auth/plugin/username"
	"github.com/ubgo/sqlb"
)

// Handles that change: a user renames any time, the old handle is free for
// anyone at once, and nothing else about the account moves. These tests pin
// what an app that drops username.Immutable() relies on.

// renameHandles lists every handle row of userID as "value/raw", oldest
// first, so a test sees a second row a broken rename would leave.
func renameHandles(t *testing.T, a *auth.Auth, userID string) []string {
	t.Helper()
	var out []string
	for _, idn := range must[[]auth.Identity](t)(a.Identities(context.Background(), userID)) {
		if idn.Kind == username.KindUsername {
			out = append(out, idn.Value+"/"+idn.ValueRaw)
		}
	}
	return out
}

// TestUsernameRename_OldHandleIsFreeForAnother: alice renames, the old handle
// is available at once and bob claims it; alice keeps her user id, her
// session and her password, and signs in by the new handle only.
func TestUsernameRename_OldHandleIsFreeForAnother(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw, un := e.emailPlugin(), e.passwordPlugin(), username.New(username.Login())
		a := e.newAuth(t, nil, em, un, pw)
		up := signUpVerified(t, e, a, pw, em)
		ctx := request(a, up.Token)
		must[username.Result](t)(un.Set(ctx, "alice"))
		before := must[[]auth.Session](t)(a.Sessions(context.Background(), up.User.ID))

		if res, err := un.Set(ctx, "ally"); err != nil || res.Username != "ally" {
			t.Fatalf("rename = %+v %v", res, err)
		}
		if ok := must[bool](t)(un.Available(anon(a), "alice")); !ok {
			t.Fatal("the old handle must be available after the rename")
		}
		if _, err := pw.SignIn(anon(a), password.SignInRequest{Identifier: "alice", Password: secret}); !errors.Is(err, password.ErrInvalidCredentials) {
			t.Fatalf("sign-in by the released handle = %v, want invalid credentials", err)
		}
		in, err := pw.SignIn(anon(a), password.SignInRequest{Identifier: "ally", Password: secret})
		if err != nil || in.User.ID != up.User.ID {
			t.Fatalf("sign-in by the new handle = %v %v, want alice's id %s", in.User.ID, err, up.User.ID)
		}

		// The rename's own session is still alice's, and no session ended.
		if got := must[auth.User](t)(a.User(ctx, up.User.ID)); got.ID != up.User.ID {
			t.Fatalf("user after rename = %+v", got)
		}
		if _, err := un.Set(ctx, "ally"); err != nil {
			t.Fatalf("the session that renamed must still act for alice: %v", err)
		}
		after := must[[]auth.Session](t)(a.Sessions(context.Background(), up.User.ID))
		for _, s := range before {
			found := false
			for _, s2 := range after {
				found = found || s2.ID == s.ID
			}
			if !found {
				t.Fatalf("session %s ended by the rename", s.ID)
			}
		}

		bob, bobTok := identUser(t, a, "bob@example.com")
		if res, err := un.Set(request(a, bobTok), "Alice"); err != nil || res.Username != "alice" {
			t.Fatalf("bob claiming the freed handle = %+v %v", res, err)
		}
		idn := must[auth.Identity](t)(a.FindIdentity(context.Background(), username.KindUsername, "alice", false))
		if idn.UserID != bob {
			t.Fatalf("alice now belongs to %s, want bob %s", idn.UserID, bob)
		}
		if got := renameHandles(t, a, up.User.ID); len(got) != 1 || got[0] != "ally/ally" {
			t.Fatalf("alice's handles = %v, want only ally", got)
		}
	})
}

// errHandleHook is the failure the atomicity test injects.
var errHandleHook = errors.New("hook refused the release of the old handle")

// TestUsernameRename_IsAtomic: the new handle and the release of the old one
// commit together or not at all, through set and through Claim called on its
// own (outside any operation). A hook failing the delete of the old handle
// leaves the old handle in place and the new one unclaimed.
func TestUsernameRename_IsAtomic(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		var failDelete atomic.Bool
		hooks := auth.DataHooks{Identity: auth.TableHooks[auth.Identity]{
			BeforeDelete: func(_ context.Context, _ sqlb.DBTX, row *auth.Identity) error {
				if failDelete.Load() && row.Kind == username.KindUsername {
					return errHandleHook
				}
				return nil
			},
		}}
		un := username.New(username.Login())
		a := e.newAuth(t, []auth.Option{auth.WithDataHooks(hooks)}, e.emailPlugin(), e.passwordPlugin(), un)
		uid, tok := identUser(t, a, alice)
		must[username.Result](t)(un.Set(request(a, tok), "alice"))

		failDelete.Store(true)
		if _, err := un.Set(request(a, tok), "ally"); !errors.Is(err, errHandleHook) {
			t.Fatalf("set with the release refused = %v", err)
		}
		if err := un.Claim(context.Background(), uid, "ally"); !errors.Is(err, errHandleHook) {
			t.Fatalf("Claim with the release refused = %v", err)
		}
		if got := renameHandles(t, a, uid); len(got) != 1 || got[0] != "alice/alice" {
			t.Fatalf("handles after the failed renames = %v, want only alice", got)
		}
		if ok := must[bool](t)(un.Available(anon(a), "ally")); !ok {
			t.Fatal("a failed rename must not keep the new handle")
		}

		failDelete.Store(false)
		if err := un.Claim(context.Background(), uid, "ally"); err != nil {
			t.Fatal(err)
		}
		if got := renameHandles(t, a, uid); len(got) != 1 || got[0] != "ally/ally" {
			t.Fatalf("handles after Claim = %v, want only ally", got)
		}
	})
}

// TestUsernameRename_RaceForAFreedHandle: alice frees a handle and several
// users claim it at the same moment; exactly one gets it, every other gets
// auth.identity_taken, and the handle has one owner.
func TestUsernameRename_RaceForAFreedHandle(t *testing.T) {
	eachRaceEngine(t, func(t *testing.T, e *env) {
		un := username.New(username.Login())
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), un)
		_, aliceTok := identUser(t, a, alice)
		must[username.Result](t)(un.Set(request(a, aliceTok), "alice"))
		must[username.Result](t)(un.Set(request(a, aliceTok), "ally"))

		const claimants = 6
		toks := make([]auth.Token, claimants)
		for i := range toks {
			_, toks[i] = identUser(t, a, "")
		}
		start := make(chan struct{})
		errs := make([]error, claimants)
		var wg sync.WaitGroup
		for i := range toks {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, errs[i] = un.Set(request(a, toks[i]), "alice")
			}()
		}
		close(start)
		wg.Wait()
		won := 0
		for i, err := range errs {
			switch {
			case err == nil:
				won++
			case errors.Is(err, auth.ErrIdentityTaken):
			default:
				t.Errorf("claimant %d = %v, want success or auth.identity_taken", i, err)
			}
		}
		if won != 1 {
			t.Fatalf("%d claimants got the freed handle, want exactly 1", won)
		}
		var n int
		if err := e.db.QueryRow("SELECT COUNT(*) FROM " + tbl(auth.TableNameIdentity) + " WHERE kind = 'username' AND value = 'alice'").Scan(&n); err != nil || n != 1 {
			t.Fatalf("rows holding alice = %d %v, want 1", n, err)
		}
	})
}

// renameRace holds the first of two renames of one user inside its
// transaction, after it created its new handle and before it released the
// old one, and lets it go once the second rename has had the chance to read
// the user's handles: when the second inserts its own handle (a rename
// without the user lock gets that far on stale reads) or after
// renameRaceGrace (a locked rename waits for the first and never gets
// there).
type renameRace struct {
	armed     atomic.Bool
	watching  atomic.Bool
	holding   chan struct{}
	release   chan struct{}
	inserting chan struct{}
	once      sync.Once
}

// renameRaceGrace is how long the held rename waits for the second to reach
// its insert before it is let go anyway.
const renameRaceGrace = 500 * time.Millisecond

// Start sees every span; while watching, the first insert into the identity
// table is the second rename's.
func (r *renameRace) Start(ctx context.Context, s auth.SpanInfo) (context.Context, auth.Span) {
	if r.watching.Load() && s.Kind == auth.SpanDatabase && s.DBOperation == tracedInsert && s.Table == tbl(auth.TableNameIdentity) {
		r.once.Do(func() { close(r.inserting) })
	}
	return ctx, noSpan{}
}

// tracedInsert is SpanInfo.DBOperation for an INSERT statement.
const tracedInsert = "insert"

// TestUsernameRename_TwoRenamesOfOneUserLeaveOneHandle: a double-submitted
// settings form, or the user and an operator renaming at once. The second
// rename must see the first's committed handle and replace it, so the user
// ends with exactly one handle, the second's, and both calls succeed.
func TestUsernameRename_TwoRenamesOfOneUserLeaveOneHandle(t *testing.T) {
	for _, viaSet := range []bool{false, true} {
		t.Run(map[bool]string{false: "second by Claim", true: "second by set"}[viaSet], func(t *testing.T) { twoRenamesOfOneUser(t, viaSet) })
	}
}

// twoRenamesOfOneUser runs the race of the test above, the second rename by
// set (inside the pipeline's transaction) or by Claim (its own).
func twoRenamesOfOneUser(t *testing.T, viaSet bool) {
	eachRaceEngine(t, func(t *testing.T, e *env) {
		r := &renameRace{holding: make(chan struct{}), release: make(chan struct{}), inserting: make(chan struct{})}
		hooks := auth.DataHooks{Identity: auth.TableHooks[auth.Identity]{
			AfterCreate: func(_ context.Context, _ sqlb.DBTX, row *auth.Identity) error {
				if row.Kind == username.KindUsername && r.armed.CompareAndSwap(true, false) {
					close(r.holding)
					<-r.release
				}
				return nil
			},
		}}
		un := username.New(username.Login())
		a := e.newAuth(t, []auth.Option{auth.WithDataHooks(hooks), auth.WithTracer(r)}, e.emailPlugin(), e.passwordPlugin(), un)
		uid, tok := identUser(t, a, alice)
		must[username.Result](t)(un.Set(request(a, tok), "alice"))

		first, second := make(chan error, 1), make(chan error, 1)
		r.armed.Store(true)
		go func() { _, err := un.Set(request(a, tok), "first"); first <- err }()
		select {
		case <-r.holding:
		case <-time.After(10 * time.Second):
			t.Fatal("the first rename never reached its hold")
		}
		r.watching.Store(true)
		go func() {
			if viaSet {
				_, err := un.Set(request(a, tok), "second")
				second <- err
				return
			}
			second <- un.Claim(context.Background(), uid, "second")
		}()
		if e.engine != auth.EngineSQLite {
			select {
			case <-r.inserting:
			case <-time.After(renameRaceGrace):
			}
		}
		close(r.release)
		if err := <-first; err != nil {
			t.Fatalf("first rename = %v", err)
		}
		if err := <-second; err != nil {
			t.Fatalf("second rename = %v", err)
		}
		if got := renameHandles(t, a, uid); len(got) != 1 || got[0] != "second/second" {
			t.Fatalf("handles after two renames = %v, want only second", got)
		}
		for _, h := range []string{"alice", "first"} {
			if ok := must[bool](t)(un.Available(anon(a), h)); !ok {
				t.Fatalf("%s must be free after both renames", h)
			}
		}
	})
}

// TestUsernameRename_SameRulesAsSignUp: a rename is refused for exactly what
// a sign-up with that handle is refused for (reserved, too short, too long,
// bad characters, taken), with the same error, and a refused rename keeps the
// old handle.
func TestUsernameRename_SameRulesAsSignUp(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw, un := e.emailPlugin(), e.passwordPlugin(), username.New(username.Login(), username.Reserved("pricing"))
		a := e.newAuth(t, nil, em, un, pw)
		_, bobTok := identUser(t, a, "bob@example.com")
		must[username.Result](t)(un.Set(request(a, bobTok), "bob"))
		uid, tok := identUser(t, a, alice)
		must[username.Result](t)(un.Set(request(a, tok), "alice"))

		for _, c := range []struct {
			handle string
			want   error
		}{
			{"admin", username.ErrReserved},
			{"Pricing", username.ErrReserved},
			{"a", auth.ErrIdentifierInvalid},
			{strings.Repeat("a", username.MaxLength+1), auth.ErrIdentifierInvalid},
			{"1alice", auth.ErrIdentifierInvalid},
			{"al ice", auth.ErrIdentifierInvalid},
			{"bob", auth.ErrIdentityTaken},
		} {
			if _, err := un.Set(request(a, tok), c.handle); !errors.Is(err, c.want) {
				t.Errorf("rename to %q = %v, want %v", c.handle, err, c.want)
			}
			_, err := pw.SignUp(anon(a), password.SignUpRequest{Identifier: "new-" + strings.ReplaceAll(c.handle, " ", "") + "@example.com", Password: secret, Username: c.handle})
			if !errors.Is(err, c.want) {
				t.Errorf("sign-up with %q = %v, want %v", c.handle, err, c.want)
			}
		}
		if got := renameHandles(t, a, uid); len(got) != 1 || got[0] != "alice/alice" {
			t.Fatalf("handles after refused renames = %v, want alice kept", got)
		}
	})
}

// TestUsernameRename_SameHandleAndCaseOnly: setting the handle one already
// has succeeds and changes nothing; a change of case only changes the
// display form, in place, and never frees the handle, even for a moment.
// Under Immutable() the first is still allowed and the second refused.
func TestUsernameRename_SameHandleAndCaseOnly(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		un := username.New(username.Login())
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), un)
		uid, tok := identUser(t, a, alice)
		must[username.Result](t)(un.Set(request(a, tok), "alice"))
		orig := must[auth.Identity](t)(a.FindIdentity(context.Background(), username.KindUsername, "alice", false))

		if res, err := un.Set(request(a, tok), "alice"); err != nil || res.Username != "alice" {
			t.Fatalf("setting the current handle again = %+v %v, want success", res, err)
		}
		if res, err := un.Set(request(a, tok), "ALICE"); err != nil || res.Username != "alice" {
			t.Fatalf("case-only change = %+v %v", res, err)
		}
		now := must[auth.Identity](t)(a.FindIdentity(context.Background(), username.KindUsername, "alice", false))
		if now.ID != orig.ID || now.ValueRaw != "ALICE" {
			t.Fatalf("after a case-only change the row = %+v, want the same row %s with the new display", now, orig.ID)
		}
		if res, err := un.SetWithDisplay(request(a, tok), "alice", "Alice"); err != nil || res.Username != "alice" {
			t.Fatalf("display change = %+v %v", res, err)
		}
		if got := renameHandles(t, a, uid); len(got) != 1 || got[0] != "alice/Alice" {
			t.Fatalf("handles = %v, want alice shown as Alice", got)
		}
		if err := un.Claim(context.Background(), uid, "alice"); err != nil {
			t.Fatalf("Claim of the current handle = %v", err)
		}
		if got := renameHandles(t, a, uid); len(got) != 1 || got[0] != "alice/alice" {
			t.Fatalf("handles after Claim as typed = %v", got)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		un := username.New(username.Login(), username.Immutable())
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), un)
		uid, tok := identUser(t, a, alice)
		must[username.Result](t)(un.Set(request(a, tok), "alice"))
		if _, err := un.Set(request(a, tok), "alice"); err != nil {
			t.Fatalf("setting the current handle under Immutable = %v, want success", err)
		}
		if _, err := un.Set(request(a, tok), "Alice"); !errors.Is(err, username.ErrImmutable) {
			t.Fatalf("display change under Immutable = %v, want ErrImmutable", err)
		}
		if got := renameHandles(t, a, uid); len(got) != 1 || got[0] != "alice/alice" {
			t.Fatalf("handles = %v", got)
		}
	})
}

// TestUsernameRename_Limit: RenameLimit(1, window) lets one rename through
// per window. The first handle, the same handle again, a display change and
// a refused rename are not counted; Claim is not held; the window reopens.
func TestUsernameRename_Limit(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		un := username.New(username.Login(), username.RenameLimit(1, time.Hour))
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), un)
		_, bobTok := identUser(t, a, "bob@example.com")
		must[username.Result](t)(un.Set(request(a, bobTok), "bob"))
		uid, tok := identUser(t, a, alice)
		ctx := request(a, tok)

		must[username.Result](t)(un.Set(ctx, "alice"))
		must[username.Result](t)(un.Set(ctx, "alice"))
		must[username.Result](t)(un.Set(ctx, "Alice"))
		if _, err := un.Set(ctx, "bob"); !errors.Is(err, auth.ErrIdentityTaken) {
			t.Fatalf("taken = %v", err)
		}
		if _, err := un.Set(ctx, "admin"); !errors.Is(err, username.ErrReserved) {
			t.Fatalf("reserved = %v", err)
		}
		if res, err := un.Set(ctx, "ally"); err != nil || res.Username != "ally" {
			t.Fatalf("the one rename the window allows = %+v %v", res, err)
		}
		if _, err := un.Set(ctx, "alison"); !errors.Is(err, username.ErrRenameLimited) {
			t.Fatalf("second rename in the window = %v, want ErrRenameLimited", err)
		}
		var ae *auth.Error
		if _, err := un.Set(ctx, "alison"); !errors.As(err, &ae) || ae.Code != "username.rename_limited" || ae.Status != 429 {
			t.Fatalf("refusal = %#v, want username.rename_limited 429", err)
		}
		if got := renameHandles(t, a, uid); len(got) != 1 || got[0] != "ally/ally" {
			t.Fatalf("handles after the refused rename = %v, want ally kept", got)
		}
		if res, err := un.Set(ctx, "Ally"); err != nil || res.Username != "ally" {
			t.Fatalf("display change over the limit = %+v %v, want allowed", res, err)
		}
		if err := un.Claim(context.Background(), uid, "alison"); err != nil {
			t.Fatalf("Claim over the limit = %v, want allowed (the app's own call)", err)
		}
		e.clock.Advance(time.Hour + time.Second)
		if res, err := un.Set(ctx, "alice"); err != nil || res.Username != "alice" {
			t.Fatalf("rename in the next window = %+v %v", res, err)
		}
	})
}

// errRawHook is the refusal TestSetIdentityRaw's update hook gives.
var errRawHook = errors.New("hook refused the spelling")

// TestSetIdentityRaw: the core changes only the spelling kept for display,
// never the value: a spelling of another value is ErrIdentifierInvalid,
// another user's identity is ErrIdentityNotFound, the same spelling writes
// nothing, and the update hooks run and can refuse.
func TestSetIdentityRaw(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		var refuse atomic.Bool
		var updates atomic.Int32
		hooks := auth.DataHooks{Identity: auth.TableHooks[auth.Identity]{
			BeforeUpdate: func(_ context.Context, _ sqlb.DBTX, old, row *auth.Identity) error {
				if refuse.Load() {
					return errRawHook
				}
				if row.Value != old.Value || row.ValueRaw == old.ValueRaw {
					t.Errorf("update hook saw %+v -> %+v, want only the spelling changed", old, row)
				}
				return nil
			},
			AfterUpdate: func(context.Context, sqlb.DBTX, *auth.Identity, *auth.Identity) error {
				updates.Add(1)
				return nil
			},
		}}
		un := username.New()
		a := e.newAuth(t, []auth.Option{auth.WithDataHooks(hooks)}, e.emailPlugin(), e.passwordPlugin(), un)
		uid, _ := identUser(t, a, alice)
		other, _ := identUser(t, a, "bob@example.com")
		ctx := context.Background()
		if err := un.Claim(ctx, uid, "adalovelace"); err != nil {
			t.Fatal(err)
		}
		idn := must[auth.Identity](t)(a.FindIdentity(ctx, username.KindUsername, "adalovelace", false))

		got, err := a.SetIdentityRaw(ctx, uid, idn.ID, "AdaLovelace")
		if err != nil || got.ID != idn.ID || got.Value != "adalovelace" || got.ValueRaw != "AdaLovelace" {
			t.Fatalf("SetIdentityRaw = %+v %v", got, err)
		}
		if _, err := a.SetIdentityRaw(ctx, uid, idn.ID, "AdaL"); !errors.Is(err, auth.ErrIdentifierInvalid) {
			t.Fatalf("a spelling of another value = %v, want ErrIdentifierInvalid", err)
		}
		if _, err := a.SetIdentityRaw(ctx, other, idn.ID, "ADALOVELACE"); !errors.Is(err, auth.ErrIdentityNotFound) {
			t.Fatalf("another user's identity = %v, want ErrIdentityNotFound", err)
		}
		if _, err := a.SetIdentityRaw(ctx, uid, idn.ID, "AdaLovelace"); err != nil || updates.Load() != 1 {
			t.Fatalf("the same spelling again = %v, %d updates, want no write", err, updates.Load())
		}
		refuse.Store(true)
		if _, err := a.SetIdentityRaw(ctx, uid, idn.ID, "ADALOVELACE"); !errors.Is(err, errRawHook) {
			t.Fatalf("a refusing hook = %v", err)
		}
		if got := must[auth.Identity](t)(a.IdentityByID(ctx, idn.ID)); got.ValueRaw != "AdaLovelace" {
			t.Fatalf("after the refusal the spelling = %q, want AdaLovelace kept", got.ValueRaw)
		}
	})
}
