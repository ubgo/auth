package integration

import (
	"context"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/admin"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/auth/plugin/twofactor"
)

// activeOrg is the active organization of tok's session, "" for none.
func (w *joinWorld) activeOrg(t *testing.T, tok auth.Token) string {
	t.Helper()
	got := must[organization.ActiveResult](t)(w.org.Active(request(w.a, tok)))
	if got.OrgID == nil {
		return ""
	}
	return *got.OrgID
}

// setActive makes orgID the active organization of tok's session.
func (w *joinWorld) setActive(t *testing.T, tok auth.Token, orgID string) {
	t.Helper()
	must[organization.ActiveResult](t)(w.org.SetActive(request(w.a, tok), organization.SetActiveRequest{OrgID: orgID}))
}

// newOrg makes an organization alice owns, from Go, so no session's
// selection changes.
func (w *joinWorld) newOrg(t *testing.T, name, slug string) organization.Org {
	t.Helper()
	return must[organization.Org](t)(w.org.CreateFor(context.Background(), w.owner.User.ID, organization.CreateRequest{Name: name, Slug: slug}))
}

// member signs addr up with a verified address and adds them to each
// organization as a member, from Go, so nothing is chosen for them.
func (w *joinWorld) member(t *testing.T, e *env, addr string, orgs ...organization.Org) password.SignInResult {
	t.Helper()
	u := w.signUp(t, addr)
	w.verify(t, e, addr)
	for _, o := range orgs {
		if err := w.org.AddMember(context.Background(), o.ID, u.User.ID, organization.RoleMember); err != nil {
			t.Fatal(err)
		}
	}
	return u
}

// TestOrgRestoreActive_OffByDefault: without the option a new session starts
// with no active organization, even right after alice worked in acme.
func TestOrgRestoreActive_OffByDefault(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newJoinWorld(t, e)
		if got := w.activeOrg(t, w.owner.Token); got != w.acme.ID {
			t.Fatalf("active after create = %q, want acme", got)
		}
		if got := w.activeOrg(t, w.signIn(t, alice).Token); got != "" {
			t.Fatalf("a new session has %q active without RestoreActiveOnSignIn", got)
		}
	})
}

// TestOrgRestoreActive_LastUsedOrganization: alice works in two
// organizations; each new session starts in the one she chose last, whether
// she chose it by create or set-active, and a choice made in a restored
// session counts too.
func TestOrgRestoreActive_LastUsedOrganization(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newJoinWorld(t, e, organization.RestoreActiveOnSignIn())
		e.clock.Advance(time.Second)
		globex := must[organization.Org](t)(w.org.Create(request(w.a, w.owner.Token), organization.CreateRequest{Name: "Globex", Slug: "globex"}))
		if got := w.activeOrg(t, w.signIn(t, alice).Token); got != globex.ID {
			t.Fatalf("after creating globex the new session has %q, want globex", got)
		}
		e.clock.Advance(time.Second)
		w.setActive(t, w.owner.Token, w.acme.ID)
		in := w.signIn(t, alice)
		if got := w.activeOrg(t, in.Token); got != w.acme.ID {
			t.Fatalf("after choosing acme the new session has %q, want acme", got)
		}
		e.clock.Advance(time.Second)
		w.setActive(t, in.Token, globex.ID)
		if got := w.activeOrg(t, w.signIn(t, alice).Token); got != globex.ID {
			t.Fatalf("after choosing globex again the new session has %q, want globex", got)
		}
		// The session she chose in keeps its own selection.
		if got := w.activeOrg(t, w.owner.Token); got != w.acme.ID {
			t.Fatalf("the older session's selection changed to %q", got)
		}
	})
}

// TestOrgRestoreActive_OnlyOrganization: with no choice recorded, a user in
// exactly one organization starts in it; a user in two starts in neither,
// and a user in none in nothing.
func TestOrgRestoreActive_OnlyOrganization(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newJoinWorld(t, e, organization.RestoreActiveOnSignIn())
		globex := w.newOrg(t, "Globex", "globex")
		w.member(t, e, bobAddr, w.acme)
		if got := w.activeOrg(t, w.signIn(t, bobAddr).Token); got != w.acme.ID {
			t.Fatalf("bob, only in acme, starts in %q", got)
		}
		w.member(t, e, "carol@example.com", w.acme, globex)
		if got := w.activeOrg(t, w.signIn(t, "carol@example.com").Token); got != "" {
			t.Fatalf("carol, in two with none chosen, starts in %q", got)
		}
		w.member(t, e, "dave@example.com")
		if got := w.activeOrg(t, w.signIn(t, "dave@example.com").Token); got != "" {
			t.Fatalf("dave, in none, starts in %q", got)
		}
	})
}

// TestOrgRestoreActive_NeverAnOrganizationLeftOrDeleted: the organization bob
// chose last is never restored once it is deleted or he left it; the choice
// goes with the membership, and the rule falls back to his only one.
func TestOrgRestoreActive_NeverAnOrganizationLeftOrDeleted(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newJoinWorld(t, e, organization.RestoreActiveOnSignIn())
		globex, initech := w.newOrg(t, "Globex", "globex"), w.newOrg(t, "Initech", "initech")
		bob := w.member(t, e, bobAddr, w.acme, globex, initech)

		w.setActive(t, bob.Token, initech.ID)
		if err := w.org.Delete(request(w.a, w.owner.Token), initech.ID); err != nil {
			t.Fatal(err)
		}
		if got := w.activeOrg(t, w.signIn(t, bobAddr).Token); got != "" {
			t.Fatalf("after initech was deleted bob starts in %q, want none (two left, none chosen)", got)
		}

		e.clock.Advance(time.Second)
		w.setActive(t, bob.Token, globex.ID)
		if err := w.org.RemoveMember(request(w.a, bob.Token), organization.MemberRequest{OrgID: globex.ID, UserID: bob.User.ID}); err != nil {
			t.Fatal(err)
		}
		if got := w.activeOrg(t, w.signIn(t, bobAddr).Token); got != w.acme.ID {
			t.Fatalf("after leaving globex bob starts in %q, want acme, his only one", got)
		}
	})
}

// TestOrgRestoreActive_NotForASessionThatSignsNobodyIn: an admin acting as
// bob gets no organization restored, and what the admin chooses is not
// remembered as bob's choice; the full session after bob's second factor
// starts in the organization bob chose last.
func TestOrgRestoreActive_NotForASessionThatSignsNobodyIn(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newJoinWorld(t, e, organization.RestoreActiveOnSignIn())
		globex := w.newOrg(t, "Globex", "globex")
		bob := w.member(t, e, bobAddr, w.acme, globex)
		bobCtx := request(w.a, bob.Token)
		enr := must[twofactor.EnrollResult](t)(w.tf.Enroll(bobCtx))
		must[twofactor.RecoveryCodes](t)(w.tf.Confirm(bobCtx, totpAt(t, enr.Secret, e.clock.Now())))
		w.setActive(t, bob.Token, globex.ID)

		e.clock.Advance(time.Second)
		imp := must[admin.ImpersonateResult](t)(w.ad.Impersonate(request(w.a, w.owner.Token), admin.ImpersonateRequest{UserID: bob.User.ID}))
		if got := w.activeOrg(t, imp.Token); got != "" {
			t.Fatalf("an impersonation started in %q", got)
		}
		w.setActive(t, imp.Token, w.acme.ID)

		e.clock.Advance(time.Minute) // a new TOTP step, so the code is not a replay
		pending := must[password.SignInResult](t)(w.pw.SignIn(anon(w.a), password.SignInRequest{Identifier: bobAddr, Password: secret}))
		if !pending.SecondFactorRequired {
			t.Fatal("sign-in must owe the second factor")
		}
		ctx := request(w.a, pending.Token)
		if err := w.tf.Verify(ctx, totpAt(t, enr.Secret, e.clock.Now())); err != nil {
			t.Fatalf("second factor: %v", err)
		}
		var full auth.Token
		for _, ef := range auth.RequestEffects(ctx) {
			if ef.Kind == auth.EffectIssueSession {
				full = ef.Token
			}
		}
		if full == "" {
			t.Fatal("the second factor issued no full session")
		}
		if got := w.activeOrg(t, full); got != globex.ID {
			t.Fatalf("after the second factor bob starts in %q, want globex (the admin's acme is not his choice)", got)
		}
	})
}

// TestOrgRestoreActive_AfterJoinOnSignIn: with both options, an organization
// joined at this sign-in counts: bob, invited to acme only, starts in it.
func TestOrgRestoreActive_AfterJoinOnSignIn(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newJoinWorld(t, e, organization.JoinOnSignIn(), organization.RestoreActiveOnSignIn())
		w.invite(t, w.acme.ID, bobAddr)
		w.signUp(t, bobAddr)
		w.verify(t, e, bobAddr)
		if got := w.activeOrg(t, w.signIn(t, bobAddr).Token); got != w.acme.ID {
			t.Fatalf("bob joined acme at sign-in and starts in %q", got)
		}
	})
}

// TestOrgRestoreActive_EveryDatabaseFailureSurfaces: each statement of a
// sign-in that restores an organization failing fails the sign-in, and each
// statement of a set-active that records the choice fails the set-active.
func TestOrgRestoreActive_EveryDatabaseFailureSurfaces(t *testing.T) {
	sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error {
		w := newJoinWorld(t, e.env, organization.RestoreActiveOnSignIn())
		return func(context.Context) error {
			_, err := w.pw.SignIn(anon(w.a), password.SignInRequest{Identifier: alice, Password: secret})
			return err
		}
	})
	sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error {
		w := newJoinWorld(t, e.env, organization.RestoreActiveOnSignIn())
		return func(context.Context) error {
			_, err := w.org.SetActive(request(w.a, w.owner.Token), organization.SetActiveRequest{OrgID: w.acme.ID})
			return err
		}
	})
}
