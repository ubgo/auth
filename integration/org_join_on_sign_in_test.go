package integration

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/admin"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/auth/plugin/twofactor"
)

// joinWorld is alice, the owner of acme and a granted admin, with an audit
// log and a second factor available, and the hooks counted.
type joinWorld struct {
	a     *auth.Auth
	em    *email.Plugin
	pw    *password.Plugin
	org   *organization.Plugin
	ad    *admin.Plugin
	au    *audit.Plugin
	tf    *twofactor.Plugin
	owner password.SignInResult
	acme  organization.Org
	// hooks counts each accept and member hook that ran.
	hooks map[string]int
	// refuse, when set, is asked by AfterAcceptInvitation, the last step of
	// an accept: its error is the hook's.
	refuse func(inv organization.Invitation) error
}

func newJoinWorld(t *testing.T, e *env, opts ...organization.Option) *joinWorld {
	t.Helper()
	w := &joinWorld{em: e.emailPlugin(), pw: e.passwordPlugin(), ad: admin.New(), au: audit.New(),
		tf: twofactor.New(twofactor.WithEncryptionKey(twoFactorKey)), hooks: map[string]int{}}
	count := func(name string) { w.hooks[name]++ }
	hooks := organization.WithHooks(organization.Hooks{
		BeforeAcceptInvitation: func(context.Context, organization.Invitation, auth.User) error { count("before-accept"); return nil },
		BeforeAddMember:        func(context.Context, *organization.MemberChange) error { count("before-add"); return nil },
		AfterAddMember:         func(context.Context, organization.MemberChange) error { count("after-add"); return nil },
		AfterAcceptInvitation: func(_ context.Context, inv organization.Invitation, _ auth.User) error {
			count("after-accept")
			if w.refuse != nil {
				return w.refuse(inv)
			}
			return nil
		},
	})
	w.org = organization.New(append([]organization.Option{hooks}, opts...)...)
	w.a = e.newAuth(t, nil, w.em, w.pw, w.org, w.ad, w.au, w.tf)
	w.owner = signUpVerified(t, e, w.a, w.pw, w.em)
	if err := w.ad.Grant(context.Background(), w.owner.User.ID); err != nil {
		t.Fatal(err)
	}
	w.acme = must[organization.Org](t)(w.org.Create(request(w.a, w.owner.Token), organization.CreateRequest{Name: "Acme", Slug: "acme"}))
	return w
}

func (w *joinWorld) invite(t *testing.T, orgID, addr string) {
	t.Helper()
	if err := w.org.Invite(request(w.a, w.owner.Token), organization.InviteRequest{OrgID: orgID, Email: addr, Role: organization.RoleAdmin}); err != nil {
		t.Fatal(err)
	}
}

// signUp creates addr's account without verifying the address.
func (w *joinWorld) signUp(t *testing.T, addr string) password.SignInResult {
	t.Helper()
	return must[password.SignInResult](t)(w.pw.SignUp(anon(w.a), password.SignUpRequest{Identifier: addr, Password: secret}))
}

func (w *joinWorld) verify(t *testing.T, e *env, addr string) {
	t.Helper()
	if _, err := w.em.Verify(anon(w.a), e.mail.LastToken(t, w.a, addr)); err != nil {
		t.Fatal(err)
	}
}

func (w *joinWorld) signIn(t *testing.T, addr string) password.SignInResult {
	t.Helper()
	res := must[password.SignInResult](t)(w.pw.SignIn(anon(w.a), password.SignInRequest{Identifier: addr, Password: secret}))
	if res.Token == "" {
		t.Fatalf("sign-in of %s issued no session", addr)
	}
	return res
}

// role is userID's role in orgID, "" when they are not a member.
func (w *joinWorld) role(t *testing.T, orgID, userID string) organization.Role {
	t.Helper()
	r, err := w.org.RoleOf(context.Background(), orgID, userID)
	if err != nil && !errors.Is(err, organization.ErrNotMember) {
		t.Fatal(err)
	}
	return r
}

// statuses is the status of every invitation of orgID to addr.
func (w *joinWorld) statuses(t *testing.T, orgID, addr string) []organization.InviteStatus {
	t.Helper()
	var out []organization.InviteStatus
	for _, inv := range must[[]organization.Invitation](t)(w.org.ListInvitations(request(w.a, w.owner.Token), orgID)) {
		if inv.Email == addr {
			out = append(out, inv.Status)
		}
	}
	return out
}

// accepts is the audit log's records of a successful accept.
func (w *joinWorld) accepts(t *testing.T) []audit.Event {
	t.Helper()
	var ok []audit.Event
	for _, ev := range must[audit.Page](t)(w.au.Events(context.Background(), audit.Query{Op: organization.EndpointAccept})).Events {
		if ev.OK {
			ok = append(ok, ev)
		}
	}
	return ok
}

const bobAddr = "bob@example.com"

// TestOrgJoinOnSignIn_InvitedBeforeSignUp: bob is invited to acme before he
// has an account. Signing up creates a session, but his address is not
// verified yet, so he joins nothing. After verifying, his next sign-in makes
// him a member with the invited role at once: the invitation is accepted,
// the accept and member hooks each ran once, and the audit log holds one
// accept record with bob as actor, his new session and acme. A later
// sign-in finds nothing left to do.
func TestOrgJoinOnSignIn_InvitedBeforeSignUp(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newJoinWorld(t, e, organization.JoinOnSignIn())
		w.invite(t, w.acme.ID, bobAddr)
		bob := w.signUp(t, bobAddr)
		if r := w.role(t, w.acme.ID, bob.User.ID); r != "" {
			t.Fatalf("an unverified address joined as %q", r)
		}
		w.verify(t, e, bobAddr)
		in := w.signIn(t, bobAddr)
		if r := w.role(t, w.acme.ID, bob.User.ID); r != organization.RoleAdmin {
			t.Fatalf("role after sign-in = %q, want %q", r, organization.RoleAdmin)
		}
		if got := w.statuses(t, w.acme.ID, bobAddr); !slices.Equal(got, []organization.InviteStatus{organization.StatusAccepted}) {
			t.Fatalf("invitation statuses = %v", got)
		}
		if left := must[[]organization.Invite](t)(w.org.Invites(request(w.a, in.Token))); len(left) != 0 {
			t.Fatalf("invitations left to accept = %+v", left)
		}
		for _, h := range []string{"before-accept", "before-add", "after-add", "after-accept"} {
			if w.hooks[h] != 1 {
				t.Errorf("hook %s ran %d times, want 1", h, w.hooks[h])
			}
		}
		ev := w.accepts(t)
		if len(ev) != 1 || !ev[0].OK || ev[0].ActorID != bob.User.ID || ev[0].OrgID != w.acme.ID || ev[0].SessionID == "" {
			t.Fatalf("audit records of the accept = %+v", ev)
		}
		if s, _, _, err := w.a.ResolveSession(context.Background(), in.Token); err != nil || s.ID != ev[0].SessionID {
			t.Fatalf("the record's session is not the sign-in's: %v", err)
		}
		// Bob sees acme like any member.
		if orgs := must[[]organization.OrgWithRole](t)(w.org.List(request(w.a, in.Token))); len(orgs) != 1 || orgs[0].ID != w.acme.ID {
			t.Fatalf("bob's organizations = %+v", orgs)
		}
		w.signIn(t, bobAddr)
		if len(w.accepts(t)) != 1 || w.hooks["after-accept"] != 1 {
			t.Fatal("a second sign-in accepted again")
		}
	})
}

// TestOrgJoinOnSignIn_OffByDefault: without the option a sign-in accepts
// nothing; the invitation waits for accept, as before.
func TestOrgJoinOnSignIn_OffByDefault(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newJoinWorld(t, e)
		w.invite(t, w.acme.ID, bobAddr)
		bob := w.signUp(t, bobAddr)
		w.verify(t, e, bobAddr)
		in := w.signIn(t, bobAddr)
		if r := w.role(t, w.acme.ID, bob.User.ID); r != "" {
			t.Fatalf("joined as %q without JoinOnSignIn", r)
		}
		if got := w.statuses(t, w.acme.ID, bobAddr); !slices.Equal(got, []organization.InviteStatus{organization.StatusPending}) {
			t.Fatalf("invitation statuses = %v", got)
		}
		if left := must[[]organization.Invite](t)(w.org.Invites(request(w.a, in.Token))); len(left) != 1 {
			t.Fatalf("invitations to accept = %+v", left)
		}
	})
}

// TestOrgJoinOnSignIn_OnlyWhatAcceptWouldTake: an expired invitation, one to
// an address the user holds unverified, and a canceled one are not accepted
// by a sign-in; a second, live invitation in the same sign-in is.
func TestOrgJoinOnSignIn_OnlyWhatAcceptWouldTake(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newJoinWorld(t, e, organization.JoinOnSignIn(), organization.WithInviteTTL(time.Hour))
		ctx := context.Background()
		widgets := must[organization.Org](t)(w.org.CreateFor(ctx, w.owner.User.ID, organization.CreateRequest{Name: "Widgets", Slug: "widgets"}))
		gadgets := must[organization.Org](t)(w.org.CreateFor(ctx, w.owner.User.ID, organization.CreateRequest{Name: "Gadgets", Slug: "gadgets"}))
		bob := w.signUp(t, bobAddr)
		w.verify(t, e, bobAddr)

		// Expired: invited to acme, then the hour passes.
		w.invite(t, w.acme.ID, bobAddr)
		e.clock.Advance(2 * time.Hour)
		// Canceled: invited to gadgets, withdrawn.
		w.invite(t, gadgets.ID, bobAddr)
		ownerCtx := request(w.a, w.signIn(t, alice).Token)
		for _, inv := range must[[]organization.Invitation](t)(w.org.ListInvitations(ownerCtx, gadgets.ID)) {
			if err := w.org.Cancel(ownerCtx, inv.ID); err != nil {
				t.Fatal(err)
			}
		}
		// Live: invited to widgets.
		w.invite(t, widgets.ID, bobAddr)
		// Unverified: carol is invited to widgets and never verifies.
		w.invite(t, widgets.ID, "carol@example.com")
		carol := w.signUp(t, "carol@example.com")

		w.signIn(t, bobAddr)
		w.signIn(t, "carol@example.com")
		for name, c := range map[string]struct {
			org, user string
			want      organization.Role
		}{
			"expired":    {w.acme.ID, bob.User.ID, ""},
			"canceled":   {gadgets.ID, bob.User.ID, ""},
			"live":       {widgets.ID, bob.User.ID, organization.RoleAdmin},
			"unverified": {widgets.ID, carol.User.ID, ""},
		} {
			if r := w.role(t, c.org, c.user); r != c.want {
				t.Errorf("%s: role = %q, want %q", name, r, c.want)
			}
		}
		if got := w.statuses(t, w.acme.ID, bobAddr); !slices.Equal(got, []organization.InviteStatus{organization.StatusPending}) {
			t.Errorf("the expired invitation's status = %v, want it untouched", got)
		}
		if n := len(w.accepts(t)); n != 1 {
			t.Errorf("accept records = %d, want 1", n)
		}
	})
}

// TestOrgJoinOnSignIn_AFullOrganizationNeverRefusesTheSignIn: with acme
// full (MaxMembers), bob's sign-in still succeeds, he is not a member, and
// the invitation stays pending for accept to answer later. Nothing accepted
// is in the audit log.
func TestOrgJoinOnSignIn_AFullOrganizationNeverRefusesTheSignIn(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newJoinWorld(t, e, organization.JoinOnSignIn(), organization.MaxMembers(1))
		w.invite(t, w.acme.ID, bobAddr)
		bob := w.signUp(t, bobAddr)
		w.verify(t, e, bobAddr)
		in := w.signIn(t, bobAddr)
		if r := w.role(t, w.acme.ID, bob.User.ID); r != "" {
			t.Fatalf("joined a full organization as %q", r)
		}
		if got := w.statuses(t, w.acme.ID, bobAddr); !slices.Equal(got, []organization.InviteStatus{organization.StatusPending}) {
			t.Fatalf("invitation statuses = %v, want pending", got)
		}
		left := must[[]organization.Invite](t)(w.org.Invites(request(w.a, in.Token)))
		if len(left) != 1 {
			t.Fatalf("invitations to accept = %+v", left)
		}
		// accept gives the reason the sign-in stepped over.
		if _, err := w.org.Accept(request(w.a, in.Token), left[0].ID); !errors.Is(err, organization.ErrMembersLimit) {
			t.Fatalf("accept into a full organization = %v, want ErrMembersLimit", err)
		}
		if n := len(w.accepts(t)); n != 0 {
			t.Fatalf("successful accept records = %d, want 0", n)
		}
	})
}

// TestOrgJoinOnSignIn_ARefusalAfterTheWritesIsUndone: a refusal that comes
// after the writes (an After hook saying no to widgets) leaves that
// invitation and its membership exactly as before, and the sign-in goes on:
// gadgets, invited in the same sign-in, is joined and is the only accept in
// the audit log.
func TestOrgJoinOnSignIn_ARefusalAfterTheWritesIsUndone(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newJoinWorld(t, e, organization.JoinOnSignIn())
		ctx := context.Background()
		widgets := must[organization.Org](t)(w.org.CreateFor(ctx, w.owner.User.ID, organization.CreateRequest{Name: "Widgets", Slug: "widgets"}))
		gadgets := must[organization.Org](t)(w.org.CreateFor(ctx, w.owner.User.ID, organization.CreateRequest{Name: "Gadgets", Slug: "gadgets"}))
		w.refuse = func(inv organization.Invitation) error {
			if inv.OrgID == widgets.ID {
				return auth.NewError("app.not_yet", http.StatusConflict, "Not yet.")
			}
			return nil
		}
		w.invite(t, widgets.ID, bobAddr)
		e.clock.Advance(time.Minute) // gadgets expires later, so it is tried second
		w.invite(t, gadgets.ID, bobAddr)
		bob := w.signUp(t, bobAddr)
		w.verify(t, e, bobAddr)
		w.signIn(t, bobAddr)
		if r := w.role(t, widgets.ID, bob.User.ID); r != "" {
			t.Fatalf("a refused accept left a membership: %q", r)
		}
		if got := w.statuses(t, widgets.ID, bobAddr); !slices.Equal(got, []organization.InviteStatus{organization.StatusPending}) {
			t.Fatalf("the refused invitation's status = %v, want pending", got)
		}
		if r := w.role(t, gadgets.ID, bob.User.ID); r != organization.RoleAdmin {
			t.Fatalf("the invitation after a refused one: role = %q", r)
		}
		ev := w.accepts(t)
		if len(ev) != 1 || ev[0].OrgID != gadgets.ID {
			t.Fatalf("accept records = %+v, want one, for gadgets", ev)
		}
	})
}

// TestOrgJoinOnSignIn_AnErrorThatIsNoRefusalFailsTheSignIn: an error that is
// not a rule saying no (the app's hook failing) fails the sign-in, as it
// would fail accept, and leaves no membership.
func TestOrgJoinOnSignIn_AnErrorThatIsNoRefusalFailsTheSignIn(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newJoinWorld(t, e, organization.JoinOnSignIn())
		broken := errors.New("the app's own table is down")
		w.refuse = func(organization.Invitation) error { return broken }
		w.invite(t, w.acme.ID, bobAddr)
		bob := w.signUp(t, bobAddr)
		w.verify(t, e, bobAddr)
		if _, err := w.pw.SignIn(anon(w.a), password.SignInRequest{Identifier: bobAddr, Password: secret}); !errors.Is(err, broken) {
			t.Fatalf("sign-in = %v, want the hook's error", err)
		}
		if r := w.role(t, w.acme.ID, bob.User.ID); r != "" {
			t.Fatalf("a failed sign-in left a membership: %q", r)
		}
	})
}

// TestOrgJoinOnSignIn_NotForASessionThatSignsNobodyIn: an admin acting as
// bob does not accept bob's invitation, and neither does the pending session
// of a sign-in that still owes its second factor; the full session that
// replaces it does.
func TestOrgJoinOnSignIn_NotForASessionThatSignsNobodyIn(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newJoinWorld(t, e, organization.JoinOnSignIn())
		bob := w.signUp(t, bobAddr)
		w.verify(t, e, bobAddr)
		bobCtx := request(w.a, bob.Token)
		enr := must[twofactor.EnrollResult](t)(w.tf.Enroll(bobCtx))
		must[twofactor.RecoveryCodes](t)(w.tf.Confirm(bobCtx, totpAt(t, enr.Secret, e.clock.Now())))
		w.invite(t, w.acme.ID, bobAddr)

		imp := must[admin.ImpersonateResult](t)(w.ad.Impersonate(request(w.a, w.owner.Token), admin.ImpersonateRequest{UserID: bob.User.ID}))
		if imp.Token == "" {
			t.Fatal("no impersonation session")
		}
		if r := w.role(t, w.acme.ID, bob.User.ID); r != "" {
			t.Fatalf("an impersonation joined as %q", r)
		}

		e.clock.Advance(time.Minute) // a new TOTP step, so the code is not a replay
		pending := must[password.SignInResult](t)(w.pw.SignIn(anon(w.a), password.SignInRequest{Identifier: bobAddr, Password: secret}))
		if !pending.SecondFactorRequired {
			t.Fatal("sign-in must owe the second factor")
		}
		if r := w.role(t, w.acme.ID, bob.User.ID); r != "" {
			t.Fatalf("a session still owing its second factor joined as %q", r)
		}
		if err := w.tf.Verify(request(w.a, pending.Token), totpAt(t, enr.Secret, e.clock.Now())); err != nil {
			t.Fatalf("second factor: %v", err)
		}
		if r := w.role(t, w.acme.ID, bob.User.ID); r != organization.RoleAdmin {
			t.Fatalf("role after the second factor = %q, want %q", r, organization.RoleAdmin)
		}
		if n := len(w.accepts(t)); n != 1 {
			t.Fatalf("accept records = %d, want 1", n)
		}
	})
}

// TestOrgJoinOnSignIn_AfterASessionTask: a sign-in whose session still has
// a task to complete (here: set up a second factor) signs nobody in yet and
// joins nothing; the session that replaces it once the task is done does.
func TestOrgJoinOnSignIn_AfterASessionTask(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		var mustEnrol string
		em, pw := e.emailPlugin(), e.passwordPlugin()
		org := organization.New(organization.JoinOnSignIn())
		tf := twofactor.New(twofactor.WithEncryptionKey(twoFactorKey),
			twofactor.RequireEnrolment(func(_ context.Context, _ *auth.Auth, userID string) (bool, error) { return userID == mustEnrol, nil }))
		a := e.newAuth(t, nil, em, pw, org, tf)
		owner := signUpVerified(t, e, a, pw, em)
		acme := must[organization.Org](t)(org.Create(request(a, owner.Token), organization.CreateRequest{Name: "Acme", Slug: "acme"}))
		if err := org.Invite(request(a, owner.Token), organization.InviteRequest{OrgID: acme.ID, Email: bobAddr, Role: organization.RoleMember}); err != nil {
			t.Fatal(err)
		}
		bob := must[password.SignInResult](t)(pw.SignUp(anon(a), password.SignUpRequest{Identifier: bobAddr, Password: secret}))
		if _, err := em.Verify(anon(a), e.mail.LastToken(t, a, bobAddr)); err != nil {
			t.Fatal(err)
		}
		mustEnrol = bob.User.ID
		member := func() bool {
			t.Helper()
			_, err := org.RoleOf(context.Background(), acme.ID, bob.User.ID)
			if err != nil && !errors.Is(err, organization.ErrNotMember) {
				t.Fatal(err)
			}
			return err == nil
		}

		in := must[password.SignInResult](t)(pw.SignIn(anon(a), password.SignInRequest{Identifier: bobAddr, Password: secret}))
		ctx := request(a, in.Token)
		if _, err := org.List(ctx); !errors.Is(err, auth.ErrSessionTaskPending) {
			t.Fatalf("the session has no task pending: %v", err)
		}
		if member() {
			t.Fatal("a session with a task left joined")
		}
		enr := must[twofactor.EnrollResult](t)(tf.Enroll(ctx))
		must[twofactor.RecoveryCodes](t)(tf.Confirm(ctx, totpAt(t, enr.Secret, e.clock.Now())))
		if !member() {
			t.Fatal("the session that replaced the one with a task did not join")
		}
	})
}

// TestOrgJoinOnSignIn_RefusedWithoutInvitations: the option accepts
// invitations, so auth.New refuses it beside WithoutInvitations.
func TestOrgJoinOnSignIn_RefusedWithoutInvitations(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		_, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithRateStore(auth.NewMemoryRateStore(e.clock.Now)),
			auth.WithPlugins(e.emailPlugin(), e.passwordPlugin(), organization.New(organization.JoinOnSignIn(), organization.WithoutInvitations())))
		if err == nil || !strings.Contains(err.Error(), "JoinOnSignIn") {
			t.Fatalf("auth.New = %v, want an error naming JoinOnSignIn", err)
		}
	})
}

// TestOrgJoinOnSignIn_EveryDatabaseFailureSurfaces: each statement of a
// sign-in that accepts an invitation failing fails the sign-in, never a
// sign-in that silently joined nothing.
func TestOrgJoinOnSignIn_EveryDatabaseFailureSurfaces(t *testing.T) {
	sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error {
		w := newJoinWorld(t, e.env, organization.JoinOnSignIn())
		w.invite(t, w.acme.ID, bobAddr)
		w.signUp(t, bobAddr)
		w.verify(t, e.env, bobAddr)
		return func(context.Context) error {
			_, err := w.pw.SignIn(anon(w.a), password.SignInRequest{Identifier: bobAddr, Password: secret})
			return err
		}
	})
}
