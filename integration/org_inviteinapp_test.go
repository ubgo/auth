package integration

import (
	"context"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/password"
)

// TestOrg_InviteInApp: an app with no mail service (email.NoMail()) still
// adds members only with their consent. Under InviteInApp an invite stores
// a pending invitation and sends nothing (no delivery is even attempted);
// a user holding the address unverified neither sees nor accepts it; a
// user holding it verified sees it in the app and accepts it, and is then
// a member with the invited role. Resend renews it and sends nothing.
func TestOrg_InviteInApp(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em := email.New(email.Login(), email.Multiple(), email.NoMail())
		org := organization.New(organization.InviteInApp())
		pw := e.passwordPlugin(password.WithoutRecovery())
		logger, logs := coreLog()
		a := e.newAuth(t, []auth.Option{auth.WithLogger(logger)}, em, pw, org)
		attempted := func() bool {
			a.WaitDeliveries()
			return strings.Contains(logs.String(), "delivery failed")
		}
		ctx := context.Background()
		session := func(addr string, verified bool) (auth.User, auth.Token) {
			t.Helper()
			u := must[auth.User](t)(a.CreateUser(ctx, auth.NewUser{}))
			if err := em.SetFor(ctx, u.ID, addr, verified); err != nil {
				t.Fatal(err)
			}
			_, tok, err := a.CreateSession(ctx, u.ID, auth.Client{})
			if err != nil {
				t.Fatal(err)
			}
			return u, tok
		}
		_, ownerTok := session("owner@example.com", true)
		o := must[organization.Org](t)(org.Create(request(a, ownerTok), organization.CreateRequest{Name: "Acme", Slug: "acme"}))

		const bob = "bob@example.com"
		if err := org.Invite(request(a, ownerTok), organization.InviteRequest{OrgID: o.ID, Email: bob, Role: organization.RoleAdmin}); err != nil {
			t.Fatalf("invite under InviteInApp: %v", err)
		}
		if attempted() {
			t.Fatalf("a delivery was attempted under NoMail:\n%s", logs.String())
		}
		pending := must[[]organization.Invitation](t)(org.ListInvitations(request(a, ownerTok), o.ID))
		if len(pending) != 1 || pending[0].Email != bob || pending[0].Status != organization.StatusPending {
			t.Fatalf("pending invitations = %+v", pending)
		}
		if err := org.Invite(request(a, ownerTok), organization.InviteRequest{OrgID: o.ID, Email: bob, Role: organization.RoleAdmin, Resend: true}); err != nil {
			t.Fatalf("resend under InviteInApp: %v", err)
		}
		if attempted() {
			t.Fatalf("the resend attempted a delivery:\n%s", logs.String())
		}

		// The address held unverified: no invitation, and no accepting it.
		_, squatTok := session(bob, false)
		if got := must[[]organization.Invite](t)(org.Invites(request(a, squatTok))); len(got) != 0 {
			t.Fatalf("an unverified holder sees %+v", got)
		}
		if _, err := org.Accept(request(a, squatTok), pending[0].ID); err == nil {
			t.Fatal("an unverified holder accepted the invitation")
		}

		// An address held verified: the invitation is in the app, and
		// accepting it makes a member with the invited role.
		const carol = "carol@example.com"
		if err := org.Invite(request(a, ownerTok), organization.InviteRequest{OrgID: o.ID, Email: carol, Role: organization.RoleMember}); err != nil {
			t.Fatal(err)
		}
		carolUser, carolTok := session(carol, true)
		list := must[[]organization.Invite](t)(org.Invites(request(a, carolTok)))
		if len(list) != 1 || list[0].OrgID != o.ID {
			t.Fatalf("carol's invitations = %+v", list)
		}
		must[organization.Org](t)(org.Accept(request(a, carolTok), list[0].ID))
		role, err := org.RoleOf(ctx, o.ID, carolUser.ID)
		if err != nil || role != organization.RoleMember {
			t.Fatalf("carol's role = %q, %v", role, err)
		}
	})
}

// TestOrg_InviteInAppWithAMailer: InviteInApp sends nothing even when the
// address kind could deliver: the invitation is only in the app.
func TestOrg_InviteInAppWithAMailer(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := orgSetup(t, e, organization.InviteInApp())
		const dave = "dave@example.com"
		w.a.WaitDeliveries()
		before := len(e.mail.To(w.a, dave))
		if err := w.org.Invite(request(w.a, w.owner.Token), organization.InviteRequest{OrgID: w.o.ID, Email: dave, Role: organization.RoleMember}); err != nil {
			t.Fatal(err)
		}
		w.a.WaitDeliveries()
		if n := len(e.mail.To(w.a, dave)); n != before {
			t.Fatalf("%d invitation mails sent, want none", n-before)
		}
		u := w.orgUser(t, e, dave)
		list := must[[]organization.Invite](t)(w.org.Invites(request(w.a, u.Token)))
		if len(list) != 1 {
			t.Fatalf("dave's invitations = %+v", list)
		}
		must[organization.Org](t)(w.org.Accept(request(w.a, u.Token), list[0].ID))
		if role, err := w.orgRole(t, u.User.ID); err != nil || role != organization.RoleMember {
			t.Fatalf("dave's role = %q, %v", role, err)
		}
	})
}
