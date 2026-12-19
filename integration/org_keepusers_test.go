package integration

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/admin"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/organization"
)

// keepWorld is peopleWorld with the admin plugin: olive is the app's admin
// by address (admin.AdminEmails), and KeepUsers asks the admin plugin, the
// use the option is for.
func keepWorld(t *testing.T, e *env, more ...organization.Option) (*peopleWorld, *admin.Plugin) {
	t.Helper()
	ad := admin.New(admin.WithoutRoutes(), admin.AdminEmails("olive@example.com"))
	w := &peopleWorld{t: t, e: e, log: audit.New()}
	w.org = organization.New(peopleOptions(append([]organization.Option{organization.KeepUsers(ad.IsAdmin)}, more...)...)...)
	w.a = e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), w.org, w.log, ad)
	res := must[organization.EnsureOwnersResult](t)(w.org.EnsureOwners(context.Background(), organization.EnsureOwnersRequest{Emails: []string{"olive@example.com"}, OrgName: "Acme"}))
	w.acme = res.OrgID
	w.olive = w.userOf("olive@example.com")
	w.amy = w.add(w.olive, "amy@example.com", organization.RoleOwner)
	w.max = w.add(w.olive, "max@example.com", organization.RoleMember)
	return w, ad
}

// TestOrgPeople_KeepUsers: under UsersNeedMembership, a user KeepUsers
// answers true for (here the app's admin, through admin.IsAdmin read inside
// the removal's transaction) stays a user with no organization, with their
// sessions, when an owner removes them from their last organization, when
// they leave it, and when it is deleted; everyone else is deleted exactly as
// before, and the answers say who went.
func TestOrgPeople_KeepUsers(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()

		// Removed by another owner from the last organization.
		w, ad := keepWorld(t, e)
		_, tok, err := w.a.CreateSession(ctx, w.olive, auth.Client{})
		if err != nil {
			t.Fatal(err)
		}
		res, err := w.remove(w.amy, w.olive)
		if err != nil || res.UserDeleted {
			t.Fatalf("amy removes olive, the admin: %+v %v", res, err)
		}
		if !w.isUser("olive@example.com") {
			t.Fatal("olive, kept by KeepUsers, lost her user")
		}
		if _, err := w.org.RoleOf(ctx, w.acme, w.olive); !errors.Is(err, organization.ErrNotMember) {
			t.Fatalf("olive is still a member: %v", err)
		}
		if _, _, _, err := w.a.ResolveSession(ctx, tok); err != nil {
			t.Fatalf("olive's session ended though her user stays: %v", err)
		}
		if ok := must[bool](t)(ad.IsAdmin(ctx, w.olive)); !ok {
			t.Fatal("olive is no admin any more")
		}
		// Nobody else is kept: max goes with his last membership.
		res, err = w.remove(w.amy, w.max)
		if err != nil || !res.UserDeleted || w.isUser("max@example.com") {
			t.Fatalf("max removed: %+v %v, still a user %v", res, err, w.isUser("max@example.com"))
		}
		// Back in an organization, then deleting it keeps her too.
		if err := w.org.AddMember(ctx, w.acme, w.olive, organization.RoleMember); err != nil {
			t.Fatal(err)
		}
		other := w.add(w.amy, "otto@example.com", organization.RoleMember)
		del, err := w.org.DeleteReport(w.as(w.amy), w.acme)
		if err != nil || !slices.Equal(del.UsersDeleted, []string{other}) {
			t.Fatalf("delete: %+v %v, want only otto (%s)", del, err, other)
		}
		if !w.isUser("olive@example.com") || w.isUser("otto@example.com") {
			t.Fatalf("after the deletion: olive a user=%v, otto a user=%v", w.isUser("olive@example.com"), w.isUser("otto@example.com"))
		}

		// Leaving her last organization herself keeps her too.
		w2, _ := keepWorld(t, e)
		if err := w2.setRole(w2.olive, w2.amy, organization.RoleOwner); err != nil {
			t.Fatal(err)
		}
		res, err = w2.remove(w2.olive, w2.olive)
		if err != nil || res.UserDeleted || !w2.isUser("olive@example.com") {
			t.Fatalf("olive leaves: %+v %v, a user %v", res, err, w2.isUser("olive@example.com"))
		}
	})
}

// TestOrgPeople_KeepUsersErrorRefuses: when KeepUsers cannot answer, the
// removal and the organization's deletion are refused with its error and
// nothing changes: a user is never deleted by guess.
func TestOrgPeople_KeepUsersErrorRefuses(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		errDown := errors.New("the directory is down")
		keep := organization.KeepUsers(func(context.Context, string) (bool, error) { return false, errDown })
		w := newPeopleWorld(t, e, peopleOptions(keep)...)
		if _, err := w.remove(w.olive, w.max); !errors.Is(err, errDown) {
			t.Fatalf("remove: %v, want the keep error", err)
		}
		if _, err := w.org.RoleOf(ctx, w.acme, w.max); err != nil || !w.isUser("max@example.com") {
			t.Fatalf("max changed though the removal was refused: %v", err)
		}
		if _, err := w.org.DeleteReport(w.as(w.olive), w.acme); !errors.Is(err, errDown) {
			t.Fatalf("delete: %v, want the keep error", err)
		}
		if _, err := w.org.RoleOf(ctx, w.acme, w.amy); err != nil || !w.isUser("amy@example.com") {
			t.Fatalf("the organization or amy went though the deletion was refused: %v", err)
		}
	})
}

// TestOrgPeople_KeepUsersOnlyWithMembershipRule: without
// UsersNeedMembership nobody is deleted, so KeepUsers is never asked.
func TestOrgPeople_KeepUsersOnlyWithMembershipRule(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		asked := false
		keep := organization.KeepUsers(func(context.Context, string) (bool, error) { asked = true; return false, nil })
		w := newPeopleWorld(t, e, organization.WithoutInvitations(), organization.MemberEmails(), organization.AddByAddress(), organization.FirstOwners(), keep)
		res, err := w.remove(w.olive, w.max)
		if err != nil || res.UserDeleted || asked || !w.isUser("max@example.com") {
			t.Fatalf("remove without the rule: %+v %v, asked %v", res, err, asked)
		}
	})
}
