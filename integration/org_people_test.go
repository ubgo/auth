package integration

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/access"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/sqlb"
)

// peopleWorld is an app whose users exist only as members: nobody signs up.
// EnsureOwners brought in olive, the owner of acme; olive added amy (admin) and
// max (member) by address.
type peopleWorld struct {
	t               *testing.T
	e               *env
	a               *auth.Auth
	org             *organization.Plugin
	log             *audit.Plugin
	acme            string
	olive, amy, max string
}

// peopleOptions are the five options together, as an app of this shape
// wires them.
func peopleOptions(more ...organization.Option) []organization.Option {
	return append([]organization.Option{
		organization.WithoutInvitations(), organization.MemberEmails(), organization.AddByAddress(), organization.MemberActions(),
		organization.PreciseRefusals(), organization.UsersNeedMembership(), organization.FirstOwners(),
	}, more...)
}

func newPeopleWorld(t *testing.T, e *env, opts ...organization.Option) *peopleWorld {
	t.Helper()
	w := &peopleWorld{t: t, e: e, org: organization.New(opts...), log: audit.New()}
	w.a = e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), w.org, w.log)
	res := must[organization.EnsureOwnersResult](t)(w.org.EnsureOwners(context.Background(), organization.EnsureOwnersRequest{Emails: []string{"olive@example.com"}, OrgName: "Acme"}))
	w.acme = res.OrgID
	w.olive = w.userOf("olive@example.com")
	w.amy = w.add(w.olive, "amy@example.com", organization.RoleAdmin)
	w.max = w.add(w.olive, "max@example.com", organization.RoleMember)
	return w
}

// as is a request signed in as userID. Each one is a second after the
// last, so the audit log has one order.
func (w *peopleWorld) as(userID string) context.Context {
	w.t.Helper()
	w.e.clock.Advance(time.Second)
	_, tok, err := w.a.CreateSession(context.Background(), userID, auth.Client{IP: "203.0.113.7", UserAgent: "test"})
	if err != nil {
		w.t.Fatal(err)
	}
	return request(w.a, tok)
}

// userOf is the user whose verified address is addr.
func (w *peopleWorld) userOf(addr string) string {
	w.t.Helper()
	idn, err := w.a.FindIdentity(context.Background(), email.KindEmail, addr, true)
	if err != nil {
		w.t.Fatalf("user of %s: %v", addr, err)
	}
	return idn.UserID
}

// isUser reports whether addr is the verified address of a user.
func (w *peopleWorld) isUser(addr string) bool {
	w.t.Helper()
	_, err := w.a.FindIdentity(context.Background(), email.KindEmail, addr, true)
	if err != nil && !errors.Is(err, auth.ErrIdentityNotFound) {
		w.t.Fatal(err)
	}
	return err == nil
}

// add adds addr to acme as caller and returns the new member's user id.
func (w *peopleWorld) add(caller, addr string, role organization.Role) string {
	w.t.Helper()
	res, err := w.org.AddMemberByAddress(w.as(caller), organization.AddByAddressRequest{OrgID: w.acme, Email: addr, Role: role})
	if err != nil {
		w.t.Fatalf("add %s: %v", addr, err)
	}
	return res.Member.User.ID
}

// actions is what caller is offered on target's row of acme.
func (w *peopleWorld) actions(caller, target string) organization.AllowedActions {
	w.t.Helper()
	for _, m := range must[[]organization.MemberView](w.t)(w.org.Members(w.as(caller), w.acme)) {
		if m.User.ID == target {
			if m.Actions == nil {
				w.t.Fatalf("the row of %s carries no actions", target)
			}
			return *m.Actions
		}
	}
	w.t.Fatalf("%s is not listed", target)
	return organization.AllowedActions{}
}

func (w *peopleWorld) remove(caller, target string) (organization.RemoveResult, error) {
	return w.org.RemoveMemberReport(w.as(caller), organization.MemberRequest{OrgID: w.acme, UserID: target})
}

func (w *peopleWorld) setRole(caller, target string, role organization.Role) error {
	return w.org.SetRole(w.as(caller), organization.SetRoleRequest{OrgID: w.acme, UserID: target, Role: role})
}

func wantErr(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("%s: got %v, want %v", what, err, want)
	}
}

func roles(rs ...organization.Role) []organization.Role { return rs }

// TestOrgPeople_AddByAddress: an owner adds an owner, an admin adds a member
// but not an owner, a member adds nobody, a non-member is told the
// organization does not exist; an address already a member is refused, a
// malformed address and an unknown role are refused; the person added is a
// user with that address verified and primary, and nothing is written for a
// refusal.
func TestOrgPeople_AddByAddress(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newPeopleWorld(t, e, peopleOptions()...)
		ctx := context.Background()
		add := func(caller, addr string, role organization.Role) (organization.AddByAddressResult, error) {
			return w.org.AddMemberByAddress(w.as(caller), organization.AddByAddressRequest{OrgID: w.acme, Email: addr, Role: role})
		}
		users := func() int64 { return countRows(t, e, w.a, auth.TableUser) }

		res, err := add(w.olive, " Boss@Example.com ", organization.RoleOwner)
		if err != nil || !res.Created || res.Member.Email != "boss@example.com" || res.Member.Role != organization.RoleOwner || res.Member.User.Name != "boss" {
			t.Fatalf("owner adds an owner: %+v %v", res, err)
		}
		if res.Member.Actions == nil || !res.Member.Actions.Removable {
			t.Fatalf("the added member carries no actions: %+v", res.Member.Actions)
		}
		idn := must[auth.Identity](t)(w.a.FindIdentity(ctx, email.KindEmail, "boss@example.com", true))
		if !idn.Verified() || !idn.IsPrimary || idn.UserID != res.Member.User.ID {
			t.Fatalf("the new user's address: %+v", idn)
		}
		before := users()
		_, err = add(w.amy, "chief@example.com", organization.RoleOwner)
		wantErr(t, "admin adds an owner", err, organization.ErrOwnersOnly)
		_, err = add(w.max, "dan@example.com", organization.RoleMember)
		wantErr(t, "member adds", err, organization.ErrMembersRole)
		_, err = add(w.olive, "max@example.com", organization.RoleAdmin)
		wantErr(t, "an address already a member", err, organization.ErrAlreadyMember)
		_, err = add(w.olive, "not an address", organization.RoleMember)
		wantErr(t, "a malformed address", err, auth.ErrIdentifierInvalid)
		_, err = add(w.olive, "dan@example.com", "wizard")
		wantErr(t, "an unknown role", err, organization.ErrBadRole)
		stranger := must[auth.User](t)(w.a.CreateUser(ctx, auth.NewUser{Name: "x"}))
		_, err = add(stranger.ID, "dan@example.com", organization.RoleMember)
		wantErr(t, "a non-member", err, organization.ErrNotMember)
		if after := users(); after != before+1 { // the stranger only
			t.Fatalf("users %d -> %d: a refused add wrote a user", before, after)
		}
		if w.isUser("chief@example.com") || w.isUser("dan@example.com") {
			t.Fatal("a refused add made a user")
		}
		// An admin adds a member; someone who is a user already is added
		// without being made again.
		if res, err := add(w.amy, "carol@example.com", organization.RoleMember); err != nil || !res.Created {
			t.Fatalf("admin adds a member: %+v %v", res, err)
		}
		other := must[organization.Org](t)(w.org.CreateFor(ctx, w.olive, organization.CreateRequest{Name: "Other", Slug: "other"}))
		res, err = w.org.AddMemberByAddress(w.as(w.olive), organization.AddByAddressRequest{OrgID: other.ID, Email: "carol@example.com", Role: organization.RoleMember})
		if err != nil || res.Created || res.Member.User.ID != w.userOf("carol@example.com") {
			t.Fatalf("an existing user added to another organization: %+v %v", res, err)
		}
		// The audit log has the addition, by type, with who, whom and where.
		pg := must[audit.Page](t)(w.log.Events(ctx, audit.Query{Type: audit.TypeMemberAdded, OrgID: other.ID}))
		if len(pg.Events) != 1 {
			t.Fatalf("member-added events of the other organization: %+v", pg.Events)
		}
		if ev := pg.Events[0]; !ev.OK || ev.Op != organization.EndpointAddMember || ev.ActorID != w.olive || ev.SubjectID != res.Member.User.ID || ev.Identifier != "carol@example.com" {
			t.Fatalf("the audit row: %+v", ev)
		}
		refused := must[audit.Page](t)(w.log.Events(ctx, audit.Query{Type: audit.TypeMemberAdded, Identifier: "chief@example.com"}))
		if len(refused.Events) != 1 || refused.Events[0].OK || refused.Events[0].Code != organization.ErrOwnersOnly.Code {
			t.Fatalf("the refused addition: %+v", refused.Events)
		}
	})
}

// TestOrgPeople_AddByAddressRollsBack: a refusal after the user was made (a
// full organization) leaves no user behind.
func TestOrgPeople_AddByAddressRollsBack(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newPeopleWorld(t, e, peopleOptions(organization.MaxMembers(3))...)
		_, err := w.org.AddMemberByAddress(w.as(w.olive), organization.AddByAddressRequest{OrgID: w.acme, Email: "dan@example.com", Role: organization.RoleMember})
		wantErr(t, "a full organization", err, organization.ErrMembersLimit)
		if w.isUser("dan@example.com") {
			t.Fatal("the refused person is a user")
		}
	})
}

// TestOrgPeople_AddByAddressOff: without the option there is no route and
// the Go call is not wired; with it, the email plugin is required.
func TestOrgPeople_AddByAddressOff(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := orgSetup(t, e)
		for _, op := range w.a.Operations() {
			if op.Info().ID == organization.EndpointAddMember {
				t.Fatal("add-member is registered without AddByAddress")
			}
		}
		_, err := w.org.AddMemberByAddress(request(w.a, w.owner.Token), organization.AddByAddressRequest{OrgID: w.o.ID, Email: "bob@example.com", Role: organization.RoleMember})
		wantErr(t, "the Go call", err, auth.ErrOperationNotWired)
		if _, err := w.a.FindIdentity(context.Background(), email.KindEmail, "bob@example.com", false); !errors.Is(err, auth.ErrIdentityNotFound) {
			t.Fatalf("the unwired call wrote: %v", err)
		}
	})
	for name, opt := range map[string]organization.Option{"AddByAddress": organization.AddByAddress(), "FirstOwners": organization.FirstOwners()} {
		db, d := openSQLite(t)
		_, err := auth.New(auth.WithDB(db, d), auth.WithBaseURL(testBaseURL), auth.WithSecret(parityAppSecret),
			auth.WithPlugins(organization.New(organization.WithoutInvitations(), opt)))
		if err == nil || !strings.Contains(err.Error(), email.PluginName) {
			t.Fatalf("%s without the email plugin: %v", name, err)
		}
	}
}

// TestOrgPeople_MemberRules: what each row offers its caller, and what the
// server then answers, agree. An admin manages members but never an owner; a
// member manages nobody but may leave; only an owner changes or removes an
// owner or makes one; the last owner can be neither removed, demoted nor
// leave.
func TestOrgPeople_MemberRules(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newPeopleWorld(t, e, peopleOptions()...)
		owner, admin, member := organization.RoleOwner, organization.RoleAdmin, organization.RoleMember
		check := func(what string, got organization.AllowedActions, removable bool, choices []organization.Role, locked string) {
			t.Helper()
			if got.Removable != removable || !slices.Equal(got.RoleChoices, choices) || got.Locked != locked {
				t.Fatalf("%s: %+v, want removable=%v choices=%v locked=%q", what, got, removable, choices, locked)
			}
		}
		// What the list offers.
		check("admin looking at the owner", w.actions(w.amy, w.olive), false, roles(), organization.ErrOwnersOnly.Code)
		check("admin looking at a member", w.actions(w.amy, w.max), true, roles(admin), "")
		check("admin looking at themself", w.actions(w.amy, w.amy), true, roles(member), "")
		check("member looking at the admin", w.actions(w.max, w.amy), false, roles(), "")
		check("member looking at themself", w.actions(w.max, w.max), true, roles(), "")
		check("the last owner looking at herself", w.actions(w.olive, w.olive), false, roles(), organization.ErrLastOwner.Code)
		check("owner looking at the admin", w.actions(w.olive, w.amy), true, roles(member, owner), "")
		check("owner looking at a member", w.actions(w.olive, w.max), true, roles(admin, owner), "")

		// What the server allows: each refusal with its own code.
		_, err := w.remove(w.amy, w.olive)
		wantErr(t, "admin removes the owner", err, organization.ErrOwnersOnly)
		wantErr(t, "admin makes an owner", w.setRole(w.amy, w.max, owner), organization.ErrOwnersOnly)
		wantErr(t, "admin demotes the owner", w.setRole(w.amy, w.olive, member), organization.ErrOwnersOnly)
		_, err = w.remove(w.max, w.amy)
		wantErr(t, "member removes the admin", err, organization.ErrMembersRole)
		wantErr(t, "member promotes themself", w.setRole(w.max, w.max, admin), organization.ErrMembersRole)
		_, err = w.remove(w.olive, w.olive)
		wantErr(t, "the last owner leaves", err, organization.ErrLastOwner)
		wantErr(t, "the last owner steps down", w.setRole(w.olive, w.olive, admin), organization.ErrLastOwner)

		// An admin makes a member an admin and back.
		if err := w.setRole(w.amy, w.max, admin); err != nil {
			t.Fatal(err)
		}
		if r, _ := w.org.RoleOf(context.Background(), w.acme, w.max); r != admin {
			t.Fatalf("max is %q", r)
		}
		if err := w.setRole(w.amy, w.max, member); err != nil {
			t.Fatal(err)
		}
		// The owner makes amy an owner; with two owners olive may step down or
		// leave, and amy is then the last owner.
		if err := w.setRole(w.olive, w.amy, owner); err != nil {
			t.Fatal(err)
		}
		check("an owner beside another", w.actions(w.olive, w.olive), true, roles(member, admin), "")
		check("an owner looking at another", w.actions(w.olive, w.amy), true, roles(member, admin), "")
		res, err := w.remove(w.olive, w.olive)
		if err != nil || !res.UserDeleted {
			t.Fatalf("olive leaves her only organization: %+v %v", res, err)
		}
		_, err = w.remove(w.amy, w.amy)
		wantErr(t, "the last owner leaves", err, organization.ErrLastOwner)
		// A change to someone already gone says so.
		wantErr(t, "a role for someone gone", w.setRole(w.amy, w.olive, member), organization.ErrMemberGone)
		_, err = w.remove(w.amy, w.olive)
		wantErr(t, "removing someone gone", err, organization.ErrMemberGone)
		_, err = w.org.RemoveMemberReport(w.as(w.amy), organization.MemberRequest{OrgID: w.acme, Email: "nobody@example.com"})
		wantErr(t, "removing an address nobody holds", err, organization.ErrMemberGone)
		// A stranger is told the organization does not exist.
		stranger := must[auth.User](t)(w.a.CreateUser(context.Background(), auth.NewUser{Name: "x"}))
		_, err = w.remove(stranger.ID, w.max)
		wantErr(t, "a stranger removes", err, organization.ErrNotMember)
		wantErr(t, "a stranger sets a role", w.setRole(stranger.ID, w.max, admin), organization.ErrNotMember)
	})
}

// TestOrgPeople_MemberActionsEverywhere: the actions are on every result a
// signed-in member reads (Members, ListMembers, GetFull) and in the JSON,
// never on MembersFor, which has no caller; an app's own static role is a
// choice after the built-in ones; a caller whose role holds only
// member:delete removes but changes no role.
func TestOrgPeople_MemberActionsEverywhere(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		custom := map[organization.Role]access.Role{
			"billing": organization.DefaultAccessControl.MustRole(access.Permissions{}),
			"bouncer": organization.DefaultAccessControl.MustRole(access.Permissions{organization.ResourceMember: {organization.ActionDelete}}),
		}
		w := newPeopleWorld(t, e, peopleOptions(organization.WithRoles(custom))...)
		olive := w.as(w.olive)
		full := must[organization.FullOrg](t)(w.org.GetFull(olive, organization.GetRequest{OrgID: w.acme}))
		page := must[organization.MembersResult](t)(w.org.ListMembers(olive, organization.OrgRequest{OrgID: w.acme}))
		for name, members := range map[string][]organization.MemberView{"GetFull": full.Members, "ListMembers": page.Members} {
			if len(members) != 3 {
				t.Fatalf("%s: %d members", name, len(members))
			}
			for _, m := range members {
				if m.Actions == nil {
					t.Fatalf("%s: %s carries no actions", name, m.Email)
				}
			}
		}
		raw := string(must[[]byte](t)(json.Marshal(page.Members)))
		if !strings.Contains(raw, `"actions":{"roleChoices":["admin","owner","billing","bouncer"],"removable":true}`) {
			t.Fatalf("the JSON of a member row: %s", raw)
		}
		if !strings.Contains(raw, `"actions":{"roleChoices":[],"removable":false,"locked":"organization.last_owner"}`) {
			t.Fatalf("the JSON of the last owner's row: %s", raw)
		}
		for _, m := range must[organization.MembersResult](t)(w.org.MembersFor(context.Background(), organization.OrgRequest{OrgID: w.acme})).Members {
			if m.Actions != nil {
				t.Fatalf("MembersFor filled actions for %s", m.Email)
			}
		}
		bo := w.add(w.olive, "bo@example.com", "bouncer")
		if a := w.actions(bo, w.max); !a.Removable || len(a.RoleChoices) != 0 || a.Locked != "" {
			t.Fatalf("a remover looking at a member: %+v", a)
		}
		if a := w.actions(bo, w.olive); a.Removable || a.Locked != organization.ErrOwnersOnly.Code {
			t.Fatalf("a remover looking at the owner: %+v", a)
		}
		if _, err := w.remove(bo, w.max); err != nil {
			t.Fatalf("the remover removes: %v", err)
		}
		wantErr(t, "the remover sets a role", w.setRole(bo, w.amy, organization.RoleMember), organization.ErrMembersRole)
	})
}

// TestOrgPeople_OffByDefault: with none of the options, the rows carry no
// actions, the refusals keep their codes, a removed person and the members
// of a deleted organization stay users, the results say nothing more, and
// EnsureOwners has no table to work with.
func TestOrgPeople_OffByDefault(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := orgSetup(t, e)
		ctx := context.Background()
		owner := request(w.a, w.owner.Token)
		bob := w.orgUser(t, e, "bob@example.com")
		w.orgJoin(t, bob, "bob@example.com", organization.RoleAdmin)
		carol := w.orgUser(t, e, "carol@example.com")
		w.orgJoin(t, carol, "carol@example.com", organization.RoleMember)
		members := must[[]organization.MemberView](t)(w.org.Members(owner, w.o.ID))
		raw := string(must[[]byte](t)(json.Marshal(members)))
		if strings.Contains(raw, "actions") {
			t.Fatalf("the JSON carries actions without MemberActions: %s", raw)
		}
		asBob, asCarol := request(w.a, bob.Token), request(w.a, carol.Token)
		wantErr(t, "admin removes the owner", w.org.RemoveMember(asBob, organization.MemberRequest{OrgID: w.o.ID, UserID: w.owner.User.ID}), organization.ErrForbidden)
		wantErr(t, "admin makes an owner", w.org.SetRole(asBob, organization.SetRoleRequest{OrgID: w.o.ID, UserID: carol.User.ID, Role: organization.RoleOwner}), organization.ErrForbidden)
		wantErr(t, "member removes", w.org.RemoveMember(asCarol, organization.MemberRequest{OrgID: w.o.ID, UserID: bob.User.ID}), organization.ErrForbidden)
		wantErr(t, "member sets a role", w.org.SetRole(asCarol, organization.SetRoleRequest{OrgID: w.o.ID, UserID: bob.User.ID, Role: organization.RoleMember}), organization.ErrForbidden)
		wantErr(t, "someone gone", w.org.SetRole(owner, organization.SetRoleRequest{OrgID: w.o.ID, UserID: "usr_gone", Role: organization.RoleMember}), organization.ErrNotMember)
		wantErr(t, "removing someone gone", w.org.RemoveMember(owner, organization.MemberRequest{OrgID: w.o.ID, UserID: "usr_gone"}), organization.ErrNotMember)

		res, err := w.org.RemoveMemberReport(owner, organization.MemberRequest{OrgID: w.o.ID, UserID: carol.User.ID})
		if err != nil || !res.OK || res.UserDeleted {
			t.Fatalf("remove: %+v %v", res, err)
		}
		if out := string(must[[]byte](t)(json.Marshal(res))); out != `{"ok":true}` {
			t.Fatalf("the remove result's JSON: %s", out)
		}
		if _, err := w.a.User(ctx, carol.User.ID); err != nil {
			t.Fatalf("a removed member lost their user without UsersNeedMembership: %v", err)
		}
		del, err := w.org.DeleteReport(owner, w.o.ID)
		if err != nil || !del.OK || len(del.UsersDeleted) != 0 {
			t.Fatalf("delete: %+v %v", del, err)
		}
		if out := string(must[[]byte](t)(json.Marshal(del))); out != `{"ok":true}` {
			t.Fatalf("the delete result's JSON: %s", out)
		}
		if _, err := w.a.User(ctx, bob.User.ID); err != nil {
			t.Fatalf("a member of a deleted organization lost their user: %v", err)
		}
		_, err = w.org.EnsureOwners(ctx, organization.EnsureOwnersRequest{Emails: []string{"zoe@example.com"}, OrgName: "Zoe"})
		wantErr(t, "EnsureOwners without FirstOwners", err, organization.ErrFirstOwnersOff)
		for _, m := range must[[]auth.Migration](t)(w.a.Migrations()) {
			if strings.Contains(strings.Join(m.Statements, " "), organization.TableNameFirstOwner) {
				t.Fatalf("migration %s creates the first owners' record without FirstOwners", m.Name)
			}
		}
	})
}

// TestOrgPeople_RemovalEndsAccess: removed from one of two organizations, a
// person loses that one at once and keeps their user, their sessions and the
// other; removed from their last, their user, sign-in identity and every
// session end in the same transaction, and they can be added again as a new
// user.
func TestOrgPeople_RemovalEndsAccess(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newPeopleWorld(t, e, peopleOptions()...)
		ctx := context.Background()
		other := must[organization.Org](t)(w.org.CreateFor(ctx, w.olive, organization.CreateRequest{Name: "Other", Slug: "other"}))
		if err := w.org.AddMember(ctx, other.ID, w.max, organization.RoleMember); err != nil {
			t.Fatal(err)
		}
		_, moTok, err := w.a.CreateSession(ctx, w.max, auth.Client{})
		if err != nil {
			t.Fatal(err)
		}
		res, err := w.remove(w.olive, w.max)
		if err != nil || res.UserDeleted {
			t.Fatalf("remove from one of two: %+v %v", res, err)
		}
		if _, err := w.org.RoleOf(ctx, w.acme, w.max); !errors.Is(err, organization.ErrNotMember) {
			t.Fatalf("still a member: %v", err)
		}
		if _, _, _, err := w.a.ResolveSession(ctx, moTok); err != nil {
			t.Fatalf("max's session ended though he keeps an organization: %v", err)
		}
		if _, err := w.org.RoleOf(ctx, other.ID, w.max); err != nil {
			t.Fatalf("max lost the other organization: %v", err)
		}
		res, err = w.org.RemoveMemberReport(w.as(w.olive), organization.MemberRequest{OrgID: other.ID, UserID: w.max})
		if err != nil || !res.UserDeleted {
			t.Fatalf("remove from the last: %+v %v", res, err)
		}
		if out := string(must[[]byte](t)(json.Marshal(res))); out != `{"ok":true,"userDeleted":true}` {
			t.Fatalf("the result's JSON: %s", out)
		}
		if _, _, _, err := w.a.ResolveSession(ctx, moTok); err == nil {
			t.Fatal("max's session outlived his user")
		}
		if w.isUser("max@example.com") {
			t.Fatal("max is still a user")
		}
		if _, err := w.a.User(ctx, w.max); !errors.Is(err, auth.ErrUserNotFound) {
			t.Fatalf("max's user: %v", err)
		}
		// Added again, he is a new user.
		again, err := w.org.AddMemberByAddress(w.as(w.olive), organization.AddByAddressRequest{OrgID: w.acme, Email: "max@example.com", Role: organization.RoleMember})
		if err != nil || !again.Created || again.Member.User.ID == w.max {
			t.Fatalf("max added again: %+v %v", again, err)
		}
		// The platform call follows the same rule.
		if err := w.org.RemoveMemberFor(ctx, w.acme, w.amy); err != nil {
			t.Fatal(err)
		}
		if w.isUser("amy@example.com") {
			t.Fatal("amy, removed by the platform from her only organization, is still a user")
		}
	})
}

// TestOrgPeople_RemovalIsOneTransaction: when the user cannot be deleted (a
// BeforeDelete hook refuses), the membership stays: both happen or neither.
func TestOrgPeople_RemovalIsOneTransaction(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		errKeep := errors.New("kept by the app")
		w := &peopleWorld{t: t, e: e, org: organization.New(peopleOptions()...), log: audit.New()}
		w.a = e.newAuth(t, []auth.Option{auth.WithDataHooks(auth.DataHooks{User: auth.TableHooks[auth.User]{
			BeforeDelete: func(context.Context, sqlb.DBTX, *auth.User) error { return errKeep },
		}})}, e.emailPlugin(), e.passwordPlugin(), w.org, w.log)
		res := must[organization.EnsureOwnersResult](t)(w.org.EnsureOwners(context.Background(), organization.EnsureOwnersRequest{Emails: []string{"olive@example.com"}, OrgName: "Acme"}))
		w.acme, w.olive = res.OrgID, w.userOf("olive@example.com")
		w.max = w.add(w.olive, "max@example.com", organization.RoleMember)
		if _, err := w.remove(w.olive, w.max); !errors.Is(err, errKeep) {
			t.Fatalf("remove: %v", err)
		}
		if _, err := w.org.RoleOf(context.Background(), w.acme, w.max); err != nil {
			t.Fatalf("the membership went though the user could not be deleted: %v", err)
		}
	})
}

// TestOrgPeople_DeletedOrganizationEndsItsOnlyMembers: deleting an
// organization ends the user of every other member whose only organization
// it was, keeps a member who has another, and keeps the owner who deleted
// it; the result names who went.
func TestOrgPeople_DeletedOrganizationEndsItsOnlyMembers(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newPeopleWorld(t, e, peopleOptions()...)
		ctx := context.Background()
		other := must[organization.Org](t)(w.org.CreateFor(ctx, w.olive, organization.CreateRequest{Name: "Other", Slug: "other"}))
		if err := w.org.AddMember(ctx, other.ID, w.max, organization.RoleMember); err != nil {
			t.Fatal(err)
		}
		res, err := w.org.DeleteReport(w.as(w.olive), w.acme)
		if err != nil || !slices.Equal(res.UsersDeleted, []string{w.amy}) {
			t.Fatalf("delete: %+v %v, want only amy (%s)", res, err, w.amy)
		}
		if w.isUser("amy@example.com") {
			t.Fatal("amy, in no organization now, is still a user")
		}
		for _, addr := range []string{"max@example.com", "olive@example.com"} {
			if !w.isUser(addr) {
				t.Fatalf("%s lost their user", addr)
			}
		}
		// The owner who deletes their last organization stays, in none.
		if _, err := w.org.DeleteReport(w.as(w.olive), other.ID); err != nil {
			t.Fatal(err)
		}
		if !w.isUser("olive@example.com") || w.isUser("max@example.com") {
			t.Fatalf("after the second deletion: olive a user=%v, max a user=%v", w.isUser("olive@example.com"), w.isUser("max@example.com"))
		}
	})
}

// TestOrgPeople_AuditNamesTheMember: under MemberEmails a removal and a role
// change are recorded with the member's address, which stays readable after
// their user is gone; a refused change names them too.
func TestOrgPeople_AuditNamesTheMember(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newPeopleWorld(t, e, peopleOptions()...)
		ctx := context.Background()
		if err := w.setRole(w.olive, w.max, organization.RoleAdmin); err != nil {
			t.Fatal(err)
		}
		_, err := w.remove(w.amy, w.olive)
		wantErr(t, "admin removes the owner", err, organization.ErrOwnersOnly)
		if _, err := w.remove(w.olive, w.max); err != nil {
			t.Fatal(err)
		}
		pg := must[audit.Page](t)(w.log.Events(ctx, audit.Query{OrgID: w.acme, Types: []audit.EventType{
			audit.TypeMemberAdded, audit.TypeMemberRemoved, audit.TypeMemberRoleUpdated, organization.EventTypeFirstOwner}}))
		var got []string
		for _, ev := range pg.Events {
			ok := "ok"
			if !ev.OK {
				ok = ev.Code
			}
			got = append(got, strings.Join([]string{string(ev.Type), ok, ev.Identifier}, " "))
		}
		want := []string{
			"organization_member_removed ok max@example.com",
			"organization_member_removed organization.owners_only olive@example.com",
			"organization_member_role_updated ok max@example.com",
			"organization_member_added ok max@example.com",
			"organization_member_added ok amy@example.com",
			"organization_first_owner_added ok olive@example.com",
		}
		if !slices.Equal(got, want) {
			t.Fatalf("member events:\n%s", strings.Join(got, "\n"))
		}
		last := pg.Events[0]
		if last.ActorID != w.olive || last.SubjectID != w.max || last.IP != "203.0.113.7" || last.UserAgent != "test" {
			t.Fatalf("the removal row: %+v", last)
		}
		first := pg.Events[len(pg.Events)-1]
		if first.Op != organization.EndpointEnsureOwner || first.SubjectID != w.olive || first.ActorID != "" || first.Transport != auth.TransportGo {
			t.Fatalf("the first owner's row: %+v", first)
		}
	})
}

// TestOrgPeople_AuditNamesNobodyWithoutMemberEmails: without MemberEmails
// the rows of a removal and a role change carry no address.
func TestOrgPeople_AuditNamesNobodyWithoutMemberEmails(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newPeopleWorld(t, e, organization.WithoutInvitations(), organization.AddByAddress(), organization.FirstOwners())
		if err := w.setRole(w.olive, w.max, organization.RoleAdmin); err != nil {
			t.Fatal(err)
		}
		if _, err := w.remove(w.olive, w.max); err != nil {
			t.Fatal(err)
		}
		pg := must[audit.Page](t)(w.log.Events(context.Background(), audit.Query{Types: []audit.EventType{audit.TypeMemberRemoved, audit.TypeMemberRoleUpdated}}))
		if len(pg.Events) != 2 {
			t.Fatalf("events: %+v", pg.Events)
		}
		for _, ev := range pg.Events {
			if ev.Identifier != "" {
				t.Fatalf("%s names %q without MemberEmails", ev.Type, ev.Identifier)
			}
		}
	})
}

// TestOrgPeople_EnsureOwners: the first start makes every address a user and
// an owner of a new first organization, with the slug of its name; a later
// start does not put back someone removed since, leaves an existing user
// alone, brings in a new address, records a user who existed before the
// record did, and refuses a malformed address before writing anything.
func TestOrgPeople_EnsureOwners(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := &peopleWorld{t: t, e: e, org: organization.New(peopleOptions()...), log: audit.New()}
		w.a = e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), w.org, w.log)
		ctx := context.Background()
		in := organization.EnsureOwnersRequest{Emails: []string{" Olive@Example.com", "zoe@example.com", "", "olive@example.com"}, OrgName: "Acme  Data!"}
		res, err := w.org.EnsureOwners(ctx, in)
		if err != nil || res.OrgID == "" || !slices.Equal(res.Created, []string{"olive@example.com", "zoe@example.com"}) ||
			!slices.Equal(res.Joined, res.Created) || len(res.Existing) != 0 || len(res.NotPutBack) != 0 {
			t.Fatalf("first start: %+v %v", res, err)
		}
		w.acme = res.OrgID
		org := must[organization.Org](t)(w.org.GetFor(ctx, res.OrgID))
		if org.Slug != "acme-data" || org.Name != "Acme  Data!" {
			t.Fatalf("the first organization: %+v", org)
		}
		olive, zoe := w.userOf("olive@example.com"), w.userOf("zoe@example.com")
		for _, id := range []string{olive, zoe} {
			if r, err := w.org.RoleOf(ctx, res.OrgID, id); err != nil || r != organization.RoleOwner {
				t.Fatalf("role of %s: %q %v", id, r, err)
			}
		}
		// Running it again changes nothing.
		again, err := w.org.EnsureOwners(ctx, in)
		if err != nil || again.OrgID != "" || len(again.Created) != 0 || len(again.Joined) != 0 || len(again.Existing) != 2 {
			t.Fatalf("second run: %+v %v", again, err)
		}
		// zoe removes olive. It was her only organization, so she stops being a
		// user; the next start does not make her again, nor touch zoe.
		if _, err := w.remove(zoe, olive); err != nil {
			t.Fatal(err)
		}
		in.Emails = append(in.Emails, "bill@example.com")
		res2, err := w.org.EnsureOwners(ctx, in)
		if err != nil || res2.OrgID != "" || !slices.Equal(res2.Created, []string{"bill@example.com"}) || !slices.Equal(res2.Joined, []string{"bill@example.com"}) ||
			!slices.Equal(res2.Existing, []string{"zoe@example.com"}) || !slices.Equal(res2.NotPutBack, []string{"olive@example.com"}) {
			t.Fatalf("second start: %+v %v", res2, err)
		}
		if w.isUser("olive@example.com") {
			t.Fatal("olive was put back")
		}
		// An owner removed from the first organization but still a user (she
		// is in another) is left out of it.
		other := must[organization.Org](t)(w.org.CreateFor(ctx, w.userOf("bill@example.com"), organization.CreateRequest{Name: "Other", Slug: "other"}))
		if _, err := w.remove(zoe, w.userOf("bill@example.com")); err != nil {
			t.Fatal(err)
		}
		// A start on an app whose owners were made before the record existed
		// records them without making or joining anyone.
		if _, err := e.db.Exec("DELETE FROM " + w.a.TableName(organization.TableFirstOwner) + " WHERE " + organization.ColFirstOwnerAddress + " = 'bill@example.com'"); err != nil {
			t.Fatal(err)
		}
		res3, err := w.org.EnsureOwners(ctx, in)
		if err != nil || len(res3.Created) != 0 || len(res3.Joined) != 0 || !slices.Equal(res3.Existing, []string{"zoe@example.com", "bill@example.com"}) || len(res3.NotPutBack) != 1 {
			t.Fatalf("third start: %+v %v", res3, err)
		}
		if _, err := w.org.RoleOf(ctx, w.acme, w.userOf("bill@example.com")); !errors.Is(err, organization.ErrNotMember) {
			t.Fatalf("bill, removed from the first organization, was put back: %v", err)
		}
		if n := countRows(t, e, w.a, organization.TableFirstOwner); n != 3 {
			t.Fatalf("recorded first owners = %d, want 3", n)
		}
		// The first organization is the oldest, whatever came later.
		in.Emails = append(in.Emails, "cy@example.com")
		res4, err := w.org.EnsureOwners(ctx, in)
		if err != nil || !slices.Equal(res4.Joined, []string{"cy@example.com"}) {
			t.Fatalf("fourth start: %+v %v", res4, err)
		}
		if _, err := w.org.RoleOf(ctx, w.acme, w.userOf("cy@example.com")); err != nil {
			t.Fatalf("cy is not in the oldest organization: %v", err)
		}
		if _, err := w.org.RoleOf(ctx, other.ID, w.userOf("cy@example.com")); !errors.Is(err, organization.ErrNotMember) {
			t.Fatalf("cy is in a later organization: %v", err)
		}
		before := countRows(t, e, w.a, auth.TableUser)
		_, err = w.org.EnsureOwners(ctx, organization.EnsureOwnersRequest{Emails: []string{"dee@example.com", "not an address"}, OrgName: "Acme"})
		wantErr(t, "a malformed address", err, auth.ErrIdentifierInvalid)
		if after := countRows(t, e, w.a, auth.TableUser); after != before {
			t.Fatalf("users %d -> %d after a refused run", before, after)
		}
		if res, err := w.org.EnsureOwners(ctx, organization.EnsureOwnersRequest{Emails: []string{" ", ""}}); err != nil || len(res.Existing)+len(res.Created) != 0 {
			t.Fatalf("no address: %+v %v", res, err)
		}
	})
}

// TestOrgPeople_EnsureOwnersSlug: a name that gives no slug needs OrgSlug,
// and OrgSlug wins over the name.
func TestOrgPeople_EnsureOwnersSlug(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := &peopleWorld{t: t, e: e, org: organization.New(peopleOptions()...), log: audit.New()}
		w.a = e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), w.org, w.log)
		ctx := context.Background()
		_, err := w.org.EnsureOwners(ctx, organization.EnsureOwnersRequest{Emails: []string{"olive@example.com"}, OrgName: "!!!"})
		wantErr(t, "a name with no slug", err, organization.ErrBadSlug)
		if w.isUser("olive@example.com") {
			t.Fatal("the refused run made a user")
		}
		res := must[organization.EnsureOwnersResult](t)(w.org.EnsureOwners(ctx, organization.EnsureOwnersRequest{Emails: []string{"olive@example.com"}, OrgName: "!!!", OrgSlug: "home"}))
		if org := must[organization.Org](t)(w.org.GetFor(ctx, res.OrgID)); org.Slug != "home" {
			t.Fatalf("slug %q", org.Slug)
		}
	})
}

// TestOrg_SlugOf pins the slug a name gives.
func TestOrg_SlugOf(t *testing.T) {
	for name, want := range map[string]string{
		"Acme  Data!": "acme-data", " Widgets & Co. ": "widgets-co", "ACME": "acme", "a": "", "": "", "!!!": "", "x1": "x1",
		strings.Repeat("ab ", 30): strings.TrimSuffix(strings.Repeat("ab-", 16), "-"),
	} {
		got := organization.SlugOf(name)
		if got != want {
			t.Errorf("SlugOf(%q) = %q, want %q", name, got, want)
		}
		if got != "" && !organization.SlugPattern.MatchString(got) {
			t.Errorf("SlugOf(%q) = %q does not match SlugPattern", name, got)
		}
	}
}

// countRows counts the rows of a library table.
func countRows(t *testing.T, e *env, a *auth.Auth, table sqlb.Table) int64 {
	t.Helper()
	var n int64
	if err := e.db.QueryRow("SELECT COUNT(*) FROM " + a.TableName(table)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestOrgPeople_CallerActions: under MemberActions a members result says
// which roles the caller may give a new member, by address and by
// invitation, and the server allows exactly those: an owner every role, an
// admin all but owner, a member none; a way that is off offers nothing.
func TestOrgPeople_CallerActions(t *testing.T) {
	owner, admin, member := organization.RoleOwner, organization.RoleAdmin, organization.RoleMember
	all := roles(member, admin, owner)
	eachEngine(t, func(t *testing.T, e *env) {
		// Add by address on, invitations off.
		w := newPeopleWorld(t, e, peopleOptions()...)
		for who, want := range map[string][]organization.Role{w.olive: all, w.amy: roles(member, admin), w.max: roles()} {
			page := must[organization.MembersResult](t)(w.org.ListMembers(w.as(who), organization.OrgRequest{OrgID: w.acme}))
			full := must[organization.FullOrg](t)(w.org.GetFull(w.as(who), organization.GetRequest{OrgID: w.acme}))
			for name, got := range map[string]*organization.CallerActions{"ListMembers": page.Caller, "GetFull": full.Caller} {
				if got == nil || !slices.Equal(got.AddRoles, want) || len(got.InviteRoles) != 0 {
					t.Fatalf("%s as %s: %+v, want add roles %v and no invite roles", name, who, got, want)
				}
			}
			// What is offered is what the server allows, role by role.
			for i, r := range all {
				_, err := w.org.AddMemberByAddress(w.as(who), organization.AddByAddressRequest{OrgID: w.acme, Email: "new" + who + string(r) + "@example.com", Role: r})
				if offered := slices.Contains(want, r); offered != (err == nil) {
					t.Fatalf("%s adds a %s (#%d): offered=%v, the server said %v", who, r, i, offered, err)
				}
			}
		}
		raw := string(must[[]byte](t)(json.Marshal(must[organization.MembersResult](t)(w.org.ListMembers(w.as(w.amy), organization.OrgRequest{OrgID: w.acme, Limit: 1})))))
		if !strings.Contains(raw, `"caller":{"inviteRoles":[],"addRoles":["member","admin"]}`) {
			t.Fatalf("the JSON of a members result: %s", raw)
		}
		if got := must[organization.MembersResult](t)(w.org.MembersFor(context.Background(), organization.OrgRequest{OrgID: w.acme})); got.Caller != nil {
			t.Fatalf("MembersFor, which has no caller, filled %+v", got.Caller)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		// Invitations on, add by address off.
		w := orgSetup(t, e, organization.MemberActions())
		bob := w.orgUser(t, e, "bob@example.com")
		w.orgJoin(t, bob, "bob@example.com", admin)
		carol := w.orgUser(t, e, "carol@example.com")
		w.orgJoin(t, carol, "carol@example.com", member)
		for who, c := range map[string]struct {
			tok  auth.Token
			want []organization.Role
		}{"the owner": {w.owner.Token, all}, "an admin": {bob.Token, roles(member, admin)}, "a member": {carol.Token, roles()}} {
			page := must[organization.MembersResult](t)(w.org.ListMembers(request(w.a, c.tok), organization.OrgRequest{OrgID: w.o.ID}))
			if page.Caller == nil || !slices.Equal(page.Caller.InviteRoles, c.want) || len(page.Caller.AddRoles) != 0 {
				t.Fatalf("%s: %+v, want invite roles %v and no add roles", who, page.Caller, c.want)
			}
			for _, r := range all {
				err := w.org.Invite(request(w.a, c.tok), organization.InviteRequest{OrgID: w.o.ID, Email: "new-" + string(r) + "-" + strings.ReplaceAll(who, " ", "") + "@example.com", Role: r})
				if offered := slices.Contains(c.want, r); offered != (err == nil) {
					t.Fatalf("%s invites a %s: offered=%v, the server said %v", who, r, offered, err)
				}
			}
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		// Both ways on, and two roles of the app's own that hold a
		// member's permissions and one more each: each list follows its
		// own permission, and offers only roles within the caller's own
		// (a member's, and their own role; never admin's or the other's).
		custom := map[organization.Role]access.Role{
			"inviter": organization.DefaultAccessControl.MustRole(access.Permissions{organization.ResourceInvitation: {organization.ActionCreate}, organization.ResourceAC: {organization.ActionRead}}),
			"adder":   organization.DefaultAccessControl.MustRole(access.Permissions{organization.ResourceMember: {organization.ActionCreate}, organization.ResourceAC: {organization.ActionRead}}),
		}
		w := orgSetup(t, e, organization.MemberActions(), organization.AddByAddress(), organization.WithRoles(custom))
		ctx := context.Background()
		for role, c := range map[organization.Role]struct{ invite, add []organization.Role }{
			"inviter": {roles(member, "inviter"), roles()}, "adder": {roles(), roles(member, "adder")},
		} {
			id, _, err := email.EnsureUser(ctx, w.a, string(role)+"@example.com")
			if err != nil {
				t.Fatal(err)
			}
			if err := w.org.AddMember(ctx, w.o.ID, id, role); err != nil {
				t.Fatal(err)
			}
			_, tok, err := w.a.CreateSession(ctx, id, auth.Client{})
			if err != nil {
				t.Fatal(err)
			}
			page := must[organization.MembersResult](t)(w.org.ListMembers(request(w.a, tok), organization.OrgRequest{OrgID: w.o.ID}))
			if page.Caller == nil || !slices.Equal(page.Caller.InviteRoles, c.invite) || !slices.Equal(page.Caller.AddRoles, c.add) {
				t.Fatalf("%s: %+v, want invite %v and add %v", role, page.Caller, c.invite, c.add)
			}
			inviteErr := w.org.Invite(request(w.a, tok), organization.InviteRequest{OrgID: w.o.ID, Email: "i-" + string(role) + "@example.com", Role: member})
			_, addErr := w.org.AddMemberByAddress(request(w.a, tok), organization.AddByAddressRequest{OrgID: w.o.ID, Email: "a-" + string(role) + "@example.com", Role: member})
			if (inviteErr == nil) != (len(c.invite) > 0) || (addErr == nil) != (len(c.add) > 0) {
				t.Fatalf("%s: invite said %v, add said %v", role, inviteErr, addErr)
			}
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		// Without MemberActions there is no caller part.
		w := orgSetup(t, e)
		owner := request(w.a, w.owner.Token)
		page := must[organization.MembersResult](t)(w.org.ListMembers(owner, organization.OrgRequest{OrgID: w.o.ID}))
		full := must[organization.FullOrg](t)(w.org.GetFull(owner, organization.GetRequest{OrgID: w.o.ID}))
		raw := string(must[[]byte](t)(json.Marshal(page))) + string(must[[]byte](t)(json.Marshal(full)))
		if page.Caller != nil || full.Caller != nil || strings.Contains(raw, `"caller"`) {
			t.Fatalf("a caller part without MemberActions: %s", raw)
		}
	})
}
