package main

import (
	"context"
	"net/http"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/admin"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/organization/orgtest"
)

const (
	aliceEmail = "alice@example.com"
	bobEmail   = "bob@example.com"
	carolEmail = "carol@example.com"
)

// app is the example on the test harness: SQLite in memory, recorded mail,
// the example's own plugin list and routes, and the organization fixtures.
type app struct {
	env *authtest.Env
	f   *orgtest.Factory
	h   http.Handler
}

// newApp builds the app the way main does, on the harness instead of a file.
func newApp(t *testing.T) *app {
	t.Helper()
	env := authtest.New(t, authtest.WithBaseURL(baseURL), authtest.WithPlugins(func(e *authtest.Env) []auth.Plugin {
		return plugins(e.Mail)
	}))
	h, err := newHandler(env.Auth)
	if err != nil {
		t.Fatal(err)
	}
	return &app{env: env, f: orgtest.New(env), h: h}
}

// user creates a person with a verified address.
func (a *app) user(name, address string) auth.User {
	return a.env.CreateUser(name, authtest.Identity{Kind: email.KindEmail, Value: address})
}

// as is a browser signed in as u.
func (a *app) as(u auth.User) *authtest.Browser {
	b := a.env.Browser(a.h)
	b.SetSession(a.env.SignIn(u.ID))
	return b
}

// acme sets up Alice (owner of Acme, admin of Widgets), Bob (member of
// Acme, owner of Widgets) and Carol, who is in no organization, and makes
// Alice the app's admin.
func (a *app) acme(t *testing.T) (alice, bob, carol auth.User, acme organization.Org) {
	t.Helper()
	alice, bob, carol = a.user("Alice", aliceEmail), a.user("Bob", bobEmail), a.user("Carol", carolEmail)
	fix := a.f.NewOrganization(alice.ID, "Acme")
	fix.Members = []orgtest.Member{{UserID: bob.ID, Role: organization.RoleMember}}
	acme = a.f.SaveOrganization(fix)
	fix = a.f.NewOrganization(bob.ID, "Widgets")
	fix.Members = []orgtest.Member{{UserID: alice.ID, Role: organization.RoleAdmin}}
	a.f.SaveOrganization(fix)
	if _, err := grantByEmail(context.Background(), a.env.Auth, aliceEmail); err != nil {
		t.Fatal(err)
	}
	return alice, bob, carol, acme
}

// TestMembersPage_CarriesEachMembersAddress: with MemberEmails the members
// route answers each member's address, to any member allowed to list them.
func TestMembersPage_CarriesEachMembersAddress(t *testing.T) {
	a := newApp(t)
	_, bob, _, acme := a.acme(t)
	var got organization.MembersResult
	a.as(bob).Get(authPrefix + "/organization/members?orgId=" + acme.ID + "&sortBy=name").Expect(http.StatusOK).Decode(&got)
	if len(got.Members) != 2 {
		t.Fatalf("members = %+v", got.Members)
	}
	want := map[string]string{"Alice": aliceEmail, "Bob": bobEmail}
	for _, m := range got.Members {
		if m.Email == "" || m.Email != want[m.User.Name] {
			t.Fatalf("%s's address = %q, want %q", m.User.Name, m.Email, want[m.User.Name])
		}
	}
}

// TestPeoplePage_ListsEachPersonsOrganizations: the operator's page shows
// every user with the organizations they belong to and their role in each,
// ordered by name; a person in none has an empty list.
func TestPeoplePage_ListsEachPersonsOrganizations(t *testing.T) {
	a := newApp(t)
	alice, _, _, _ := a.acme(t)
	var got peopleAnswer
	a.as(alice).Get(peoplePath).Expect(http.StatusOK).Decode(&got)
	if got.Total != 3 || len(got.People) != 3 {
		t.Fatalf("people = %+v", got)
	}
	want := map[string][]membership{
		aliceEmail: {{Org: "Acme", Slug: "acme", Role: organization.RoleOwner}, {Org: "Widgets", Slug: "widgets", Role: organization.RoleAdmin}},
		bobEmail:   {{Org: "Acme", Slug: "acme", Role: organization.RoleMember}, {Org: "Widgets", Slug: "widgets", Role: organization.RoleOwner}},
		carolEmail: {},
	}
	for _, p := range got.People {
		w, ok := want[p.Email]
		if !ok || len(p.Orgs) != len(w) {
			t.Fatalf("%s (%s): orgs = %+v, want %+v", p.Name, p.Email, p.Orgs, w)
		}
		for i := range w {
			if p.Orgs[i].Org != w[i].Org || p.Orgs[i].Role != w[i].Role {
				t.Fatalf("%s: orgs = %+v, want %+v", p.Email, p.Orgs, w)
			}
		}
	}
}

// TestPeoplePage_OnlyAnAdminSeesIt: Bob is signed in but no admin, and a
// signed-out caller has no session at all; neither gets the page.
func TestPeoplePage_OnlyAnAdminSeesIt(t *testing.T) {
	a := newApp(t)
	_, bob, _, _ := a.acme(t)
	if code := a.as(bob).Get(peoplePath).Expect(http.StatusForbidden).ErrorCode(); code != admin.ErrForbidden.Code {
		t.Fatalf("bob's refusal = %q", code)
	}
	a.env.Browser(a.h).Get(peoplePath).Expect(http.StatusUnauthorized)
}
