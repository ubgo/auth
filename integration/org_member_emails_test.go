package integration

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/organization"
)

// memberEmailsWorld is orgWorld with four more members of acme beside alice
// (the owner, verified): bob, through an accepted invitation (verified);
// carol, an older unverified address and a newer primary one; dan, two
// unverified addresses; erin, no email identity at all. want maps each
// member's user id to the address MemberEmails must show for them.
func memberEmailsWorld(t *testing.T, e *env, opts ...organization.Option) (w *orgWorld, want map[string]string) {
	t.Helper()
	w = orgSetup(t, e, opts...)
	bob := w.orgUser(t, e, "bob@example.com")
	w.orgJoin(t, bob, "bob@example.com", organization.RoleMember)
	want = map[string]string{w.owner.User.ID: alice, bob.User.ID: "bob@example.com"}
	ctx := context.Background()
	add := func(name, shows string, ids ...auth.NewIdentity) {
		u := must[auth.User](t)(w.a.CreateUser(ctx, auth.NewUser{Name: name}))
		for _, in := range ids {
			in.UserID, in.Kind = u.ID, email.KindEmail
			must[auth.Identity](t)(w.a.CreateIdentity(ctx, in))
			e.clock.Advance(time.Minute)
		}
		if err := w.org.AddMember(ctx, w.o.ID, u.ID, organization.RoleMember); err != nil {
			t.Fatal(err)
		}
		want[u.ID] = shows
	}
	// The primary address wins over an older one.
	add("Carol", "carol@example.com", auth.NewIdentity{Raw: "carol.old@example.com"}, auth.NewIdentity{Raw: "carol@example.com", Verified: true, Primary: true})
	// With none primary, the earliest wins, though it is unverified.
	add("Dan", "dan@example.com", auth.NewIdentity{Raw: "dan@example.com"}, auth.NewIdentity{Raw: "dan2@example.com"})
	// No email identity: no address.
	add("Erin", "")
	return w, want
}

// TestOrg_MemberEmails: under MemberEmails every result that lists members
// (ListMembers, Members, GetFull, MembersFor) carries each member's primary
// email, else the earliest email identity verified or not, else "" for a
// member with none.
func TestOrg_MemberEmails(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w, want := memberEmailsWorld(t, e, organization.MemberEmails())
		owner := request(w.a, w.owner.Token)
		results := map[string][]organization.MemberView{
			"ListMembers": must[organization.MembersResult](t)(w.org.ListMembers(owner, organization.OrgRequest{OrgID: w.o.ID})).Members,
			"Members":     must[[]organization.MemberView](t)(w.org.Members(owner, w.o.ID)),
			"GetFull":     must[organization.FullOrg](t)(w.org.GetFull(owner, organization.GetRequest{OrgID: w.o.ID})).Members,
			"MembersFor":  must[organization.MembersResult](t)(w.org.MembersFor(context.Background(), organization.OrgRequest{OrgID: w.o.ID})).Members,
		}
		for name, members := range results {
			if len(members) != len(want) {
				t.Fatalf("%s: %d members, want %d", name, len(members), len(want))
			}
			for _, m := range members {
				if addr, ok := want[m.User.ID]; !ok || m.Email != addr {
					t.Errorf("%s: %q has email %q, want %q", name, m.User.Name, m.Email, addr)
				}
			}
		}
		// A page of members is still one page: the addresses follow the page.
		page := must[organization.MembersResult](t)(w.org.ListMembers(owner, organization.OrgRequest{OrgID: w.o.ID, Limit: 2, Page: 2}))
		if len(page.Members) != 2 || page.Total != 5 {
			t.Fatalf("page 2 = %d members of %d", len(page.Members), page.Total)
		}
		for _, m := range page.Members {
			if m.Email != want[m.User.ID] {
				t.Errorf("page 2: %q has email %q", m.User.Name, m.Email)
			}
		}
		raw, err := json.Marshal(results["Members"])
		if err != nil || !strings.Contains(string(raw), `"email":"carol@example.com"`) {
			t.Fatalf("JSON lacks the address: %s %v", raw, err)
		}
	})
}

// TestOrg_MemberEmailsOffByDefault: without MemberEmails no result carries
// an address, and the JSON has no email key.
func TestOrg_MemberEmailsOffByDefault(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w, _ := memberEmailsWorld(t, e)
		owner := request(w.a, w.owner.Token)
		results := map[string][]organization.MemberView{
			"ListMembers": must[organization.MembersResult](t)(w.org.ListMembers(owner, organization.OrgRequest{OrgID: w.o.ID})).Members,
			"Members":     must[[]organization.MemberView](t)(w.org.Members(owner, w.o.ID)),
			"GetFull":     must[organization.FullOrg](t)(w.org.GetFull(owner, organization.GetRequest{OrgID: w.o.ID})).Members,
			"MembersFor":  must[organization.MembersResult](t)(w.org.MembersFor(context.Background(), organization.OrgRequest{OrgID: w.o.ID})).Members,
		}
		for name, members := range results {
			if len(members) != 5 {
				t.Fatalf("%s: %d members", name, len(members))
			}
			for _, m := range members {
				if m.Email != "" {
					t.Errorf("%s: %q has email %q without MemberEmails", name, m.User.Name, m.Email)
				}
			}
			raw, err := json.Marshal(members)
			if err != nil || strings.Contains(string(raw), `"email"`) {
				t.Fatalf("%s: JSON carries an email key: %s %v", name, raw, err)
			}
		}
	})
}
