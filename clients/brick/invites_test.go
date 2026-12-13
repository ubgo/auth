package authbrick

import (
	"net/http"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/organization"
)

// OrganizationInvitations takes a list in one post without JavaScript: a
// list with a problem (not an address, already pending, over max) sends
// nobody and lists each under the field with what was typed kept; a clean
// list invites everyone; an address the plugin refuses (a member) stays in
// the box with the plugin's message while the others are sent.
func TestOrganizationInvitations_List(t *testing.T) {
	s := newSiteWith(t, siteConfig{plugins: func(*authtest.Env, string, *http.Client) []auth.Plugin {
		return []auth.Plugin{organization.New(organization.MemberEmails(), organization.RejectExistingMembers())}
	}})
	s.user(alice, alicePass)
	s.signIn(alice, alicePass)
	wantRedirect(t, "create", s.submit(defaultCreateOrg, "create", map[string]string{"name": "Acme", "slug": "acme"}), defaultOrganization)

	invite := func(list string) page {
		t.Helper()
		return s.in(defaultOrganization, "organization-invitations", "invite", map[string]string{"draft": list, "role": "member"})
	}
	pendingCount := func() int {
		t.Helper()
		return strings.Count(s.get(defaultOrganization).body, `data-slot="invitation"`)
	}

	p := invite("carol@example.com, nope; Carol@Example.com")
	wantRefused(t, p, "a list with a bad address")
	for _, want := range []string{"Nothing was sent. Fix the addresses below.", `data-slot="invite-problems"`, `<li data-state="invalid"><b>nope</b>: Not a valid email address</li>`, `aria-invalid="true"`, `value="carol@example.com, nope; Carol@Example.com"`} {
		if !strings.Contains(p.body, want) {
			t.Fatalf("the refused list lacks %q:\n%s", want, p.body)
		}
	}
	if n := pendingCount(); n != 0 {
		t.Fatalf("%d invitations sent from a list with a problem", n)
	}

	// Carol written twice is one address, not a problem.
	wantRedirect(t, "a clean list", invite("carol@example.com\ndave@example.com; Carol@example.com"), defaultOrganization)
	if n := pendingCount(); n != 2 {
		t.Fatalf("%d pending after inviting carol and dave, want 2", n)
	}

	p = invite("dave@example.com, erin@example.com")
	wantRefused(t, p, "an address already pending")
	if !strings.Contains(p.body, `<li data-state="duplicate"><b>dave@example.com</b>: Already invited or listed twice</li>`) || pendingCount() != 2 {
		t.Fatalf("a pending address was not flagged, or erin was sent:\n%s", p.body)
	}

	many := make([]string, 21)
	for i := range many {
		many[i] = "p" + string(rune('a'+i)) + "@example.com"
	}
	if p = invite(strings.Join(many, "\n")); !strings.Contains(p.body, `<li data-state="over"><b>pu@example.com</b>: Over the limit of 20 per invite</li>`) || pendingCount() != 2 {
		t.Fatalf("21 addresses with max 20:\n%s", p.body)
	}

	p = invite(alice + ", frank@example.com")
	wantRefused(t, p, "a member's address")
	if !strings.Contains(p.body, `<li data-state="refused"><b>`+alice+`</b>: `) || !strings.Contains(p.body, `name="draft" value="`+alice+`"`) || pendingCount() != 3 {
		t.Fatalf("the member was not refused with frank sent:\n%s", p.body)
	}
}
