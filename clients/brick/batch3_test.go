package authbrick

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/apikey"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/password"
)

const bobPass = "Copper-Meadow-Thistle-73"

// dnsHasRecord stands in for DNS in the domain tests: true once the test
// has "published" the TXT record.
var dnsHasRecord atomic.Bool

// orgSite is the test site with the organization plugin (member addresses
// shown, verified domains through dnsHasRecord) and the apikey plugin.
func orgSite(t *testing.T) *site {
	t.Helper()
	dnsHasRecord.Store(false)
	verifier := organization.DomainVerifierFunc(func(context.Context, organization.DomainChallenge) (bool, error) { return dnsHasRecord.Load(), nil })
	return newSiteWith(t, siteConfig{plugins: func(*authtest.Env, string, *http.Client) []auth.Plugin {
		return []auth.Plugin{
			organization.New(organization.MemberEmails(), organization.Domains(organization.DomainsConfig{Verifier: verifier})),
			apikey.New(apikey.Scopes("read", "write")),
		}
	}})
}

// person creates a user named name with a verified address and a password.
func (s *site) person(name, addr, pass string) auth.User {
	s.t.Helper()
	u := s.env.CreateUser(name, authtest.Identity{Kind: email.KindEmail, Value: addr})
	pw, _ := auth.PluginOf[*password.Plugin](s.env.Auth)
	if err := pw.SetPassword(context.Background(), u.ID, password.Secret(pass)); err != nil {
		s.t.Fatal(err)
	}
	return u
}

// in submits the action form found inside the element marked
// data-slot=slot on path (the first such form there), without JavaScript.
func (s *site) in(path, slot, action string, fields map[string]string) page {
	s.t.Helper()
	p := s.get(path)
	i := strings.Index(p.body, `data-slot="`+slot+`"`)
	if i < 0 {
		s.t.Fatalf("no %s on %s:\n%s", slot, path, p.body)
	}
	return s.post(path, formFor(s.t, p.body[i:], action), fields)
}

func wantRefused(t *testing.T, p page, what string) {
	t.Helper()
	if p.status < 400 || !strings.Contains(p.body, `role="alert"`) {
		t.Fatalf("%s was not refused visibly: %d\n%s", what, p.status, p.body)
	}
}

// memberRowRe matches one member's row in the members table.
func memberRowRe(id string) *regexp.Regexp {
	return regexp.MustCompile(`(?s)<tr[^>]*data-member="` + regexp.QuoteMeta(id) + `".*?</tr>`)
}

var (
	inviteRowRe = regexp.MustCompile(`data-slot="(?:my-)?invitation"[^>]*>[\s\S]*?name="id" value="([^"]+)"`)
)

// TestOrganizations_CreateSwitchInviteAccept: alice creates two
// organizations (the second becomes active) and switches back with the
// switcher; she invites bob as an admin; bob accepts on the invitations
// page and lands on the organization page; alice makes him a member and
// removes him. Every step is a form post without JavaScript.
func TestOrganizations_CreateSwitchInviteAccept(t *testing.T) {
	s := orgSite(t)
	aliceID := s.user(alice, alicePass).ID
	bobID := s.person("Bob Ray", bob, bobPass).ID
	s.signIn(alice, alicePass)

	if body := s.get(defaultOrganization).body; !strings.Contains(body, `href="`+defaultCreateOrg+`"`) {
		t.Fatalf("no create link without an organization:\n%s", body)
	}
	wantRedirect(t, "step", s.submit(defaultCreateOrg, "create", map[string]string{"name": "Acme", "slug": "acme"}), defaultOrganization)
	wantRedirect(t, "step", s.submit(defaultCreateOrg, "create", map[string]string{"name": "Widgets", "slug": "widgets"}), defaultOrganization)
	// A slug in use is refused, and what was typed stays.
	if p := s.submit(defaultCreateOrg, "create", map[string]string{"name": "Acme again", "slug": "acme"}); p.status < 400 || !strings.Contains(p.body, `value="Acme again"`) {
		t.Fatalf("a taken slug: %d\n%s", p.status, p.body)
	}
	if body := s.get(defaultOrganization).body; !regexp.MustCompile(`<h1[^>]*>Widgets</h1>`).MatchString(body) {
		t.Fatalf("the new organization is not the active one:\n%s", body)
	}
	body := s.get(defaultOrganization).body
	acme := regexp.MustCompile(`name="id" value="([^"]+)"><button[^>]*><span[^>]*>Acme<`).FindStringSubmatch(body)
	if acme == nil {
		t.Fatalf("Acme is not in the switcher:\n%s", body)
	}
	s.in(defaultOrganization, "organization-switcher", "switch", map[string]string{"id": acme[1]})
	body = s.get(defaultOrganization).body
	if !regexp.MustCompile(`<h1[^>]*>Acme</h1>`).MatchString(body) || !strings.Contains(body, `bk-members__name">Alice Doe<span class="bk-members__you"`) {
		t.Fatalf("not switched to Acme, or alice is not listed:\n%s", body)
	}

	wantRedirect(t, "invite", s.in(defaultOrganization, "organization-invitations", "invite", map[string]string{"draft": bob, "role": "admin"}), defaultOrganization)
	if body := s.get(defaultOrganization).body; !strings.Contains(body, `data-slot="invitation"`) || !strings.Contains(body, bob) {
		t.Fatalf("no pending invitation for bob:\n%s", body)
	}
	s.signOut()

	s.signIn(bob, bobPass)
	body = s.get(defaultInvitations).body
	inv := inviteRowRe.FindStringSubmatch(body)
	if inv == nil || !strings.Contains(body, "Acme") {
		t.Fatalf("bob sees no invitation:\n%s", body)
	}
	wantRedirect(t, "step", s.in(defaultInvitations, "user-invitations", "accept", map[string]string{"id": inv[1]}), defaultOrganization)
	body = s.get(defaultOrganization).body
	if !regexp.MustCompile(`<h1[^>]*>Acme</h1>`).MatchString(body) || strings.Count(body, ` data-member="`) != 2 {
		t.Fatalf("bob is not in Acme:\n%s", body)
	}
	// bob is an admin, not an owner: he cannot change alice, the owner.
	if row := memberRowRe(aliceID).FindString(body); row == "" || strings.Contains(row, `brick:submit="change"`) || strings.Contains(row, `brick:submit="ask"`) {
		t.Fatalf("an admin is offered a role change or removal for the owner:\n%s", row)
	}
	// Forged: the change action posted with bob's instance (through his
	// own Leave form), which offers him no such change.
	forged := s.in(defaultOrganization, "organization-members", "ask", map[string]string{"brick:action": "change", "id": aliceID, "roleId": "member"})
	wantRefused(t, forged, "an admin demoting the owner")
	orgp, _ := auth.PluginOf[*organization.Plugin](s.env.Auth)
	if r, err := orgp.RoleOf(context.Background(), acme[1], aliceID); err != nil || r != organization.RoleOwner {
		t.Fatalf("alice's role after the forged change = %q, %v", r, err)
	}
	s.signOut()

	s.signIn(alice, alicePass)
	s.open("Acme")
	s.in(defaultOrganization, "organization-members", "change", map[string]string{"id": bobID, "roleId": "member"})
	if role, err := orgp.RoleOf(context.Background(), acme[1], bobID); err != nil || role != organization.RoleMember {
		t.Fatalf("bob's role = %q, %v", role, err)
	}
	// Remove asks first: the confirm strip names bob, and only its post
	// removes him.
	asked := s.after(s.in(defaultOrganization, "organization-members", "ask", map[string]string{"id": bobID}), defaultOrganization).body
	if !strings.Contains(asked, "Remove Bob Ray from this organization?") || !strings.Contains(asked, `data-member="`+bobID+`"`) {
		t.Fatalf("no confirm strip for bob, or he is already gone:\n%s", asked)
	}
	s.post(defaultOrganization, formFor(t, asked[strings.Index(asked, `data-slot="organization-members"`):], "remove"), nil)
	if body := s.get(defaultOrganization).body; strings.Contains(body, `data-member="`+bobID+`"`) {
		t.Fatalf("bob was not removed:\n%s", body)
	}
}

// TestOrganizationInvitations_CancelOnlyYourOwn: an invitation is
// cancelled from the list; an id from another organization is refused,
// and its invitation stays.
func TestOrganizationInvitations_CancelOnlyYourOwn(t *testing.T) {
	s := orgSite(t)
	s.user(alice, alicePass)
	s.person("Bob Ray", bob, bobPass)

	// bob's own organization, with an invitation of his.
	s.signIn(bob, bobPass)
	s.submit(defaultCreateOrg, "create", map[string]string{"name": "Bobco", "slug": "bobco"})
	s.in(defaultOrganization, "organization-invitations", "invite", map[string]string{"draft": "carol@example.com", "role": "member"})
	theirs := regexp.MustCompile(`data-slot="invitation"[^>]*>[\s\S]*?name="id" value="([^"]+)"`).FindStringSubmatch(s.get(defaultOrganization).body)
	if theirs == nil {
		t.Fatal("no invitation listed")
	}
	s.signOut()

	s.signIn(alice, alicePass)
	s.submit(defaultCreateOrg, "create", map[string]string{"name": "Acme", "slug": "acme"})
	s.in(defaultOrganization, "organization-invitations", "invite", map[string]string{"draft": "dave@example.com", "role": "member"})
	wantRefused(t, s.in(defaultOrganization, "organization-invitations", "cancel", map[string]string{"id": theirs[1]}), "cancelling another organization's invitation")
	s.in(defaultOrganization, "organization-invitations", "cancel", nil)
	if body := s.get(defaultOrganization).body; strings.Contains(body, "dave@example.com") {
		t.Fatalf("alice's invitation was not cancelled:\n%s", body)
	}
	org, _ := auth.PluginOf[*organization.Plugin](s.env.Auth)
	list, err := org.InvitationsFor(context.Background(), mustOrg(t, s, "bobco"))
	if err != nil || len(list) != 1 || list[0].Status != organization.StatusPending {
		t.Fatalf("bob's invitation changed: %+v %v", list, err)
	}
}

// open makes the organization named name the active one from the
// organization page, as a new session must.
func (s *site) open(name string) {
	s.t.Helper()
	body := s.get(defaultOrganization).body
	i := strings.Index(body, `data-slot="choose-organization"`)
	if i < 0 {
		s.t.Fatalf("no organizations to choose from:\n%s", body)
	}
	m := regexp.MustCompile(`<input type="hidden" name="id" value="([^"]+)">\s*<button[^>]*>\s*Open ` + regexp.QuoteMeta(name) + `\s*</button>`).FindStringSubmatch(body[i:])
	if m == nil {
		s.t.Fatalf("%s is not offered:\n%s", name, body[i:])
	}
	wantRedirect(s.t, "open "+name, s.in(defaultOrganization, "choose-organization", "choose", map[string]string{"id": m[1]}), defaultOrganization)
}

// mustOrg is the id of the organization with slug.
func mustOrg(t *testing.T, s *site, slug string) string {
	t.Helper()
	org, _ := auth.PluginOf[*organization.Plugin](s.env.Auth)
	res, err := org.ListAll(context.Background(), organization.AllOrgsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range res.Orgs {
		if o.Slug == slug {
			return o.ID
		}
	}
	t.Fatalf("no organization %q", slug)
	return ""
}

// TestOrganizationDomains_AddProveRemove: a domain is listed unverified
// with the TXT record that proves it; Verify without the record in DNS is
// refused, and with it marks the domain verified; then bob (at that domain) sees the organization on
// his invitations page and asks to join, and alice approves him.
func TestOrganizationDomains_AddProveRemove(t *testing.T) {
	s := orgSite(t)
	s.user(alice, alicePass)
	s.person("Bob Ray", bob, bobPass)
	s.signIn(alice, alicePass)
	s.submit(defaultCreateOrg, "create", map[string]string{"name": "Acme", "slug": "acme"})

	s.in(defaultOrganization, "organization-domains", "add_domain", map[string]string{"domain": "example.com", "enrollment": "automatic_suggestion", "role": "member"})
	body := s.get(defaultOrganization).body
	if !strings.Contains(body, "example.com") || !strings.Contains(body, `class="ab-record"`) {
		t.Fatalf("no unverified domain with its record:\n%s", body)
	}
	wantRefused(t, s.in(defaultOrganization, "organization-domains", "verify", nil), "verifying without the DNS record")

	dnsHasRecord.Store(true)
	s.in(defaultOrganization, "organization-domains", "verify", nil)
	if body := s.get(defaultOrganization).body; strings.Contains(body, `class="ab-record"`) {
		t.Fatalf("the domain is not verified:\n%s", body)
	}
	s.signOut()

	s.signIn(bob, bobPass)
	if body := s.get(defaultInvitations).body; !strings.Contains(body, `data-slot="domain-suggestion"`) {
		t.Fatalf("bob is not offered Acme:\n%s", body)
	}
	if p := s.in(defaultInvitations, "user-invitations", "join_org", nil); p.status != http.StatusSeeOther {
		t.Fatalf("join: %d\n%s", p.status, p.body)
	}
	if body := s.get(defaultInvitations).body; !strings.Contains(body, "Requested") {
		t.Fatalf("the request is not shown as made:\n%s", body)
	}
	s.signOut()

	s.signIn(alice, alicePass)
	s.open("Acme")
	if body := s.get(defaultOrganization).body; !strings.Contains(body, `data-slot="membership-request"`) || !strings.Contains(body, "Bob Ray") {
		t.Fatalf("no request from bob:\n%s", body)
	}
	wantRedirect(t, "approve", s.in(defaultOrganization, "membership-request", "decide", nil), defaultOrganization) // the first form: Approve
	if body := s.get(defaultOrganization).body; !strings.Contains(body, "Bob Ray") {
		t.Fatalf("bob did not join:\n%s", body)
	}
	s.in(defaultOrganization, "organization-domains", "remove", nil)
	if body := s.get(defaultOrganization).body; strings.Contains(body, `data-slot="domain"`) {
		t.Fatalf("the domain was not removed:\n%s", body)
	}
}

// TestAPIKeys_SecretShownOnce: a new key's secret is on the page that made
// it and works; it is in no saved state and not on the next load; revoking
// it stops it working.
func TestAPIKeys_SecretShownOnce(t *testing.T) {
	s := orgSite(t)
	s.user(alice, alicePass)
	s.signIn(alice, alicePass)

	p := s.in(defaultAccount, "api-keys", "create", map[string]string{"name": "Deploy"})
	m := regexp.MustCompile(`data-slot="new-api-key"[\s\S]*?(ubk_[A-Za-z0-9_-]+)`).FindStringSubmatch(p.body)
	if p.status != http.StatusOK || m == nil {
		t.Fatalf("no secret on the page that made the key: %d\n%s", p.status, p.body)
	}
	secret := m[1]
	ak, _ := auth.PluginOf[*apikey.Plugin](s.env.Auth)
	if v, err := ak.Verify(context.Background(), secret); err != nil || !v.Valid {
		t.Fatalf("the shown secret does not verify: %+v %v", v, err)
	}
	next := s.get(defaultAccount).body
	if strings.Contains(next, secret) {
		t.Fatal("the secret is on the next load")
	}
	// The list tells keys apart by their first characters, the prefix once.
	if h := regexp.MustCompile(`class="ab-hint">([^<]*)<`).FindStringSubmatch(next); h == nil || !strings.HasPrefix(secret, strings.TrimSuffix(h[1], "…")) {
		t.Fatalf("hint %q is not how the key starts", h)
	}
	if s.store.holds(secret) {
		t.Fatal("the secret is in saved component state")
	}
	if p := s.in(defaultAccount, "api-keys", "revoke", nil); p.status != http.StatusSeeOther && p.status != http.StatusOK {
		t.Fatalf("revoke: %d\n%s", p.status, p.body)
	}
	if v, err := ak.Verify(context.Background(), secret); err != nil || v.Valid {
		t.Fatalf("a revoked key still verifies:\n%s", s.get(defaultAccount).body)
	}
}
