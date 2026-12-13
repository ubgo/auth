package authbrick

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/access"
	"github.com/ubgo/auth/plugin/organization"
)

// rolesPage offers an app-added role (viewer) beside member when inviting.
const rolesPage = "/org-roles"

func init() {
	pages[rolesPage] = "<!doctype html><html><body><OrganizationMembers /><OrganizationInvitations :roles=\"list `member` `viewer`\" />{{ assets }}</body></html>"
}

// viewerSite is the organization site with one role the app added
// (organization.WithRoles), the way an app adds "viewer" beside owner,
// admin and member.
func viewerSite(t *testing.T, opts ...func(*Options)) *site {
	t.Helper()
	return newSiteWith(t, siteConfig{plugins: func(*authtest.Env, string, *http.Client) []auth.Plugin {
		viewer := organization.DefaultAccessControl.MustRole(access.Permissions{})
		return []auth.Plugin{organization.New(organization.MemberEmails(), organization.WithRoles(map[organization.Role]access.Role{"viewer": viewer}))}
	}}, opts...)
}

// The members and invitations sections are the kit's forms mode laid out
// like the showcase's team page: a role saves on change (its Change button
// only in a brick:no-js part), Remove sits in the row's "⋯" menu and asks
// in a confirm dialog with JavaScript (the askRemove strip without), the
// invite is one row, and each pending invitation has Resend and Cancel in
// its menu. A role the app added and labelled nowhere reads "Viewer", never
// the raw id, in every place a role shows.
func TestOrganization_MembersFormsAndRoleLabels(t *testing.T) {
	t.Parallel()
	s := viewerSite(t)
	alice, alicePass := "alice@example.com", "alice-pass-1234"
	bob, bobPass := "bob@example.com", "bob-pass-12345"
	s.person("Alice Doe", alice, alicePass)
	bobID := s.person("Bob Ray", bob, bobPass).ID
	s.signIn(alice, alicePass)
	wantRedirect(t, "create", s.submit(defaultCreateOrg, "create", map[string]string{"name": "Acme", "slug": "acme"}), defaultOrganization)

	body := s.get(rolesPage).body
	invite := body[strings.Index(body, `data-slot="organization-invitations"`):]
	for _, want := range []string{`bk-invite--inline`, `<option value="viewer"`, `>Viewer</option>`, `type="text" inputmode="email" name="draft"`} {
		if !strings.Contains(invite, want) {
			t.Fatalf("the invite row misses %q:\n%s", want, invite)
		}
	}
	if strings.Contains(invite, "<textarea") {
		t.Fatalf("the invite is still a textarea:\n%s", invite)
	}
	wantRedirect(t, "invite", s.in(rolesPage, "organization-invitations", "invite", map[string]string{"draft": bob, "role": "viewer"}), rolesPage)
	body = s.get(rolesPage).body
	pending := regexp.MustCompile(`(?s)data-slot="invitation".*?</li>`).FindString(body)
	for _, want := range []string{bob, `>Viewer</span>`, `bk-dropdown`, `brick:submit="resend"`, `brick:submit="cancel"`, `role="menuitem"`, `aria-label="Actions for ` + bob + `"`} {
		if !strings.Contains(pending, want) {
			t.Fatalf("the pending invitation misses %q:\n%s", want, pending)
		}
	}
	s.signOut()

	s.signIn(bob, bobPass)
	body = s.get(defaultInvitations).body
	if !strings.Contains(body, "as Viewer") || strings.Contains(body, "as viewer") {
		t.Fatalf("the invitations page should say the role as Viewer:\n%s", body)
	}
	inv := inviteRowRe.FindStringSubmatch(body)
	wantRedirect(t, "accept", s.in(defaultInvitations, "user-invitations", "accept", map[string]string{"id": inv[1]}), defaultOrganization)
	s.signOut()

	s.signIn(alice, alicePass)
	s.open("Acme")
	body = s.get(defaultOrganization).body
	row := memberRowRe(bobID).FindString(body)
	if !strings.Contains(row, `<option value="viewer" selected>Viewer</option>`) {
		t.Fatalf("bob's role should read Viewer:\n%s", row)
	}
	if !strings.Contains(row, `data-members-role`) || !regexp.MustCompile(`<span brick:no-js>\s*<button[^>]*type="submit"[^>]*>\s*Change`).MatchString(row) {
		t.Fatalf("the role should save on change, its Change button only without JavaScript:\n%s", row)
	}
	open := regexp.MustCompile(`<span[^>]*brick:needs-js>\s*<button[^>]*role="menuitem"[^>]*data-bk-open="([^"]+)"`).FindStringSubmatch(row)
	if open == nil || !strings.Contains(row, `brick:submit="ask"`) {
		t.Fatalf("Remove should be in the row menu, a dialog with JavaScript and the ask strip without:\n%s", row)
	}
	dialog := regexp.MustCompile(`(?s)<dialog id="` + regexp.QuoteMeta(open[1]) + `".*?</dialog>`).FindString(body)
	if !strings.Contains(dialog, "Remove Bob Ray from this organization?") || !strings.Contains(dialog, `form="`+open[1]+`-form"`) {
		t.Fatalf("the confirm dialog should ask about bob and submit his remove form:\n%s", dialog)
	}
	if regexp.MustCompile(`>\s*viewer\s*<`).MatchString(body) {
		t.Fatalf("a raw role id is shown:\n%s", body)
	}
}

// A role's label: the app's own text for authbrick.roles.<id> wins (any id,
// in the request's locale), then a built-in role's English, then the id
// capitalised with _ and - read as spaces.
func TestRoleLabel(t *testing.T) {
	t.Parallel()
	s := newSite(t, func(o *Options) {
		o.Texts = anyLocale{"authbrick.roles.viewer": "Read only", "authbrick.roles.admin": "Administrator"}
	})
	ctx := context.Background()
	for id, want := range map[string]string{"viewer": "Read only", "admin": "Administrator", "member": "Member", "billing_admin": "Billing admin", "auditor": "Auditor", "": ""} {
		if got := s.client.roleLabel(ctx, id); got != want {
			t.Errorf("roleLabel(%q) = %q, want %q", id, got, want)
		}
	}
	plain := newSite(t)
	if got := plain.client.roleLabel(ctx, "viewer"); got != "Viewer" {
		t.Errorf("without texts, viewer = %q, want Viewer", got)
	}
}

// anyLocale is a catalogue that answers in every locale.
type anyLocale map[string]string

func (m anyLocale) Message(_, code string) (string, bool) { s, ok := m[code]; return s, ok }

// Pages that draw their own PageHeader turn the component's off.
const (
	accountPlain      = "/account-plain"
	createOrgPlain    = "/create-org-plain"
	invitationsPlain  = "/invitations-plain"
	organizationPlain = "/organization-plain"
)

func init() {
	pages[accountPlain] = `<!doctype html><html><body><AccountSettings :heading="false" />{{ assets }}</body></html>`
	pages[createOrgPlain] = `<!doctype html><html><body><CreateOrganizationForm :heading="false" />{{ assets }}</body></html>`
	pages[invitationsPlain] = `<!doctype html><html><body><UserInvitations :heading="false" />{{ assets }}</body></html>`
	pages[organizationPlain] = `<!doctype html><html><body><OrganizationSettings :heading="false" />{{ assets }}</body></html>`
}

// The account, organization and invitations pages start with the kit's
// PageHeader (title and a line under it), and heading=false leaves it to
// the page; the account forms put their action in the card's foot (not a
// full-width bar in the body); an empty list or "no organization yet" is
// the kit's EmptyState; CreateOrganizationForm drops its own title the
// same way.
func TestPages_HeadersCardsAndEmptyStates(t *testing.T) {
	t.Parallel()
	s := viewerSite(t)
	alice, alicePass := "alice@example.com", "alice-pass-1234"
	s.person("Alice Doe", alice, alicePass)
	s.signIn(alice, alicePass)
	header := regexp.MustCompile(`<h1[^>]*>([^<]+)</h1>`)

	account := s.get(defaultAccount).body
	if m := header.FindStringSubmatch(account); m == nil || m[1] != "Account" || !strings.Contains(account, "Your profile, how you sign in, and where you are signed in.") || !strings.Contains(account, "bk-page-header") {
		t.Fatalf("the account page should start with a PageHeader:\n%s", account)
	}
	for _, action := range []string{"Save", "Change password"} {
		if !regexp.MustCompile(`<div class="bk-setsec__foot">\s*<button[^>]*type="submit"[^>]*>\s*` + action + `\s*</button>`).MatchString(account) {
			t.Errorf("%q should be the card's foot action:\n%s", action, account)
		}
	}
	if strings.Contains(account, "bk-btn--block") {
		t.Errorf("an account action is a full-width bar:\n%s", account)
	}
	if plain := s.get(accountPlain).body; strings.Contains(plain, "<h1") || !strings.Contains(plain, `data-slot="account-profile"`) {
		t.Errorf("heading=false should drop only the header:\n%s", plain)
	}

	org := s.get(defaultOrganization).body
	if !strings.Contains(org, "bk-empty") || !strings.Contains(org, "You are not in an organization yet.") || !strings.Contains(org, `href="`+defaultCreateOrg+`"`) {
		t.Fatalf("no organization yet should be an EmptyState with the create link:\n%s", org)
	}
	if plain := s.get(organizationPlain).body; strings.Contains(plain, "<h1") || !strings.Contains(plain, "bk-empty") {
		t.Errorf("heading=false should drop only the header:\n%s", plain)
	}

	inv := s.get(defaultInvitations).body
	if m := header.FindStringSubmatch(inv); m == nil || m[1] != "Invitations" || !strings.Contains(inv, "bk-empty") || !strings.Contains(inv, "No invitations are waiting for you.") {
		t.Fatalf("the invitations page should be a PageHeader over an EmptyState:\n%s", inv)
	}
	if plain := s.get(invitationsPlain).body; strings.Contains(plain, "<h1") {
		t.Errorf("heading=false should drop the header:\n%s", plain)
	}

	create := s.get(defaultCreateOrg).body
	plain := s.get(createOrgPlain).body
	if !strings.Contains(create, "Create an organization") || strings.Contains(plain, "Create an organization") || !strings.Contains(plain, `name="slug"`) {
		t.Errorf("heading=false should drop the form's own title, keeping the form:\n%s", plain)
	}
}
