package authbrick

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/apikey"
)

// Through brick's site layer (ApplySite, folder URLs, TrailingSlash): the
// paths end in a slash so no link costs a 301, a sign-in lands with the
// session, a rate-limited sign-in answers 429 with Retry-After, and a new
// API key's secret is shown on the page that made it (OnFormPost).
func TestSiteLayer(t *testing.T) {
	s := newSiteWith(t, siteConfig{siteLayer: true, plugins: func(*authtest.Env, string, *http.Client) []auth.Plugin {
		return []auth.Plugin{apikey.New(apikey.Scopes("read"))}
	}}, func(o *Options) { o.TrailingSlash = true })
	if p := s.client.Paths(); p.SignIn != "/sign-in/" || p.Account != "/account/" || p.AdminUser != "/admin/user/" {
		t.Fatalf("paths: %+v", p)
	}
	signIn := s.client.Paths().SignIn
	if body := s.get(s.client.Paths().SignUp).body; !strings.Contains(body, `href="/sign-in/"`) {
		t.Fatalf("the sign-up page does not link the slashed sign-in:\n%s", body)
	}
	s.user(alice, alicePass)
	if p := s.submit(signIn, "login", map[string]string{"identifier": alice, "password": alicePass}); p.status != http.StatusSeeOther || !s.signedIn() {
		t.Fatalf("sign-in through the site: %d\n%s", p.status, p.body)
	}
	if body := s.get("/account/").body; !strings.Contains(body, alice) {
		t.Fatalf("the account page does not show the signed-in user:\n%s", body)
	}
	p := s.in("/account/", "api-keys", "create", map[string]string{"name": "Deploy"})
	if p.status != http.StatusOK || !regexp.MustCompile(`data-slot="new-api-key"[\s\S]*?ubk_`).MatchString(p.body) {
		t.Fatalf("no secret on the site page that made the key: %d\n%s", p.status, p.body)
	}
	s.signOut()
	var last page
	for range 6 {
		last = s.submit(signIn, "login", map[string]string{"identifier": alice, "password": "Wrong-Password-123"})
	}
	if last.status != http.StatusTooManyRequests || last.header.Get("Retry-After") == "" || !strings.Contains(last.body, `role="alert"`) {
		t.Fatalf("the sixth wrong password through the site: %d, Retry-After %q\n%s", last.status, last.header.Get("Retry-After"), last.body)
	}
}

// Without TrailingSlash the defaults stay as they were; a path the app
// sets is kept as written either way.
func TestTrailingSlash_Defaults(t *testing.T) {
	if p := withDefaults(Paths{}, false); p.SignIn != "/sign-in" || p.Invitations != "/invitations" {
		t.Fatalf("defaults changed: %+v", p)
	}
	if p := withDefaults(Paths{SignIn: "/login"}, true); p.SignIn != "/login" || p.SignUp != "/sign-up/" {
		t.Fatalf("a set path was changed, or a default lacks its slash: %+v", p)
	}
}

// OrganizationNoun puts the app's word in every organization text, with
// its article and plural, keeps the user's company in the SSO text, and a
// translation still wins.
func TestOrganizationNoun(t *testing.T) {
	en := englishFor(Noun{One: "workspace"})
	for k, want := range map[string]string{
		"authbrick.createOrg.title":           "Create a workspace",
		"authbrick.orgSwitcher.settings":      "Workspace settings",
		"authbrick.organization.none":         "You are not in a workspace yet.",
		"authbrick.myInvitations.description": "Workspaces that invited you.",
		"authbrick.sso.description":           "Use your organization's single sign-on.",
	} {
		if en[k] != want {
			t.Errorf("%s = %q, want %q", k, en[k], want)
		}
	}
	for k, v := range en {
		if !nounExempt[k] && strings.Contains(strings.ToLower(v), "organi") {
			t.Errorf("%s still says %q", k, v)
		}
	}
	if got := englishFor(Noun{One: "org"})["authbrick.createOrg.title"]; got != "Create an org" {
		t.Errorf("article: %q", got)
	}
	if got := englishFor(Noun{})["authbrick.createOrg.title"]; got != "Create an organization" {
		t.Errorf("the zero Noun changed the text: %q", got)
	}
	s := newSite(t, func(o *Options) { o.OrganizationNoun = Noun{One: "team"} })
	if got := s.client.text(t.Context(), "authbrick.orgSwitcher.create"); got != "Create team" {
		t.Errorf("client text: %q", got)
	}
}
