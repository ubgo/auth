package authbrick

import (
	"net/http"
	"net/http/cookiejar"
	"regexp"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/invite"
)

// inviteSite is the test app with invite-only sign-up: any member may
// issue public codes.
func inviteSite(t *testing.T) *site {
	t.Helper()
	return newSiteWith(t, siteConfig{plugins: func(*authtest.Env, string, *http.Client) []auth.Plugin {
		return []auth.Plugin{invite.New(invite.Required(), invite.AnyMemberInvites(), invite.PublicOnly())}
	}})
}

var inviteCodeRe = regexp.MustCompile(`data-slot="invite-code-value">([^<]+)<`)

// TestInviteCodes_IssueAndSignUp: a member issues a one-use code, shown
// once and in no saved state; a sign-up without it or with a wrong one is
// refused with the plugin's message, the right one creates the account
// and uses the code up, and the code cannot be used twice.
func TestInviteCodes_IssueAndSignUp(t *testing.T) {
	s := inviteSite(t)
	s.user(alice, alicePass)
	s.signIn(alice, alicePass)

	p := s.in("/invite-codes", "invite-codes", "create", map[string]string{"uses": "1"})
	m := inviteCodeRe.FindStringSubmatch(p.body)
	if p.status != http.StatusOK || m == nil || !strings.Contains(p.body, `data-slot="invite-link"`) {
		t.Fatalf("no code on the page that made it: %d\n%s", p.status, p.body)
	}
	code := m[1]
	next := s.get("/invite-codes").body
	if strings.Contains(next, code) || !strings.Contains(next, "used 0 of 1") {
		t.Fatalf("the code is on the next load, or the list lacks it:\n%s", next)
	}
	if s.store.holds(code) {
		t.Fatal("the code is in saved component state")
	}

	s.b.Jar, _ = cookiejar.New(nil) // a visitor who is not signed in
	if body := s.get(defaultSignUp + "?invite=abc").body; !strings.Contains(body, `name="invite"`) || !strings.Contains(body, `value="abc"`) {
		t.Fatalf("the sign-up page lacks the invite field filled from the link:\n%s", body)
	}
	for _, bad := range []string{"", "not-a-code"} {
		p := s.submit(defaultSignUp, "create", map[string]string{"name": "Bob", "identifier": bob, "password": alicePass, "invite": bad})
		if p.status != http.StatusUnprocessableEntity || s.signedIn() {
			t.Fatalf("sign-up with invite %q: %d\n%s", bad, p.status, p.body)
		}
	}
	if p := s.submit(defaultSignUp, "create", map[string]string{"name": "Bob", "identifier": bob, "password": alicePass, "invite": code}); p.status != http.StatusSeeOther {
		t.Fatalf("sign-up with the code: %d\n%s", p.status, p.body)
	}
	s.b.Jar, _ = cookiejar.New(nil)
	if p := s.submit(defaultSignUp, "create", map[string]string{"name": "Carol", "identifier": "carol@example.com", "password": alicePass, "invite": code}); p.status != http.StatusUnprocessableEntity {
		t.Fatalf("a used-up code signed someone up: %d", p.status)
	}
	s.signIn(alice, alicePass)
	if body := s.get("/invite-codes").body; !strings.Contains(body, "used 1 of 1") {
		t.Fatalf("the code's use is not counted:\n%s", body)
	}
}

// Without the invite plugin the sign-up form has no invite field and
// InviteCodes renders nothing.
func TestInviteCodes_NoPlugin(t *testing.T) {
	s := newSite(t)
	if body := s.get(defaultSignUp).body; strings.Contains(body, `name="invite"`) {
		t.Fatalf("an invite field without the plugin:\n%s", body)
	}
	s.user(alice, alicePass)
	s.signIn(alice, alicePass)
	if body := s.get("/invite-codes").body; strings.Contains(body, `data-slot="invite-code"`) || strings.Contains(body, "ab-form") {
		t.Fatalf("InviteCodes rendered without the plugin:\n%s", body)
	}
}
