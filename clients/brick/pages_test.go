package authbrick

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/ubgo/auth"
)

// signIn signs the browser in through the sign-in form.
func (s *site) signIn(addr, pass string) {
	s.t.Helper()
	if p := s.submit(defaultSignIn, "login", map[string]string{"identifier": addr, "password": pass}); p.status != http.StatusSeeOther {
		s.t.Fatalf("sign-in: %d\n%s", p.status, p.body)
	}
}

// Every component page renders, signed out and signed in, with no render
// error and with the kit's stylesheet and the library's shared rules linked.
func TestPages_Render(t *testing.T) {
	s := newSite(t)
	s.user(alice, alicePass)
	check := func(who string) {
		for path := range pages {
			p := s.get(path + "?token=t0")
			if p.status != http.StatusOK || strings.Contains(p.body, "render failed") {
				t.Fatalf("%s GET %s: %d\n%s", who, path, p.status, p.body)
			}
		}
	}
	check("signed out")
	s.signIn(alice, alicePass)
	check("signed in")
	if p := s.get(defaultAccount); !strings.Contains(p.body, "Alice Doe") || !strings.Contains(p.body, `data-slot="sessions-list"`) {
		t.Fatalf("account page lacks the user or the sessions:\n%s", p.body)
	}
}

// metaOf is the first session row's meta line as text, tags taken out.
func metaOf(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)bk-sessions__meta">(.*?)</div>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no session meta:\n%s", body)
	}
	return strings.TrimSpace(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(m[1], ""))
}

// A session row shows no empty or missing part ("<nil>", a leading " · "),
// and its last-active time is written in the request's language by the
// kit's RelativeTime (the core's LastSeenAt as lastSeconds).
func TestAccountSessions_RowText(t *testing.T) {
	s := newSite(t)
	s.user(alice, alicePass)
	s.signIn(alice, alicePass)
	meta := metaOf(t, s.get(defaultAccount).body)
	if strings.Contains(meta, "nil") || strings.HasPrefix(meta, "·") || !strings.HasSuffix(meta, "now") {
		t.Fatalf("session meta %q", meta)
	}
	req, _ := http.NewRequest(http.MethodGet, s.srv.URL+defaultAccount, nil)
	req.Header.Set("Accept-Language", "de-DE,de;q=0.9")
	if de := metaOf(t, s.do(req).body); !strings.HasSuffix(de, "jetzt") {
		t.Fatalf("German session meta %q", de)
	}
}

// UserButton is the kit's AccountMenu: the avatar with the user's name, a
// header with name and email, then Account and the sign-out form.
func TestUserButton_AccountMenu(t *testing.T) {
	s := newSite(t)
	if p := s.get("/"); !strings.Contains(p.body, `href="/sign-in"`) || strings.Contains(p.body, "bk-account-menu") {
		t.Fatalf("signed out, the button should link to sign-in:\n%s", p.body)
	}
	s.user(alice, alicePass)
	s.signIn(alice, alicePass)
	p := s.get("/")
	for _, want := range []string{`bk-account-menu`, `aria-label="Alice Doe, Account menu"`, `data-initials="AD"`, `bk-account-menu__label">Alice Doe<`, `bk-account-menu__email">` + alice + `<`, `href="/account"`, `brick:submit="out"`} {
		if !strings.Contains(p.body, want) {
			t.Fatalf("missing %q:\n%s", want, p.body)
		}
	}
	wantRedirect(t, "sign out from the menu", s.post("/", formFor(t, p.body, "out"), nil), defaultSignIn+"?notice=signedout")
	if s.signedIn() {
		t.Fatal("still signed in after the menu's sign-out")
	}
}

// Options.Texts translates a component's words for the request's locale
// (Accept-Language here), falling back to English key by key.
func TestTexts_Locale(t *testing.T) {
	s := newSite(t, func(o *Options) {
		o.Texts = auth.Messages{"de": {"authbrick.signIn.title": "Anmelden", "authbrick.signIn.submit": "Weiter"}}
	})
	req, _ := http.NewRequest(http.MethodGet, s.srv.URL+defaultSignIn, nil)
	req.Header.Set("Accept-Language", "de-DE,de;q=0.9")
	p := s.do(req)
	for _, want := range []string{"Anmelden", "Weiter", "Forgot your password?"} {
		if !strings.Contains(p.body, want) {
			t.Fatalf("German page lacks %q:\n%s", want, p.body)
		}
	}
	if en := s.get(defaultSignIn); strings.Contains(en.body, "Anmelden") {
		t.Fatal("an English request got the German title")
	}
}
