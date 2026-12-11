package authbrick

import (
	"net/http"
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

// A session row shows no empty or missing part ("<nil>", a leading " · ").
func TestAccountSessions_RowText(t *testing.T) {
	s := newSite(t)
	s.user(alice, alicePass)
	s.signIn(alice, alicePass)
	p := s.get(defaultAccount)
	i := strings.Index(p.body, `bk-sessions__meta">`)
	if i < 0 {
		t.Fatalf("no session meta:\n%s", p.body)
	}
	meta := p.body[i+len(`bk-sessions__meta">`):]
	meta = meta[:strings.Index(meta, "<")]
	if strings.Contains(meta, "nil") || strings.HasPrefix(strings.TrimSpace(meta), "·") || !strings.Contains(meta, "just now") {
		t.Fatalf("session meta %q", meta)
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
