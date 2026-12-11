package authbrick

import (
	"net/http"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/phone"
	"github.com/ubgo/auth/plugin/terms"
	"github.com/ubgo/auth/plugin/username"
)

const (
	pagePhone     = "/phone-sign-in"
	pageIdentity  = "/identity"
	pageTerms     = "/terms-accept"
	termsVersion  = "2026-12"
	aliceNumber   = "+15550142001"
	strangerPhone = "+15550142999"
)

func init() {
	pages[pagePhone] = "<!doctype html><html><body><PhoneSignIn />{{ assets }}</body></html>"
	pages[pageIdentity] = "<!doctype html><html><body><PhoneNumbers /><UsernameField />{{ assets }}</body></html>"
	pages[pageTerms] = "<!doctype html><html><body><TermsAccept href=\"/terms\" />{{ assets }}</body></html>"
}

// identitySite is the test site with phone sign-in by code, usernames and
// the terms plugin.
func identitySite(t *testing.T) *site {
	t.Helper()
	return newSiteWith(t, siteConfig{plugins: func(e *authtest.Env, _ string, _ *http.Client) []auth.Plugin {
		return []auth.Plugin{
			phone.New(phone.Login(), phone.SignInWithCode(), phone.Multiple(), phone.AddWithoutFreshSignIn(), phone.WithSMS(e.SMS)),
			username.New(username.Login()),
			terms.New(terms.Current(termsVersion)),
		}
	}})
}

// PhoneSignIn: a number gets a texted code, the code step shows (with no
// JavaScript), a wrong code is refused on the code step again, the right
// one signs in. The code never goes into component state.
func TestPhoneSignIn_CodeFlow(t *testing.T) {
	s := identitySite(t)
	p := s.submit(pagePhone, "send", map[string]string{"phone": aliceNumber})
	if p.status != http.StatusOK || !strings.Contains(p.body, `data-slot="phone-code-step"`) {
		t.Fatalf("no code step: %d\n%s", p.status, p.body)
	}
	code := s.env.SMS.LastCode(aliceNumber)
	if code == "" {
		t.Fatal("no code texted")
	}
	bad := s.post(pagePhone, formFor(t, p.body, "verify"), map[string]string{"code": "000000"})
	if bad.status != http.StatusUnprocessableEntity || !strings.Contains(bad.body, `data-slot="phone-code-step"`) {
		t.Fatalf("a wrong code: %d\n%s", bad.status, bad.body)
	}
	wantRedirect(t, "phone sign-in", s.post(pagePhone, formFor(t, bad.body, "verify"), map[string]string{"code": code}), "/")
	if !s.signedIn() || s.store.holds(code) {
		t.Fatalf("signed in %v, code in state %v", s.signedIn(), s.store.holds(code))
	}
}

// after follows a no-JavaScript post's 303 back to the page.
func (s *site) after(p page, path string) page {
	s.t.Helper()
	if p.status == http.StatusSeeOther {
		return s.get(path)
	}
	return p
}

// PhoneNumbers adds a number, verifies it with the texted code and
// removes it; UsernameField sets a username, which then signs in with the
// password; a taken username is refused.
func TestPhoneNumbersAndUsername(t *testing.T) {
	s := identitySite(t)
	s.user(alice, alicePass)
	s.signIn(alice, alicePass)
	if p := s.after(s.in(pageIdentity, "phone-numbers", "add_number", map[string]string{"phone": aliceNumber}), pageIdentity); p.status >= 400 || !strings.Contains(p.body, `data-phone="`+strings.ReplaceAll(aliceNumber, "+", "&#43;")+`"`) {
		t.Fatalf("add: %d\n%s", p.status, p.body)
	}
	code := s.env.SMS.LastCode(aliceNumber)
	if p := s.after(s.in(pageIdentity, "phone-number", "verify", map[string]string{"phone": aliceNumber, "code": code}), pageIdentity); p.status >= 400 || !strings.Contains(p.body, "Verified") {
		t.Fatalf("verify: %d\n%s", p.status, p.body)
	}
	if p := s.after(s.in(pageIdentity, "phone-number", "remove", map[string]string{"phone": aliceNumber}), pageIdentity); p.status >= 400 || strings.Contains(p.body, `data-phone="`+strings.ReplaceAll(aliceNumber, "+", "&#43;")+`"`) {
		t.Fatalf("remove: %d\n%s", p.status, p.body)
	}

	if p := s.in(pageIdentity, "username", "save", map[string]string{"username": "alice_doe"}); p.status >= 400 || !strings.Contains(p.body, "Username saved.") {
		t.Fatalf("username: %d\n%s", p.status, p.body)
	}
	s.signOut()
	s.signIn("alice_doe", alicePass)
	s.signOut()
	s.person("Bob Stone", "bob@example.com", bobPass)
	s.signIn("bob@example.com", bobPass)
	wantRefused(t, s.in(pageIdentity, "username", "save", map[string]string{"username": "alice_doe"}), "a taken username")
}

// TermsAccept shows to a user who has not accepted the current version,
// refuses an unticked box and a stale version (a page left open over a
// change), and after acceptance goes on and shows nothing.
func TestTermsAccept(t *testing.T) {
	s := identitySite(t)
	s.user(alice, alicePass)
	if p := s.get(pageTerms); strings.Contains(p.body, `brick:submit="accept"`) {
		t.Fatalf("signed out sees the terms form:\n%s", p.body)
	}
	s.signIn(alice, alicePass)
	if p := s.get(pageTerms); !strings.Contains(p.body, termsVersion) || !strings.Contains(p.body, `href="/terms"`) {
		t.Fatalf("no terms form:\n%s", p.body)
	}
	wantRefused(t, s.submit(pageTerms, "accept", map[string]string{"version": termsVersion}), "an unticked box")
	wantRefused(t, s.submit(pageTerms, "accept", map[string]string{"version": "2025-01", "agree": "on"}), "a stale version")
	wantRedirect(t, "accept", s.submit(pageTerms, "accept", map[string]string{"version": termsVersion, "agree": "on"}), "/")
	if p := s.get(pageTerms); strings.Contains(p.body, `brick:submit="accept"`) {
		t.Fatalf("still asks after acceptance:\n%s", p.body)
	}
}
