package authbrick

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// eve is an address the signed-in user does not own: a forged field must
// never mail it.
const eve = "eve@example.com"

// carol signs up in the signed-out part.
const carol = "carol@example.com"

const noticeSlot = `data-slot="verify-email-notice"`

// signUpUnverified creates bob through SignUpForm (signed in, address not
// verified yet) and returns how many mails bob has so far.
func signUpUnverified(t *testing.T, s *site) int {
	t.Helper()
	if p := s.submit(defaultSignUp, "create", map[string]string{"name": "Bob", "identifier": bob, "password": alicePass}); p.status != http.StatusSeeOther {
		t.Fatalf("sign-up: %d\n%s", p.status, p.body)
	}
	if !s.signedIn() {
		t.Fatal("sign-up did not sign in")
	}
	return len(s.env.Mail.To(bob))
}

// A signed-in user whose address is unverified sees the notice on the
// account page beside "Not verified", and its button, posted without
// JavaScript, mails one new link to their own address. A forged address
// field, in the form post or the action's arguments, is ignored: the
// address comes from the session's account, so nobody else is mailed.
// Break-verified: reading the address from the form instead mails nobody
// (the core resolves only the caller's own addresses) and the
// "exactly one more mail to bob" check fails.
func TestVerifyEmailNotice_ResendsToTheOwnAddress(t *testing.T) {
	s := newSite(t)
	before := signUpUnverified(t, s)
	if before == 0 {
		t.Fatal("sign-up sent bob no verification mail")
	}
	acct := s.get(defaultAccount)
	if !strings.Contains(acct.body, noticeSlot) || !strings.Contains(acct.body, "Not verified") || !strings.Contains(acct.body, bob) {
		t.Fatalf("the account page lacks the notice or the unverified address:\n%s", acct.body)
	}
	p := s.post(defaultAccount, formFor(t, acct.body, "resend_verification"), map[string]string{"email": eve})
	if p.status != http.StatusSeeOther && p.status != http.StatusOK {
		t.Fatalf("resend: %d\n%s", p.status, p.body)
	}
	if got := len(s.env.Mail.To(bob)); got != before+1 {
		t.Fatalf("bob has %d mails after one resend, want %d", got, before+1)
	}
	if m, _ := s.env.Mail.Last(bob); !strings.Contains(m.Text, defaultVerifyEmail) {
		t.Errorf("the new mail is not a verification link: %q", m.Subject)
	}
	// The same through the runtime's action, with the address as an argument.
	if _, env := s.call(defaultAccount, "resend_verification", "resend_verification", map[string]any{"email": eve}); env == nil {
		t.Fatal("no action envelope")
	}
	if got := len(s.env.Mail.To(bob)); got != before+2 {
		t.Fatalf("bob has %d mails after two resends, want %d", got, before+2)
	}
	if n := len(s.env.Mail.To(eve)); n != 0 {
		t.Fatalf("a forged address got %d mails", n)
	}
	for _, m := range s.env.Mail.Sent() {
		if !strings.EqualFold(m.To, bob) {
			t.Fatalf("a mail went to %s", m.To)
		}
	}
}

// The resend shares the core's limit for email.resend: three an hour per
// address. The fourth, posted without JavaScript, is answered 429 with
// Retry-After and the friendly "try again later", and sends nothing.
// Break-verified: without the client's mapping the page shows the core's
// generic message and the "Try again later" check fails.
func TestVerifyEmailNotice_RateLimited(t *testing.T) {
	s := newSite(t)
	before := signUpUnverified(t, s)
	for i := range 3 {
		if p := s.submit(defaultAccount, "resend_verification", nil); p.status != http.StatusSeeOther && p.status != http.StatusOK {
			t.Fatalf("resend %d: %d\n%s", i+1, p.status, p.body)
		}
	}
	if got := len(s.env.Mail.To(bob)); got != before+3 {
		t.Fatalf("bob has %d mails after three resends, want %d", got, before+3)
	}
	last := s.submit(defaultAccount, "resend_verification", nil)
	if last.status != http.StatusTooManyRequests || last.header.Get("Retry-After") == "" || !strings.Contains(last.body, "Try again later") || !strings.Contains(last.body, `role="alert"`) {
		t.Fatalf("the fourth resend: %d, Retry-After %q\n%s", last.status, last.header.Get("Retry-After"), last.body)
	}
	if got := len(s.env.Mail.To(bob)); got != before+3 {
		t.Fatalf("the refused resend sent a mail: %d, want %d", got, before+3)
	}
}

// A verified account never sees the notice (the account page marks the
// address Verified), and a resend from a page opened while the address
// was still unverified sends nothing once it is verified. Signed out, the
// notice is absent and a resend from an old page sends nothing either.
func TestVerifyEmailNotice_VerifiedAndSignedOut(t *testing.T) {
	s := newSite(t)
	s.user(alice, alicePass)
	s.signIn(alice, alicePass)
	if p := s.get(defaultAccount); strings.Contains(p.body, noticeSlot) || !strings.Contains(p.body, "Verified") {
		t.Fatalf("a verified account shows the notice, or no Verified mark:\n%s", p.body)
	}
	if p := s.get(defaultVerifyEmail); strings.Contains(p.body, noticeSlot) {
		t.Fatalf("the token-less verify page shows the notice to a verified account:\n%s", p.body)
	}
	s.signOut()
	before := signUpUnverified(t, s)

	// Verified in another tab after the page was opened.
	stale := s.get(defaultAccount)
	tok := s.env.Mail.LastToken(bob)
	if p := s.submit(defaultVerifyEmail+"?token="+string(tok), "submit", nil); p.status != http.StatusSeeOther {
		t.Fatalf("verify: %d\n%s", p.status, p.body)
	}
	if p := s.get(defaultAccount); strings.Contains(p.body, noticeSlot) {
		t.Fatalf("the notice still shows after verifying:\n%s", p.body)
	}
	s.post(defaultAccount, formFor(t, stale.body, "resend_verification"), nil)
	if got := len(s.env.Mail.To(bob)); got != before {
		t.Fatalf("a resend for a verified address sent mail: %d, want %d", got, before)
	}

	// Signed out: no notice anywhere, and an old page's resend is refused.
	s.signOut()
	s.submit(defaultSignUp, "create", map[string]string{"name": "Carol", "identifier": carol, "password": alicePass})
	carolBefore := len(s.env.Mail.To(carol))
	open := s.get(defaultAccount)
	s.signOut()
	if p := s.get(defaultVerifyEmail); strings.Contains(p.body, noticeSlot) {
		t.Fatalf("a signed-out visitor sees the notice:\n%s", p.body)
	}
	// The old page's state belongs to the session that ended, so the post
	// does not even reach the action; either way nothing may be sent.
	if p := s.post(defaultAccount, formFor(t, open.body, "resend_verification"), nil); strings.Contains(p.body, "We sent a new link") {
		t.Fatalf("a signed-out resend was accepted: %d\n%s", p.status, p.body)
	}
	if got := len(s.env.Mail.To(carol)); got != carolBefore {
		t.Fatalf("a signed-out resend sent mail: %d, want %d", got, carolBefore)
	}
	// Reached with no session at all (a host calling the global from its
	// own action), it refuses, whatever address it is handed.
	r, _ := s.client.fnEmailResendVerification(context.Background(), nil, map[string]any{"email": carol})
	if res, _ := r.(map[string]any); res["ok"] != false {
		t.Fatalf("a resend with no session answered %v", r)
	}
	if got := len(s.env.Mail.To(carol)); got != carolBefore {
		t.Fatalf("a resend with no session sent mail: %d, want %d", got, carolBefore)
	}
}

// The verify page, opened signed in with no token or a token that no
// longer works, offers the notice under its message.
func TestVerifyEmailNotice_OnTheVerifyPage(t *testing.T) {
	s := newSite(t)
	before := signUpUnverified(t, s)
	if p := s.get(defaultVerifyEmail); !strings.Contains(p.body, noticeSlot) {
		t.Fatalf("the token-less verify page lacks the notice:\n%s", p.body)
	}
	bad := s.submit(defaultVerifyEmail+"?token=nope", "submit", nil)
	if bad.status != http.StatusUnprocessableEntity || !strings.Contains(bad.body, noticeSlot) {
		t.Fatalf("an expired token: %d, the notice missing:\n%s", bad.status, bad.body)
	}
	if p := s.submit(defaultVerifyEmail, "resend_verification", nil); p.status != http.StatusSeeOther && p.status != http.StatusOK {
		t.Fatalf("resend from the verify page: %d\n%s", p.status, p.body)
	}
	if got := len(s.env.Mail.To(bob)); got != before+1 {
		t.Fatalf("bob has %d mails, want %d", got, before+1)
	}
}
