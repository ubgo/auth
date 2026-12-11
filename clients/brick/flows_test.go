package authbrick

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth/authtest"
	kitauth "github.com/ubgo/brick/kit/auth"
)

const bob = "bob@example.com"

// wantRedirect fails unless p is a 303 to want.
func wantRedirect(t *testing.T, what string, p page, want string) {
	t.Helper()
	if p.status != http.StatusSeeOther || p.header.Get("Location") != want {
		t.Fatalf("%s: status %d, Location %q, want 303 to %q\n%s", what, p.status, p.header.Get("Location"), want, p.body)
	}
}

// SignUpForm creates the account through the password plugin and, the
// address needing no verification here, signs in; the password never comes
// back in a failed re-render.
func TestSignUpForm(t *testing.T) {
	s := newSite(t)
	weak := s.submit(defaultSignUp, "create", map[string]string{"name": "Bob", "identifier": bob, "password": "short"})
	if weak.status != http.StatusUnprocessableEntity || !strings.Contains(weak.body, `role="alert"`) {
		t.Fatalf("weak password: %d\n%s", weak.status, weak.body)
	}
	if strings.Contains(weak.body, `value="short"`) {
		t.Fatal("the password came back in the page")
	}
	p := s.submit(defaultSignUp, "create", map[string]string{"name": "Bob", "identifier": bob, "password": alicePass})
	if p.status != http.StatusSeeOther {
		t.Fatalf("sign-up: %d\n%s", p.status, p.body)
	}
	if loc := p.header.Get("Location"); loc != "/" && loc != defaultSignIn+"?notice=check" {
		t.Fatalf("sign-up landed on %q", loc)
	}
}

// Forgot, then the mailed token opens ResetPasswordForm, whose POST sets the
// new password and lands on sign-in with the notice; the old password stops
// working and the token cannot be spent twice.
func TestForgotAndReset(t *testing.T) {
	s := newSite(t)
	s.user(alice, alicePass)
	wantRedirect(t, "forgot", s.submit(defaultForgot, "submit", map[string]string{"identifier": alice}), defaultSignIn+"?notice=check")
	if p := s.get(defaultSignIn + "?notice=check"); !strings.Contains(p.body, "inbox") {
		t.Fatalf("no check-your-inbox notice:\n%s", p.body)
	}
	// An unknown address gets the same answer (no account enumeration).
	wantRedirect(t, "forgot unknown", s.submit(defaultForgot, "submit", map[string]string{"identifier": "nobody@example.com"}), defaultSignIn+"?notice=check")

	tok := string(s.env.Mail.LastToken(alice))
	page := defaultReset + "?token=" + tok
	if p := s.get(page); !strings.Contains(p.body, `name="token"`) {
		t.Fatalf("reset page lacks the token field:\n%s", p.body)
	}
	const fresh = "Copper-Meadow-Signal-71"
	wantRedirect(t, "reset", s.submit(page, "submit", map[string]string{"password": fresh}), defaultSignIn+"?notice=reset")
	if again := s.submit(page, "submit", map[string]string{"password": "Another-Fresh-Pass-99"}); again.status != http.StatusUnprocessableEntity {
		t.Fatalf("a spent token worked again: %d", again.status)
	}
	if p := s.submit(defaultSignIn, "login", map[string]string{"identifier": alice, "password": alicePass}); p.status != http.StatusUnprocessableEntity {
		t.Fatalf("the old password still works: %d", p.status)
	}
	s.signIn(alice, fresh)
	// A reset page with no token offers a new link instead of a form.
	if p := s.get(defaultReset); strings.Contains(p.body, `brick:submit="submit"`) || !strings.Contains(p.body, `href="/forgot-password"`) {
		t.Fatalf("token-less reset page:\n%s", p.body)
	}
}

// MagicLinkForm mails a link; opening it does not sign in (mail scanners
// open links), the button on MagicLinkCallback does.
func TestMagicLink(t *testing.T) {
	s := newSite(t)
	s.user(alice, alicePass)
	wantRedirect(t, "send", s.submit(defaultMagicSend, "submit", map[string]string{"identifier": alice}), defaultSignIn+"?notice=check")
	page := defaultMagicLink + "?token=" + string(s.env.Mail.LastToken(alice))
	if s.get(page); s.signedIn() {
		t.Fatal("opening the link signed in")
	}
	wantRedirect(t, "callback", s.submit(page, "submit", nil), "/")
	if !s.signedIn() {
		t.Fatal("not signed in after the callback")
	}
}

// VerifyEmail spends the mailed token only on its POST.
func TestVerifyEmail(t *testing.T) {
	s := newSite(t)
	if p := s.submit(defaultSignUp, "create", map[string]string{"identifier": bob, "password": alicePass}); p.status != http.StatusSeeOther {
		t.Fatalf("sign-up: %d", p.status)
	}
	tok := s.env.Mail.LastToken(bob)
	page := defaultVerifyEmail + "?token=" + string(tok)
	p := s.submit(page, "submit", nil)
	if p.status != http.StatusSeeOther || !strings.Contains(p.header.Get("Location"), "notice=verified") {
		t.Fatalf("verify: %d %q\n%s", p.status, p.header.Get("Location"), p.body)
	}
	if bad := s.submit(defaultVerifyEmail+"?token=nope", "submit", nil); bad.status != http.StatusUnprocessableEntity {
		t.Fatalf("a bad token: %d", bad.status)
	}
}

var secretRe = regexp.MustCompile(`id="ab-2fa-key"[^>]*value="([A-Z2-7]+)"|value="([A-Z2-7]+)"[^>]*id="ab-2fa-key"`)

// TwoFactorSetup: the secret and the QR come only in the answer to start,
// confirm shows the recovery codes once, a reload shows neither; the next
// sign-in stops at TwoFactorChallenge until a code is given.
func TestTwoFactor(t *testing.T) {
	s := newSite(t)
	s.user(alice, alicePass)
	s.signIn(alice, alicePass)

	started := s.submit(defaultAccount, "start", nil)
	if started.status != http.StatusOK || !strings.Contains(started.body, `data-slot="qr-code"`) && !strings.Contains(started.body, "<svg") {
		t.Fatalf("start: %d\n%s", started.status, started.body)
	}
	m := secretRe.FindStringSubmatch(started.body)
	if m == nil {
		t.Fatalf("no setup key shown:\n%s", started.body)
	}
	secret := m[1] + m[2]
	if reload := s.get(defaultAccount); strings.Contains(reload.body, secret) {
		t.Fatal("the setup key is still on the page after a reload")
	}
	// The reload offers to start over, which issues a new secret.
	restarted := s.submit(defaultAccount, "start", nil)
	m = secretRe.FindStringSubmatch(restarted.body)
	if m == nil {
		t.Fatalf("no setup key after starting over:\n%s", restarted.body)
	}
	// A wrong code is refused, and the page says the key is gone and offers
	// to start again rather than keeping the secret in state.
	bad := s.post(defaultAccount, formFor(t, restarted.body, "confirm"), map[string]string{"code": "000000"})
	if bad.status != http.StatusUnprocessableEntity || strings.Contains(bad.body, m[1]+m[2]) {
		t.Fatalf("a wrong code: %d", bad.status)
	}
	restarted = s.post(defaultAccount, formFor(t, bad.body, "restart"), nil)
	m = secretRe.FindStringSubmatch(restarted.body)
	if m == nil {
		t.Fatalf("no setup key after restart:\n%s", restarted.body)
	}
	secret = m[1] + m[2]
	done := s.post(defaultAccount, formFor(t, restarted.body, "confirm"), map[string]string{"code": kitauth.TotpCode(secret, time.Now())})
	if done.status != http.StatusOK || !strings.Contains(done.body, `data-slot="backup-codes"`) {
		t.Fatalf("confirm: %d\n%s", done.status, done.body)
	}
	if reload := s.get(defaultAccount); strings.Contains(reload.body, `data-slot="backup-codes"`) {
		t.Fatal("the recovery codes are still on the page after a reload")
	}
	// Neither the secret nor a recovery code ever went into component state,
	// nor did a submitted password.
	code := regexp.MustCompile(`<span class="bk-backup__n">1</span><span>([^<]+)</span>`).FindStringSubmatch(done.body)
	if s.store.holds(secret) || code != nil && s.store.holds(code[1]) {
		t.Fatal("a one-time secret was saved in component state")
	}
	if s.store.holds(alicePass) {
		t.Fatal("a password was saved in component state")
	}
	if code == nil {
		t.Fatalf("no recovery code found on the page:\n%s", done.body)
	}

	// Sign out, then in again: the password step lands on the challenge.
	wantRedirect(t, "sign out", s.submit("/", "out", nil), defaultSignIn+"?notice=signedout")
	p := s.submit(defaultSignIn, "login", map[string]string{"identifier": alice, "password": alicePass})
	wantRedirect(t, "password step", p, defaultTwoFactor)
	if s.signedIn() {
		t.Fatal("signed in before the second step")
	}
	if bad := s.submit(defaultTwoFactor, "submit", map[string]string{"code": "000000"}); bad.status != http.StatusUnprocessableEntity {
		t.Fatalf("a wrong code passed: %d", bad.status)
	}
	wantRedirect(t, "second step", s.submit(defaultTwoFactor, "submit", map[string]string{"code": kitauth.TotpCode(secret, time.Now().Add(30*time.Second))}), "/")
	if !s.signedIn() {
		t.Fatal("not signed in after the second step")
	}
}

// AccountSettings: the profile name saves, the password changes with the
// current one only, and "sign out everywhere" ends the session.
func TestAccountSettings(t *testing.T) {
	s := newSite(t)
	s.user(alice, alicePass)
	s.signIn(alice, alicePass)

	if p := s.submit(defaultAccount, "save", map[string]string{"name": "Alice Example"}); p.status != http.StatusSeeOther {
		t.Fatalf("save: %d\n%s", p.status, p.body)
	}
	if p := s.get(defaultAccount); !strings.Contains(p.body, `value="Alice Example"`) {
		t.Fatalf("name not saved:\n%s", p.body)
	}
	const fresh = "Copper-Meadow-Signal-71"
	if p := s.submit(defaultAccount, "change", map[string]string{"current": "Wrong-Password-123", "new": fresh}); p.status != http.StatusUnprocessableEntity || strings.Contains(p.body, fresh) {
		t.Fatalf("change with a wrong current password: %d", p.status)
	}
	if p := s.submit(defaultAccount, "change", map[string]string{"current": alicePass, "new": fresh}); p.status != http.StatusSeeOther {
		t.Fatalf("change: %d\n%s", p.status, p.body)
	}
	if !s.signedIn() {
		t.Fatal("changing the password signed this session out")
	}
	wantRedirect(t, "everywhere", s.submit(defaultAccount, "everywhere", nil), defaultSignIn+"?notice=signedout")
	if s.signedIn() {
		t.Fatal("still signed in after sign out everywhere")
	}
}

// alive reports whether the session still opens /auth/session.
func (s *site) alive(ses *authtest.Session) bool {
	s.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, s.srv.URL+"/auth/session", nil)
	ses.Apply(req)
	res, err := s.srv.Client().Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode == http.StatusOK
}

// AccountSessions lists this device and another; revoke ends the other.
// The id comes from the page, which a caller can change: revoking another
// user's session must fail and leave it alive.
func TestAccountSessions_Revoke(t *testing.T) {
	s := newSite(t)
	u := s.user(alice, alicePass)
	other := s.env.SignIn(u.ID)
	stranger := s.env.SignIn(s.env.CreateUser("Bob").ID)
	s.signIn(alice, alicePass)
	p := s.get(defaultAccount)
	if n := strings.Count(p.body, `data-slot="session-row"`); n != 2 {
		t.Fatalf("want 2 session rows, got %d:\n%s", n, p.body)
	}
	if !strings.Contains(p.body, other.Session.ID) {
		t.Fatalf("the other device is not listed:\n%s", p.body)
	}

	out, _ := s.call(defaultAccount, "everywhere", "revoke", stranger.Session.ID)
	if strings.Contains(out.body, `"ok":true`) || !s.alive(stranger) {
		t.Fatalf("revoked another user's session: %d\n%s", out.status, out.body)
	}
	out, _ = s.call(defaultAccount, "everywhere", "revoke", other.Session.ID)
	if out.status != http.StatusOK || s.alive(other) {
		t.Fatalf("revoke: %d, other still alive = %v\n%s", out.status, s.alive(other), out.body)
	}
	if !s.signedIn() {
		t.Fatal("revoking the other device signed this one out")
	}
}
