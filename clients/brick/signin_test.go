package authbrick

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	alice     = "alice@example.com"
	alicePass = "Gravel-Lantern-Orbit-58"
)

// Without JavaScript the sign-in form posts to its page: a wrong password
// renders the page again with the core's coded message and status 422,
// keeping the identifier and never the password; the right one signs in
// through the real pipeline (the session cookie is on the 303) and lands
// on AfterSignIn.
func TestSignInForm_NoJS(t *testing.T) {
	s := newSite(t, func(o *Options) { o.AfterSignIn = "/dashboard" })
	s.user(alice, alicePass)

	p := s.get(defaultSignIn)
	for _, want := range []string{`name="identifier"`, `name="password"`, `autocomplete="current-password"`, `href="/forgot-password"`, `href="/magic-link-send"`, `href="/sign-up"`} {
		if !strings.Contains(p.body, want) {
			t.Fatalf("sign-in page lacks %s:\n%s", want, p.body)
		}
	}

	bad := s.submit(defaultSignIn, "login", map[string]string{"identifier": alice, "password": "Wrong-Password-123"})
	if bad.status != http.StatusUnprocessableEntity {
		t.Fatalf("wrong password: status %d\n%s", bad.status, bad.body)
	}
	if !strings.Contains(bad.body, `role="alert"`) || !strings.Contains(bad.body, "The sign-in details are not right.") {
		t.Fatalf("no coded error shown:\n%s", bad.body)
	}
	if strings.Contains(bad.body, "Wrong-Password-123") {
		t.Fatal("the submitted password came back in the page")
	}
	if !strings.Contains(bad.body, `value="`+alice+`"`) {
		t.Fatalf("identifier not kept:\n%s", bad.body)
	}
	if s.signedIn() {
		t.Fatal("signed in after a wrong password")
	}

	good := s.submit(defaultSignIn, "login", map[string]string{"identifier": alice, "password": alicePass, "remember": "on"})
	if good.status != http.StatusSeeOther || good.header.Get("Location") != "/dashboard" {
		t.Fatalf("sign-in: status %d, Location %q\n%s", good.status, good.header.Get("Location"), good.body)
	}
	if !strings.Contains(strings.Join(good.header.Values("Set-Cookie"), "\n"), "auth_session") {
		t.Fatalf("no session cookie on the answer: %v", good.header.Values("Set-Cookie"))
	}
	if !s.signedIn() {
		t.Fatal("not signed in after the right password")
	}
}

// With JavaScript the runtime posts the action as JSON: the answer carries
// the session cookie and a redirect effect to the fixed AfterSignIn, and a
// failure re-renders with the coded message.
func TestSignInForm_Action(t *testing.T) {
	s := newSite(t)
	s.user(alice, alicePass)

	out, env := s.action(defaultSignIn, "login", map[string]any{"identifier": alice, "password": "Wrong-Password-123"})
	if strings.Contains(out.body, "Wrong-Password-123") {
		t.Fatal("the submitted password came back in the action answer")
	}
	if !strings.Contains(out.body, "The sign-in details are not right.") {
		t.Fatalf("no coded error in the answer (%d):\n%s", out.status, out.body)
	}

	out, env = s.action(defaultSignIn, "login", map[string]any{"identifier": alice, "password": alicePass})
	if out.status != http.StatusOK {
		t.Fatalf("action: %d\n%s", out.status, out.body)
	}
	if !strings.Contains(out.body, `"/"`) || !strings.Contains(strings.ToLower(out.body), "redirect") {
		t.Fatalf("no redirect effect: %v", env)
	}
	if !strings.Contains(strings.Join(out.header.Values("Set-Cookie"), "\n"), "auth_session") {
		t.Fatalf("no session cookie on the action answer: %v", out.header.Values("Set-Cookie"))
	}
	if !s.signedIn() {
		t.Fatal("not signed in after the action")
	}
}

// A post from another origin is refused before anything runs: a sign-in
// has no session cookie for the pipeline's CSRF check to rest on.
func TestHandler_RefusesCrossSitePost(t *testing.T) {
	s := newSite(t)
	s.user(alice, alicePass)
	p := s.get(defaultSignIn)
	f := formFor(t, p.body, "login")
	f.fields.Set("identifier", alice)
	f.fields.Set("password", alicePass)
	req, _ := http.NewRequest(http.MethodPost, s.srv.URL+defaultSignIn, strings.NewReader(f.fields.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	if got := s.do(req); got.status != http.StatusForbidden {
		t.Fatalf("cross-site post: %d\n%s", got.status, got.body)
	}
	if s.signedIn() {
		t.Fatal("a cross-site post signed the visitor in")
	}
}

// Handler's own Origin check runs before the wrapped handler: brick's check
// is a second wall, not the only one (TestHandler_RefusesCrossSitePost
// passes with either).
func TestHandler_OriginCheckedBeforeNext(t *testing.T) {
	s := newSite(t)
	ran := false
	h := s.client.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { ran = true }))
	for origin, want := range map[string]bool{"https://evil.example": false, s.srv.URL: true} {
		ran = false
		req := httptest.NewRequest(http.MethodPost, s.srv.URL+"/x", strings.NewReader(""))
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if ran != want {
			t.Fatalf("Origin %s: next ran = %v (status %d)", origin, ran, rec.Code)
		}
	}
}

// The components call the Go operations, not the HTTP routes, and the
// core's rate limits still hold: after five wrong passwords for one account
// the form post is answered 429 with Retry-After and the limit's message,
// as the JSON API answers, and even the right password is refused until the
// window passes.
func TestSignInForm_RateLimited(t *testing.T) {
	s := newSite(t)
	s.user(alice, alicePass)
	var last page
	for range 6 {
		last = s.submit(defaultSignIn, "login", map[string]string{"identifier": alice, "password": "Wrong-Password-123"})
	}
	if last.status != http.StatusTooManyRequests || last.header.Get("Retry-After") == "" || !strings.Contains(last.body, `role="alert"`) || strings.Contains(last.body, "The sign-in details are not right.") {
		t.Fatalf("the sixth wrong password was not rate limited: %d, Retry-After %q\n%s", last.status, last.header.Get("Retry-After"), last.body)
	}
	if p := s.submit(defaultSignIn, "login", map[string]string{"identifier": alice, "password": alicePass}); p.status == http.StatusSeeOther || s.signedIn() {
		t.Fatalf("signed in past the limit: %d", p.status)
	}
}
