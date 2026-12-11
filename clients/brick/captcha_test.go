package authbrick

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/captcha"
	"github.com/ubgo/auth/plugin/password"
)

// TestCaptcha_SignIn: with the captcha plugin guarding password sign-in,
// SignInForm draws the widget; a post without a token is refused before
// the password is checked (a brick call is a transport call, so the plugin
// checks it), and the token the widget posts in the form reaches the
// plugin's verifier through its header.
func TestCaptcha_SignIn(t *testing.T) {
	var (
		mu   sync.Mutex
		seen []string
	)
	verifier := captcha.VerifierFunc(func(_ context.Context, token, _ string) error {
		mu.Lock()
		seen = append(seen, token)
		mu.Unlock()
		if token != "widget-token-ok" {
			return captcha.ErrFailed
		}
		return nil
	})
	s := newSiteWith(t, siteConfig{plugins: func(*authtest.Env, string, *http.Client) []auth.Plugin {
		return []auth.Plugin{captcha.New(verifier, captcha.Protect(password.EndpointSignIn))}
	}}, func(o *Options) { o.Captcha = CaptchaOptions{Provider: "test", SiteKey: "site-key-demo"} })
	s.user(alice, alicePass)
	p := s.get(defaultSignIn)
	if !strings.Contains(p.body, `data-slot="captcha"`) || !strings.Contains(p.body, "site-key-demo") {
		t.Fatalf("no captcha widget on the guarded form:\n%s", p.body)
	}
	if p := s.get(defaultForgot); strings.Contains(p.body, "site-key-demo") {
		t.Fatalf("a widget on a form the plugin does not guard:\n%s", p.body)
	}
	missing := s.submit(defaultSignIn, "login", map[string]string{"identifier": alice, "password": alicePass})
	wantRefused(t, missing, "a sign-in with no token")
	if s.signedIn() {
		t.Fatal("signed in with no captcha token")
	}
	wantRefused(t, s.submit(defaultSignIn, "login", map[string]string{"identifier": alice, "password": alicePass, "captcha": "bot-guess"}), "a rejected token")
	wantRedirect(t, "sign-in with a token", s.submit(defaultSignIn, "login", map[string]string{"identifier": alice, "password": alicePass, "captcha": "widget-token-ok"}), "/")
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[1] != "widget-token-ok" {
		t.Fatalf("verifier saw %q", seen)
	}
}
