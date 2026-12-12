package authbrick

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/brick"
)

// Apply's AllowRedirectHost allows the one host an action of this request
// chose from the plugin's records (awayTo), and the host's own check;
// never a host no action chose, nor one another request chose.
func TestApply_RedirectOnlyToTheChosenHost(t *testing.T) {
	c := New(authtest.New(t, authtest.WithPlugins(func(e *authtest.Env) []auth.Plugin {
		return []auth.Plugin{email.New(email.Login(), email.WithMailer(e.Mail)), password.New(password.WithoutRecovery())}
	})).Auth, Options{})
	o := brick.Options{AllowRedirectHost: func(_ context.Context, host string) bool { return host == "pay.example" }}
	c.Apply(&o)
	allow := o.AllowRedirectHost
	ctx := withScratch(context.Background())
	if allow(ctx, "login.idp.example") {
		t.Fatal("a host no action chose is allowed")
	}
	const to = "https://Login.IDP.example:8443/authorize?state=x"
	if r := awayTo(ctx, to); r["redirect"] != to || r["ok"] != true {
		t.Fatalf("awayTo: %v", r)
	}
	for host, want := range map[string]bool{
		"login.idp.example:8443": true,  // the chosen host, as brick asks it: lower case, with its port
		"login.idp.example":      false, // another port
		"evil.example":           false,
		"pay.example":            true, // the host's own check is kept
	} {
		if got := allow(ctx, host); got != want {
			t.Errorf("allow(%q) = %v, want %v", host, got, want)
		}
	}
	if allow(withScratch(context.Background()), "login.idp.example:8443") || allow(context.Background(), "login.idp.example:8443") {
		t.Fatal("another request may redirect to the host this one chose")
	}
	// Another scheme (a native app's own) is no web redirect: the drawn step.
	ctx = withScratch(context.Background())
	if r := awayTo(ctx, "com.example.app:/cb?code=x"); r["redirect"] != nil || scratchOf(ctx).get(scratchContinue) == nil {
		t.Fatalf("a native scheme: %v", r)
	}
}

// With JavaScript, SSOSignIn's action answers brick's redirect effect to the
// provider the plugin chose; brick checked it through Apply's allow.
func TestSSOSignIn_RedirectEffect(t *testing.T) {
	s, idp := ssoSite(t)
	_, env := s.call(pageSSO, "start", "start", map[string]any{"email": "ada@acme.test"})
	if b, _ := json.Marshal(env); !strings.Contains(string(b), `"redirect"`) || !strings.Contains(string(b), idp.URL) {
		t.Fatalf("no redirect effect to %s: %s", idp.URL, b)
	}
}
