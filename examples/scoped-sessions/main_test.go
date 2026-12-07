package main

import (
	"net/http"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/password"
)

const (
	alice  = "alice@example.com"
	secret = "correct horse battery"
)

// newEnv builds the app on the test harness, with the scoped-session option
// when scoped is set.
func newEnv(t *testing.T, scoped bool) (*authtest.Env, *authtest.Browser) {
	t.Helper()
	opts := []authtest.Option{authtest.WithPlugins(func(e *authtest.Env) []auth.Plugin { return plugins(e.Mail) })}
	if scoped {
		opts = append(opts, authtest.WithOptions(appOptions()...))
	}
	e := authtest.New(t, opts...)
	return e, e.Browser(newHandler(e.Auth))
}

// signUp signs alice up at tenant in the browser and returns her user there.
func signUp(t *testing.T, b *authtest.Browser, tenant string) password.SignInResult {
	t.Helper()
	var res password.SignInResult
	b.Post("/t/"+tenant+"/auth/password/sign-up", map[string]string{"identifier": alice, "password": secret}).Expect(http.StatusOK).Decode(&res)
	return res
}

// TestScopedSessions_SignedOutInAnotherTenant: alice signs up at acme. Her
// session reaches acme's workspace and is signed out at globex's, and going
// back to acme still finds her signed in.
//
//ds:def id=testscopedsessions-signedoutinanothertenant-2kq9wn4d owner=@khanakia stability=stable
func TestScopedSessions_SignedOutInAnotherTenant(t *testing.T) {
	_, b := newEnv(t, true)
	up := signUp(t, b, "acme")

	var ws workspaceResponse
	b.Get("/t/acme/workspace").Expect(http.StatusOK).Decode(&ws)
	if ws.Tenant != "acme" || ws.UserID != up.User.ID {
		t.Fatalf("acme workspace = %+v", ws)
	}
	if code := b.Get("/t/globex/workspace").Expect(http.StatusUnauthorized).ErrorCode(); code != auth.ErrSignedOut.Code {
		t.Fatalf("alice's acme session at globex = %s, want %s", code, auth.ErrSignedOut.Code)
	}
	// An operation that needs a session is refused there too.
	b.Post("/t/globex/auth/password/change", map[string]string{"currentPassword": secret, "newPassword": secret + " again"}).Expect(http.StatusUnauthorized)
	// The session and its cookie are left alone for acme.
	b.Get("/t/acme/workspace").Expect(http.StatusOK)
}

// TestScopedSessions_WithoutTheOption: the same browser with the option off
// reaches globex's workspace as alice's acme user, which is the hole the
// option closes for a page that checks no membership of its own.
//
//ds:def id=testscopedsessions-withouttheoption-6vm3kq8w owner=@khanakia stability=stable
func TestScopedSessions_WithoutTheOption(t *testing.T) {
	_, b := newEnv(t, false)
	up := signUp(t, b, "acme")

	var ws workspaceResponse
	b.Get("/t/globex/workspace").Expect(http.StatusOK).Decode(&ws)
	if ws.Tenant != "globex" || ws.UserID != up.User.ID {
		t.Fatalf("without the option globex's workspace = %+v, want alice's acme user", ws)
	}
}

// TestScopedSessions_OneCookieOneTenantAtATime: alice has an account at
// both tenants. The origin has one session cookie, so signing in at globex
// replaces her acme session in this browser: she is signed in at globex
// and signed out at acme until she signs in there again.
//
//ds:def id=testscopedsessions-onecookie-8nw5kq3v owner=@khanakia stability=stable
func TestScopedSessions_OneCookieOneTenantAtATime(t *testing.T) {
	_, b := newEnv(t, true)
	signUp(t, b, "acme")
	globex := signUp(t, b, "globex")

	var ws workspaceResponse
	b.Get("/t/globex/workspace").Expect(http.StatusOK).Decode(&ws)
	if ws.UserID != globex.User.ID {
		t.Fatalf("globex workspace = %+v", ws)
	}
	b.Get("/t/acme/workspace").Expect(http.StatusUnauthorized)
}
