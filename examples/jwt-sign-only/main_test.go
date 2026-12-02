package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/jwt"
)

const (
	aliceEmail = "alice@example.com"
	bobEmail   = "bob@example.com"
)

// app is the example on the test harness: SQLite in memory, recorded mail,
// the example's own plugin list and routes.
type app struct {
	env *authtest.Env
	jw  *jwt.Plugin
	h   http.Handler
}

// testKey makes a signing key for one test.
func testKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// newApp builds the app the way main does, on the harness instead of a file.
func newApp(t *testing.T) *app {
	t.Helper()
	jw := newJWT(testKey(t))
	env := authtest.New(t, authtest.WithBaseURL(baseURL), authtest.WithPlugins(func(e *authtest.Env) []auth.Plugin {
		return plugins(e.Mail, jw)
	}))
	return &app{env: env, jw: jw, h: newHandler(env.Auth, jw)}
}

// signedIn is a browser signed in as a new person with a verified address.
func (a *app) signedIn(name, address string) *authtest.Browser {
	u := a.env.CreateUser(name, authtest.Identity{Kind: email.KindEmail, Value: address})
	b := a.env.Browser(a.h)
	b.SetSession(a.env.SignIn(u.ID))
	return b
}

// TestSignOnly_NoRouteMintsAToken: under SignOnly the jwt plugin serves
// nothing, so a signed-in person, allowed to export or not, cannot mint a
// token under the app's key through the library's routes.
func TestSignOnly_NoRouteMintsAToken(t *testing.T) {
	a := newApp(t)
	bob := a.signedIn("Bob", bobEmail)
	for _, path := range []string{"/auth/jwt/token", "/auth/jwt/template"} {
		bob.Post(path, struct{}{}).Expect(http.StatusNotFound)
	}
	bob.Get("/auth/jwt" + jwt.DefaultJWKSPath).Expect(http.StatusNotFound)
}

// TestSignOnly_TheAppsOwnRuleDecides: Alice is on the exporters list and gets
// a token the export service accepts; Bob is refused by the app before any
// token is signed; the export service refuses a call with no token.
func TestSignOnly_TheAppsOwnRuleDecides(t *testing.T) {
	a := newApp(t)
	alice, bob := a.signedIn("Alice", aliceEmail), a.signedIn("Bob", bobEmail)

	var tok jwt.TokenResult
	alice.Post(exportTokenPath, struct{}{}).Expect(http.StatusOK).Decode(&tok)
	if tok.Token == "" {
		t.Fatal("alice got no token")
	}
	if code := bob.Post(exportTokenPath, struct{}{}).Expect(http.StatusForbidden).ErrorCode(); code != errNotExporter.Code {
		t.Fatalf("bob's refusal = %q", code)
	}

	// The app's own POST refuses another site's page, as the library's do.
	alice.Origin = "https://evil.example"
	if code := alice.Post(exportTokenPath, struct{}{}).Expect(http.StatusForbidden).ErrorCode(); code != auth.ErrOriginNotTrusted.Code {
		t.Fatalf("a cross-site POST = %q", code)
	}

	var got exportAnswer
	a.export(t, tok.Token, http.StatusOK).Decode(&got)
	if got.Subject == "" || got.Rows != sampleRows {
		t.Fatalf("export = %+v", got)
	}
	a.export(t, "", http.StatusUnauthorized)
}

// TestSignOnly_RefusesIssueOnSession: a signer for Go callers only cannot
// also hand a token out on every session read; auth.New says so at start.
func TestSignOnly_RefusesIssueOnSession(t *testing.T) {
	jw := jwt.New(jwt.WithSigningKey(testKey(t)), jwt.SignOnly(), jwt.IssueOnSession())
	_, err := auth.New(auth.WithBaseURL(baseURL), auth.WithPlugins(plugins(logMailer{}, jw)...))
	if !errors.Is(err, jwt.ErrSignOnlyIssue) {
		t.Fatalf("SignOnly with IssueOnSession: %v", err)
	}
}

// export calls the export service with bearer, when set, and checks the
// status.
func (a *app) export(t *testing.T, bearer string, status int) *authtest.Response {
	t.Helper()
	b := a.env.Browser(a.h)
	req, err := http.NewRequest(http.MethodGet, b.URL()+exportPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", bearerPrefix+bearer)
	}
	return b.Do(req).Expect(status)
}
