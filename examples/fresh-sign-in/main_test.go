package main

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/phone"
)

const (
	alice      = "alice@example.com"
	aliceWork  = "alice@widgets.example"
	bob        = "bob@example.com"
	alicePhone = "+14155550101"
	bobPhone   = "+14155550199"
	secret     = "correct horse battery"
	// noticeSubject is the English subject of the sign-in-method-added
	// message (auth.PurposeSignInMethodAdded) when the app has no template
	// of its own for it.
	noticeSubject = "A new way to sign in was added to your account"
)

// past is just over the default fresh window: a session signed in this long
// ago is stale.
const past = 11 * time.Minute

// newEnv builds the app on the test harness with the given plugin list.
func newEnv(t *testing.T, list func(email.Mailer, phone.SMSSender) []auth.Plugin) (*authtest.Env, *authtest.Browser) {
	t.Helper()
	e := authtest.New(t, authtest.WithPlugins(func(e *authtest.Env) []auth.Plugin { return list(e.Mail, e.SMS) }))
	return e, e.Browser(newHandler(e.Auth))
}

// signUp signs alice up in the browser and verifies her address, so she has
// one verified way in, the way a real account does.
func signUp(t *testing.T, e *authtest.Env, b *authtest.Browser) {
	t.Helper()
	b.Post("/auth/password/sign-up", map[string]string{"identifier": alice, "password": secret}).Expect(http.StatusOK)
	b.Post("/auth/email/verify", map[string]string{"token": e.Mail.LastToken(alice).Reveal()}).Expect(http.StatusOK)
	e.Mail.Reset()
}

// TestFresh_AddNeedsARecentSignIn: right after signing in, alice adds her
// work address. Eleven minutes later the same session is refused, and the
// same request passes once she re-enters her password on that session.
//
//ds:def id=testfreshsignin-addneedsarecentsignin-6wn2kq8d owner=@khanakia stability=stable
func TestFresh_AddNeedsARecentSignIn(t *testing.T) {
	e, b := newEnv(t, plugins)
	signUp(t, e, b)

	b.Post("/auth/email/add", map[string]string{"email": aliceWork}).Expect(http.StatusOK)

	e.Clock.Advance(past)
	stale := b.Post("/auth/email/add", map[string]string{"email": bob}).Expect(http.StatusForbidden)
	if stale.ErrorCode() != auth.ErrFreshSessionRequired.Code {
		t.Fatalf("a stale session adding an address = %s", stale.Body)
	}
	if b.Post("/auth/phone/add", map[string]string{"phone": bobPhone}).Expect(http.StatusForbidden).ErrorCode() != auth.ErrFreshSessionRequired.Code {
		t.Fatal("a stale session must not add a number either")
	}
	if len(e.Mail.To(bob)) != 0 || len(e.SMS.To(bobPhone)) != 0 {
		t.Fatal("a refused add must send nothing")
	}

	b.Post("/auth/password/reauthenticate", map[string]string{"password": secret}).Expect(http.StatusOK)
	b.Post("/auth/phone/add", map[string]string{"phone": alicePhone}).Expect(http.StatusOK)
}

// TestFresh_TheOtherAddressesAreTold: once the work address is verified,
// alice's first address gets the "new way to sign in" message; the new
// address itself is not told about itself.
//
//ds:def id=testfreshsignin-theotheraddressesaretold-3kq7wn5v owner=@khanakia stability=stable
func TestFresh_TheOtherAddressesAreTold(t *testing.T) {
	e, b := newEnv(t, plugins)
	signUp(t, e, b)

	b.Post("/auth/email/add", map[string]string{"email": aliceWork}).Expect(http.StatusOK)
	b.Post("/auth/email/verify", map[string]string{"token": e.Mail.LastToken(aliceWork).Reveal()}).Expect(http.StatusOK)

	notice, ok := e.Mail.Last(alice)
	if !ok || notice.Subject != noticeSubject || !strings.Contains(notice.Text, aliceWork) {
		t.Fatalf("alice's first address got %+v, want the sign-in-method-added notice naming %s", notice, aliceWork)
	}
	for _, m := range e.Mail.To(aliceWork) {
		if m.Subject == noticeSubject {
			t.Fatal("the new address must not be told about itself")
		}
	}
}

// TestFresh_LegacyOptionsRestoreTheOldRule: with AddWithoutFreshSignIn on
// both plugins, the stale session adds an address and a number again.
//
//ds:def id=testfreshsignin-legacyoptions-8vm4kw2q owner=@khanakia stability=stable
func TestFresh_LegacyOptionsRestoreTheOldRule(t *testing.T) {
	e, b := newEnv(t, legacyPlugins)
	signUp(t, e, b)

	e.Clock.Advance(past)
	b.Post("/auth/email/add", map[string]string{"email": aliceWork}).Expect(http.StatusOK)
	b.Post("/auth/phone/add", map[string]string{"phone": alicePhone}).Expect(http.StatusOK)
}
