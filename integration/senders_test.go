package integration

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/captcha"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/emailchallenge"
)

// Every route that mails is bounded: email.add mails a verify link to the
// address it is given, so it is limited per address and per signed-in user,
// and under Multiple an account holds at most MaxAddresses; and the captcha
// plugin's default list guards every route an anonymous request can make
// mail or text with.

// TestEmailAdd_RateLimitedPerAddressAndUser: one address is mailed by add at
// most resendLimit times an hour, however often it is added and removed;
// one account adds at most addUserLimit addresses an hour.
func TestEmailAdd_RateLimitedPerAddressAndUser(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em := e.emailPlugin(email.Multiple(), email.MaxAddresses(email.NoAddressLimit))
		a := e.newAuth(t, nil, em, e.passwordPlugin())
		_, tok := identUser(t, a, alice)
		for i := range 3 {
			if err := em.Add(request(a, tok), identWork); err != nil {
				t.Fatalf("add #%d of one address: %v", i+1, err)
			}
			if err := em.Remove(request(a, tok), identWork); err != nil {
				t.Fatalf("remove #%d: %v", i+1, err)
			}
		}
		if err := em.Add(request(a, tok), identWork); !errors.Is(err, auth.ErrRateLimited) {
			t.Fatalf("a fourth add of one address in the hour = %v, want rate limited", err)
		}

		_, bob := identUser(t, a, identBob)
		for i := range 10 {
			if err := em.Add(request(a, bob), fmt.Sprintf("bob%d@example.com", i)); err != nil {
				t.Fatalf("add #%d by one user: %v", i+1, err)
			}
		}
		if err := em.Add(request(a, bob), "bob10@example.com"); !errors.Is(err, auth.ErrRateLimited) {
			t.Fatalf("an eleventh address by one user in the hour = %v, want rate limited", err)
		}
	})
}

// TestEmailMultiple_CapsAddresses: an account holds at most MaxAddresses
// (DefaultMaxAddresses unless set); re-adding one it holds is still a no-op;
// MaxAddresses(0) is refused at auth.New.
func TestEmailMultiple_CapsAddresses(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em := e.emailPlugin(email.Multiple(), email.MaxAddresses(3))
		a := e.newAuth(t, nil, em, e.passwordPlugin())
		_, tok := identUser(t, a, alice)
		for _, ad := range []string{identWork, identNext} {
			if err := em.Add(request(a, tok), ad); err != nil {
				t.Fatal(err)
			}
		}
		if err := em.Add(request(a, tok), "third@example.com"); !errors.Is(err, email.ErrTooManyAddresses) {
			t.Fatalf("a fourth address under MaxAddresses(3) = %v", err)
		}
		if err := em.Add(request(a, tok), identWork); err != nil {
			t.Fatalf("re-adding an address the account holds = %v, want the no-op", err)
		}

		def := e.emailPlugin(email.Multiple())
		b := e.newAuth(t, nil, def, e.passwordPlugin())
		_, carol := identUser(t, b, "carol@example.com")
		for i := 1; i < email.DefaultMaxAddresses; i++ {
			if err := def.Add(request(b, carol), fmt.Sprintf("carol%d@example.com", i)); err != nil {
				t.Fatalf("add #%d: %v", i, err)
			}
		}
		if err := def.Add(request(b, carol), "one-too-many@example.com"); !errors.Is(err, email.ErrTooManyAddresses) {
			t.Fatalf("address #%d under the default cap = %v", email.DefaultMaxAddresses+1, err)
		}

		if _, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithPlugins(e.emailPlugin(email.Multiple(), email.MaxAddresses(0)), e.passwordPlugin())); err == nil {
			t.Fatal("MaxAddresses(0) must fail auth.New")
		}
	})
}

// TestCaptcha_DefaultProtectsEverySendingRoute: with the plugins that own
// them registered, the default list guards emailchallenge.start and
// email.resend beside the sign-in routes; Unprotect takes them off.
func TestCaptcha_DefaultProtectsEverySendingRoute(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		pass := captcha.VerifierFunc(func(context.Context, string, string) error { return nil })
		cp := captcha.New(pass)
		a := e.newAuth(t, nil, e.emailPlugin(email.Login(), email.SignInWithCode()), e.passwordPlugin(), emailchallenge.New(), cp)
		got := cp.Protected()
		for _, id := range []auth.EndpointID{emailchallenge.EndpointStart, email.EndpointResend, email.EndpointSendCode, "password.sign-in"} {
			if !slices.Contains(got, id) {
				t.Fatalf("Protected = %v, missing %s", got, id)
			}
		}
		// Over a transport, a call without a token is refused.
		b := &tokensBrowser{a: a}
		if _, err := tokensInvoke[emailchallenge.Result](b.ctx(), a, emailchallenge.EndpointStart, emailchallenge.StartOrToken{Identifier: alice}); !errors.Is(err, captcha.ErrMissing) {
			t.Fatalf("emailchallenge.start without a captcha token = %v", err)
		}
		if _, err := tokensInvoke[auth.Done](b.ctx(), a, email.EndpointResend, email.AddressRequest{Email: alice}); !errors.Is(err, captcha.ErrMissing) {
			t.Fatalf("email.resend without a captcha token = %v", err)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		cp := captcha.New(captcha.VerifierFunc(func(context.Context, string, string) error { return nil }), captcha.Unprotect(emailchallenge.EndpointStart, email.EndpointResend))
		e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), emailchallenge.New(), cp)
		if got := cp.Protected(); slices.Contains(got, emailchallenge.EndpointStart) || slices.Contains(got, email.EndpointResend) || !slices.Contains(got, auth.EndpointID("password.sign-in")) {
			t.Fatalf("Protected under Unprotect = %v", got)
		}
	})
}
