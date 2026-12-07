package integration

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/auth/plugin/phone"
)

// pwFromIP is a signed-out browser request from client address i, so only
// the per-account rules are under test.
func pwFromIP(a *auth.Auth, i int) context.Context {
	return a.WithRequest(context.Background(), auth.Request{
		Transport: auth.TransportHTTP,
		Client:    auth.Client{IP: fmt.Sprintf("198.51.100.%d", i%250+1), UserAgent: "test", Origin: testBaseURL},
	})
}

// pwPhoneSpellings are one phone number written twelve ways.
var pwPhoneSpellings = []string{"+1 5550100123", "+1-5550100123", "+1 (555) 0100123", "+1.555.0100.123", "+15 550 100 123", "+1555 0100123",
	"+1 555 0100 123", "+1-555-0100-123", "+1(555)0100123", "+155501 00123", "+1 5 5 5 0100123", "+1--5550100123"}

// The password plugin's per-account rules count the identifier in its
// kind's normalized form: wrong sign-ins through twelve spellings of one
// phone number from twelve addresses meet the 5-per-15-minutes rule, and
// under ResetByCode forgot (3 an hour) and reset-code (10 an hour) do too,
// so spelling variants neither multiply guesses nor send more texts.
func TestPassword_PerAccountRulesOnTheNormalizedIdentifier(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		pw := e.passwordPlugin(password.ResetByCode())
		a := e.newAuth(t, nil, e.emailPlugin(), pw, e.phonePlugin(phone.Login(), phone.Recover()))
		ctx := context.Background()
		u := must[auth.User](t)(a.CreateUser(ctx, auth.NewUser{}))
		must[auth.Identity](t)(a.CreateIdentity(ctx, auth.NewIdentity{UserID: u.ID, Kind: phone.KindPhone, Raw: "+15550100123", Verified: true, Primary: true}))
		if err := pw.SetPassword(ctx, u.ID, "correct horse battery"); err != nil {
			t.Fatal(err)
		}
		limited := 0
		for i, v := range pwPhoneSpellings {
			_, err := pw.SignIn(pwFromIP(a, i), password.SignInRequest{Identifier: v, Password: "wrong-guess"})
			switch {
			case errors.Is(err, auth.ErrRateLimited):
				limited++
			case !errors.Is(err, password.ErrInvalidCredentials):
				t.Fatalf("sign-in %q: %v", v, err)
			}
		}
		if limited != len(pwPhoneSpellings)-5 {
			t.Fatalf("sign-in through %d spellings: %d limited, want %d (5 per account)", len(pwPhoneSpellings), limited, len(pwPhoneSpellings)-5)
		}
		forgotLimited := 0
		for i, v := range pwPhoneSpellings[:8] {
			if _, err := pw.Forgot(pwFromIP(a, 50+i), v); errors.Is(err, auth.ErrRateLimited) {
				forgotLimited++
			} else if err != nil {
				t.Fatal(err)
			}
		}
		if forgotLimited != 5 {
			t.Fatalf("forgot through 8 spellings: %d limited, want 5 (3 an hour)", forgotLimited)
		}
		resetLimited := 0
		for i := 0; i < 14; i++ {
			err := pw.ResetWithCode(pwFromIP(a, 100+i), password.ResetCodeRequest{Identifier: pwPhoneSpellings[i%len(pwPhoneSpellings)], Code: "000000", Password: "another long password"})
			if errors.Is(err, auth.ErrRateLimited) {
				resetLimited++
			}
		}
		if resetLimited != 4 {
			t.Fatalf("reset-code through 14 spellings: %d limited, want 4 (10 an hour)", resetLimited)
		}
	})
}

// password.verify has a per-account rule like reauthenticate: a session
// guessing its user's password from fifteen addresses is limited after
// five wrong answers.
func TestPassword_VerifyPerAccountRule(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		pw := e.passwordPlugin()
		a := e.newAuth(t, nil, e.emailPlugin(), pw)
		ctx := context.Background()
		u := must[auth.User](t)(a.CreateUser(ctx, auth.NewUser{}))
		if err := pw.SetPassword(ctx, u.ID, "correct horse battery"); err != nil {
			t.Fatal(err)
		}
		_, tok, err := a.CreateSession(ctx, u.ID, auth.Client{})
		if err != nil {
			t.Fatal(err)
		}
		limited := 0
		for i := 0; i < 15; i++ {
			c := a.WithRequest(context.Background(), auth.Request{Transport: auth.TransportHTTP, Credential: auth.CredentialCookie, Token: tok,
				Client: auth.Client{IP: fmt.Sprintf("198.51.100.%d", i+1), UserAgent: "test", Origin: testBaseURL}})
			if err := pw.Verify(c, "wrong-guess"); errors.Is(err, auth.ErrRateLimited) {
				limited++
			}
		}
		if limited != 10 {
			t.Fatalf("15 wrong verify guesses from 15 addresses: %d limited, want 10", limited)
		}
	})
}

// forgot has a per-address rule: one address asking for many accounts is
// limited after ten.
func TestPassword_ForgotPerAddressRule(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		pw := e.passwordPlugin()
		a := e.newAuth(t, nil, e.emailPlugin(), pw)
		limited := 0
		for i := 0; i < 12; i++ {
			if _, err := pw.Forgot(pwFromIP(a, 7), fmt.Sprintf("someone%d@example.com", i)); errors.Is(err, auth.ErrRateLimited) {
				limited++
			} else if err != nil {
				t.Fatal(err)
			}
		}
		if limited != 2 {
			t.Fatalf("12 forgot calls from one address: %d limited, want 2", limited)
		}
	})
}

// VerifyFailureLimit sets the per-account bound of wrong verify answers, and
// auth.New refuses a value that would switch it off.
func TestPassword_VerifyFailureLimitOption(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		pw := e.passwordPlugin(password.VerifyFailureLimit(2, time.Minute))
		a := e.newAuth(t, nil, e.emailPlugin(), pw)
		ctx := context.Background()
		u := must[auth.User](t)(a.CreateUser(ctx, auth.NewUser{}))
		if err := pw.SetPassword(ctx, u.ID, "correct horse battery"); err != nil {
			t.Fatal(err)
		}
		_, tok, err := a.CreateSession(ctx, u.ID, auth.Client{})
		if err != nil {
			t.Fatal(err)
		}
		limited := 0
		for i := 0; i < 5; i++ {
			c := a.WithRequest(context.Background(), auth.Request{Transport: auth.TransportHTTP, Credential: auth.CredentialCookie, Token: tok,
				Client: auth.Client{IP: fmt.Sprintf("198.51.100.%d", i+1), UserAgent: "test", Origin: testBaseURL}})
			if err := pw.Verify(c, "wrong-guess"); errors.Is(err, auth.ErrRateLimited) {
				limited++
			}
		}
		if limited != 3 {
			t.Fatalf("5 wrong verify guesses under VerifyFailureLimit(2): %d limited, want 3", limited)
		}
		// The window ends and the account answers again.
		e.clock.Advance(time.Minute)
		c := a.WithRequest(context.Background(), auth.Request{Transport: auth.TransportHTTP, Credential: auth.CredentialCookie, Token: tok,
			Client: auth.Client{IP: "198.51.100.99", UserAgent: "test", Origin: testBaseURL}})
		if err := pw.Verify(c, "correct horse battery"); err != nil {
			t.Fatalf("right password after the window: %v", err)
		}

		for _, bad := range []password.Option{password.VerifyFailureLimit(0, time.Minute), password.VerifyFailureLimit(5, 0)} {
			if _, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithPlugins(e.emailPlugin(), e.passwordPlugin(bad))); err == nil || !strings.Contains(err.Error(), "VerifyFailureLimit") {
				t.Fatalf("a limit that switches the bound off: %v", err)
			}
		}
	})
}
