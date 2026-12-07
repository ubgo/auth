package integration

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/anonymous"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/handoff"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/auth/plugin/phone"
	"github.com/ubgo/auth/plugin/terms"
)

// Every way to add a sign-in method to an account needs a fresh session of
// the user's own: whoever holds a session left open past the fresh window,
// an API key or an admin acting as the user must not add an address, a
// number or a provider account of their own, which would be a way back in
// that survives a password reset. A session handed off from another one is
// never fresher than its source.

// freshNumber is the number the phone cases add.
const freshNumber = "+15550100200"

// impersonate starts an admin's impersonation session of userID.
func impersonate(t *testing.T, a *auth.Auth, userID string) auth.Token {
	t.Helper()
	adminID, _ := identUser(t, a, "admin@example.com")
	_, tok, err := a.CreateImpersonationSession(context.Background(), userID, adminID, auth.Client{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// freshSessionOf starts a fresh session of userID.
func freshSessionOf(t *testing.T, a *auth.Auth, userID string) auth.Token {
	t.Helper()
	_, tok, err := a.CreateSession(context.Background(), userID, auth.Client{})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// TestFresh_EmailAddNeedsAFreshOwnSession: a stale session and an
// impersonation are refused; a fresh session of the user's own adds;
// AddWithoutFreshSignIn lets the stale session add again, never the admin.
func TestFresh_EmailAddNeedsAFreshOwnSession(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em := e.emailPlugin(email.Multiple())
		a := e.newAuth(t, nil, em, e.passwordPlugin())
		uid, stale := identUser(t, a, alice)
		imp := impersonate(t, a, uid)
		e.clock.Advance(staleWindow)

		if err := em.Add(request(a, stale), identWork); !errors.Is(err, auth.ErrFreshSessionRequired) {
			t.Fatalf("add from a stale session = %v", err)
		}
		if err := em.Add(request(a, imp), identWork); !errors.Is(err, auth.ErrImpersonationRefused) {
			t.Fatalf("add while impersonating = %v", err)
		}
		if err := em.Add(request(a, freshSessionOf(t, a, uid)), identWork); err != nil {
			t.Fatalf("add from a fresh session = %v", err)
		}

		old := e.emailPlugin(email.Multiple(), email.AddWithoutFreshSignIn())
		b := e.newAuth(t, nil, old, e.passwordPlugin())
		uid, stale = identUser(t, b, "carol@example.com")
		boss, _ := identUser(t, b, "carol.admin@example.com")
		_, imp, err := b.CreateImpersonationSession(context.Background(), uid, boss, auth.Client{}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(staleWindow)
		if err := old.Add(request(b, stale), "carol.work@example.com"); err != nil {
			t.Fatalf("add from a stale session under AddWithoutFreshSignIn = %v", err)
		}
		if err := old.Add(request(b, imp), "carol.next@example.com"); !errors.Is(err, auth.ErrImpersonationRefused) {
			t.Fatalf("add while impersonating under AddWithoutFreshSignIn = %v", err)
		}
	})
}

// TestFresh_PhoneAddAndVerifyNeedAnOwnSession: add needs a fresh session of
// the user's own; verify refuses an impersonation, under
// AddWithoutFreshSignIn too.
func TestFresh_PhoneAddAndVerifyNeedAnOwnSession(t *testing.T) {
	for _, staleAdd := range []bool{false, true} {
		eachEngine(t, func(t *testing.T, e *env) {
			var opts []phone.Option
			if staleAdd {
				opts = append(opts, phone.AddWithoutFreshSignIn())
			}
			ph := e.phonePlugin(opts...)
			a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), ph)
			uid, stale := identUser(t, a, alice)
			imp := impersonate(t, a, uid)
			e.clock.Advance(staleWindow)

			if err := ph.Add(request(a, imp), freshNumber); !errors.Is(err, auth.ErrImpersonationRefused) {
				t.Fatalf("add while impersonating = %v", err)
			}
			err := ph.Add(request(a, stale), freshNumber)
			switch {
			case staleAdd && err != nil:
				t.Fatalf("add from a stale session under AddWithoutFreshSignIn = %v", err)
			case !staleAdd && !errors.Is(err, auth.ErrFreshSessionRequired):
				t.Fatalf("add from a stale session = %v", err)
			case !staleAdd:
				if err := ph.Add(request(a, freshSessionOf(t, a, uid)), freshNumber); err != nil {
					t.Fatalf("add from a fresh session = %v", err)
				}
			}
			code := e.sms.LastCode(t, a, freshNumber)
			if err := ph.Verify(request(a, imp), freshNumber, code); !errors.Is(err, auth.ErrImpersonationRefused) {
				t.Fatalf("verify while impersonating = %v", err)
			}
			// The user verifies from the stale session: the code went to
			// the number, and a slow text must not outlast the window.
			if err := ph.Verify(request(a, stale), freshNumber, code); err != nil {
				t.Fatalf("verify from the user's own session = %v", err)
			}
		})
	}
}

// TestFresh_HandoffIsNeverFresherThanItsSource: a fresh source hands off a
// fresh session; a stale one hands off a stale one, which a re-authentication
// on the new session makes fresh as usual. The same holds for the token
// IssueOnNewSession hands out.
func TestFresh_HandoffIsNeverFresherThanItsSource(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		hp, probe := handoff.New(), newFreshProbe()
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), hp, probe)
		_, web := identUser(t, a, alice)

		gen := must[handoff.GenerateResult](t)(hp.Generate(request(a, web)))
		app := must[handoff.VerifyResult](t)(hp.Verify(anon(a), auth.Token(gen.Token)))
		if !probe.fresh(t, a, app.Token) {
			t.Fatal("a fresh source must hand off a fresh session")
		}

		e.clock.Advance(staleWindow)
		gen = must[handoff.GenerateResult](t)(hp.Generate(request(a, web)))
		app = must[handoff.VerifyResult](t)(hp.Verify(anon(a), auth.Token(gen.Token)))
		if probe.fresh(t, a, app.Token) {
			t.Fatal("a stale source handed off a fresh session")
		}
		if !identSignedIn(t, a, app.Token) {
			t.Fatal("the handed-off session must still sign the user in")
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		hp, probe := handoff.New(handoff.IssueOnNewSession()), newFreshProbe()
		em, pw := e.emailPlugin(), e.passwordPlugin()
		a := e.newAuth(t, []auth.Option{auth.WithFreshWindow(time.Minute)}, em, pw, hp, probe)
		signUpVerified(t, e, a, pw, em)
		ctx := anon(a)
		must[password.SignInResult](t)(pw.SignIn(ctx, password.SignInRequest{Identifier: alice, Password: secret}))
		ott, ok := handoff.NewSessionToken(ctx)
		if !ok {
			t.Fatal("no token under IssueOnNewSession")
		}
		e.clock.Advance(2 * time.Minute) // past the window, within the token's life
		app := must[handoff.VerifyResult](t)(hp.Verify(anon(a), ott))
		if probe.fresh(t, a, app.Token) {
			t.Fatal("an IssueOnNewSession token exchanged after the window gave a fresh session")
		}
	})
}

// TestFresh_OAuthLinkNeedsAFreshOwnSession: the redirect link flow and the
// native ID-token route link a provider account only for the user's own
// fresh session; a signed-in caller who did not ask to link is signed in to
// the provider account's own user instead.
func TestFresh_OAuthLinkNeedsAFreshOwnSession(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		a, alpha, ann, _, annRes := idTokenReauthEnv(t, e, nil)
		ctx := context.Background()
		accounts := func() int {
			return len(must[[]oauth.Account](t)(oauthPlugin(t, a).Accounts(ctx, annRes.User.ID)))
		}
		alpha.profile = oauth.Profile{Subject: "mallory-at-alpha"}
		imp := &tokensBrowser{a: a, session: impersonate(t, a, annRes.User.ID)}

		// Ann's session is stale (idTokenReauthEnv), so no link path adds.
		if _, err := ann.idToken("alpha", oauth.IDTokenRequest{IDToken: alpha.mint(), Link: true}); !errors.Is(err, auth.ErrFreshSessionRequired) {
			t.Fatalf("native link from a stale session = %v", err)
		}
		if _, err := imp.idToken("alpha", oauth.IDTokenRequest{IDToken: alpha.mint(), Link: true}); !errors.Is(err, auth.ErrImpersonationRefused) {
			t.Fatalf("native link while impersonating = %v", err)
		}
		if err := ann.start("beta", oauth.StartRequest{Link: oauth.LinkFlag}); !errors.Is(err, auth.ErrFreshSessionRequired) {
			t.Fatalf("start link from a stale session = %v", err)
		}
		if err := imp.start("beta", oauth.StartRequest{Link: oauth.LinkFlag}); !errors.Is(err, auth.ErrImpersonationRefused) {
			t.Fatalf("start link while impersonating = %v", err)
		}
		if n := accounts(); n != 1 {
			t.Fatalf("ann has %d provider accounts, want her own one", n)
		}

		// Without Link, a signed-in caller is not linked: the token signs
		// in its own (new) user.
		other := must[oauth.CallbackResult](t)(ann.idToken("alpha", oauth.IDTokenRequest{IDToken: alpha.mint()}))
		if other.Linked || other.User.ID == annRes.User.ID {
			t.Fatalf("an ID token without Link = %+v, want a sign-in of another user", other)
		}

		// A fresh session of Ann's own links, on both paths.
		mine := &tokensBrowser{a: a, session: freshSessionOf(t, a, annRes.User.ID)}
		alpha.profile = oauth.Profile{Subject: "ann-second-at-alpha"}
		if res, err := mine.idToken("alpha", oauth.IDTokenRequest{IDToken: alpha.mint(), Link: true}); err != nil || !res.Linked {
			t.Fatalf("native link from a fresh session = %+v %v", res, err)
		}
		if res := tokensLink(t, mine, "beta"); !res.Linked {
			t.Fatalf("redirect link from a fresh session = %+v", res)
		}
		if n := accounts(); n != 3 {
			t.Fatalf("ann has %d provider accounts, want 3", n)
		}
	})
}

// TestFresh_OAuthLinkCallbackRechecks: a link flow started fresh is refused
// at the callback once the session is past the window.
func TestFresh_OAuthLinkCallbackRechecks(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		a, _, _, _, annRes := idTokenReauthEnv(t, e, []auth.Option{auth.WithFreshWindow(time.Minute)})
		b := &tokensBrowser{a: a, session: freshSessionOf(t, a, annRes.User.ID)}
		if err := b.start("beta", oauth.StartRequest{Link: oauth.LinkFlag}); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(2 * time.Minute) // past the window, within the flow's life
		if _, err := b.finish("beta"); !errors.Is(err, auth.ErrFreshSessionRequired) {
			t.Fatalf("callback of a link flow past the window = %v", err)
		}
	})
}

// TestFresh_OAuthImplicitIDTokenLinkOptIn: LinkIDTokenWhenSignedIn links a
// signed-in caller's ID token without Link, still only for a fresh session
// of the user's own.
func TestFresh_OAuthImplicitIDTokenLinkOptIn(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		alpha := newTokensNative("alpha", "ann-at-alpha")
		a := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(alpha), oauth.LinkIDTokenWhenSignedIn()))
		uid, tok := identUser(t, a, alice)
		b := &tokensBrowser{a: a, session: tok}
		if res, err := b.idToken("alpha", oauth.IDTokenRequest{IDToken: alpha.mint()}); err != nil || !res.Linked || res.User.ID != uid {
			t.Fatalf("implicit link from a fresh session = %+v %v", res, err)
		}
		e.clock.Advance(staleWindow)
		alpha.profile = oauth.Profile{Subject: "mallory-at-alpha"}
		if _, err := b.idToken("alpha", oauth.IDTokenRequest{IDToken: alpha.mint()}); !errors.Is(err, auth.ErrFreshSessionRequired) {
			t.Fatalf("implicit link from a stale session = %v", err)
		}
	})
}

// TestFresh_ExposeAccessTokensRefusesImpersonation: an admin acting as the
// user does not get the user's provider tokens.
func TestFresh_ExposeAccessTokensRefusesImpersonation(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		alpha := &tokensProvider{name: "alpha", profile: oauth.Profile{Subject: "a-1", Tokens: oauth.TokenSet{AccessToken: "alpha-at"}}}
		a := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(alpha), oauth.StoreTokens(tokensKey), oauth.ExposeAccessTokens()))
		_, res := tokensSignIn(t, a, "alpha")
		imp := &tokensBrowser{a: a, session: impersonate(t, a, res.User.ID)}
		if _, err := tokensInvoke[oauth.AccessTokenResult](imp.ctx(), a, oauth.EndpointAccessToken, oauth.AccessTokenRequest{Provider: "alpha"}); !errors.Is(err, auth.ErrImpersonationRefused) {
			t.Fatalf("access token while impersonating = %v", err)
		}
	})
}

// TestFresh_TermsAcceptRefusesImpersonation: consent is the user's own act.
func TestFresh_TermsAcceptRefusesImpersonation(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		tm := terms.New(terms.Current("v1"))
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), tm)
		uid, tok := identUser(t, a, alice)
		if err := tm.Accept(request(a, impersonate(t, a, uid)), "v1"); !errors.Is(err, auth.ErrImpersonationRefused) {
			t.Fatalf("accept while impersonating = %v", err)
		}
		if err := tm.Accept(request(a, tok), "v1"); err != nil {
			t.Fatalf("accept by the user = %v", err)
		}
	})
}

// TestFresh_GuestAddsAnAddressPastTheWindow: a guest has nothing to
// re-authenticate with, so the anonymous plugin waives the window and a
// guest who stayed long still turns into an account; an admin acting as the
// guest is still refused.
func TestFresh_GuestAddsAnAddressPastTheWindow(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em, an := e.emailPlugin(), anonymous.New()
		a := e.newAuth(t, nil, em, e.passwordPlugin(), an)
		guestID, guestTok := guestSession(t, a, an)
		imp := impersonate(t, a, guestID)
		e.clock.Advance(staleWindow)
		if err := em.Add(request(a, imp), identBob); !errors.Is(err, auth.ErrImpersonationRefused) {
			t.Fatalf("add while impersonating a guest = %v", err)
		}
		if err := em.Add(request(a, guestTok), identBob); err != nil {
			t.Fatalf("a guest's add past the window = %v", err)
		}
		// A real user's stale session is not waived.
		_, stale := identUser(t, a, alice)
		e.clock.Advance(staleWindow)
		if err := em.Add(request(a, stale), identWork); !errors.Is(err, auth.ErrFreshSessionRequired) {
			t.Fatalf("a real user's stale add = %v", err)
		}
	})
}
