package integration

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/twofactor"
)

// logoutHint runs the provider logout in b and returns its id_token_hint
// ("" when the URL carries none).
func logoutHint(t *testing.T, b *tokensBrowser, provider string) string {
	t.Helper()
	out, err := tokensInvoke[oauth.LogoutResult](b.ctx(), b.a, oauth.LogoutEndpoint(provider), struct{}{})
	if err != nil {
		t.Fatalf("logout: %v", err)
	}
	u, err := url.Parse(out.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("id_token_hint")
}

// TestOAuthLogout_HintIsTheSessionsOwnAccount: a user with two accounts at
// one provider (work, linked first, and personal) signs in through each in
// a browser of its own. Each browser's provider logout carries the ID token
// of the account that browser signed in with, not the first linked one's;
// so does a native ID-token sign-in and a session promoted after a second
// factor. A session that did not
// sign in through the provider (no record) gets the first linked account's,
// as before; a session whose own account was unlinked gets no hint rather
// than another account's.
func TestOAuthLogout_HintIsTheSessionsOwnAccount(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		alpha := newTokensNative("alpha", "work")
		alpha.profile.Tokens = oauth.TokenSet{AccessToken: "at-work", IDToken: "id-work"}
		oa := oauth.New(oauth.WithProviders(alpha), oauth.StoreTokens(tokensKey))
		tf := twofactor.New(twofactor.WithEncryptionKey(twoFactorKey), twofactor.WithPolicy(twofactor.AskEverySignIn))
		a := e.newAuth(t, nil, e.passwordPlugin(), e.emailPlugin(), oa, tf)
		work, res := tokensSignIn(t, a, "alpha")
		uid := res.User.ID
		e.clock.Advance(time.Second)
		alpha.profile = oauth.Profile{Subject: "personal", Tokens: oauth.TokenSet{AccessToken: "at-personal", IDToken: "id-personal"}}
		tokensLink(t, work, "alpha")

		alpha.profile.Tokens = oauth.TokenSet{AccessToken: "at-personal-2", IDToken: "id-personal-2"}
		personal, res := tokensSignIn(t, a, "alpha")
		if res.User.ID != uid {
			t.Fatalf("the second account signed in someone else: %+v", res)
		}
		if got := logoutHint(t, personal, "alpha"); got != "id-personal-2" {
			t.Fatalf("logout of the session signed in through the second account: id_token_hint = %q, want id-personal-2", got)
		}
		if got := logoutHint(t, work, "alpha"); got != "id-work" {
			t.Fatalf("logout of the session signed in through the first account: id_token_hint = %q, want id-work", got)
		}

		// A session with no record of a provider sign-in: the first linked
		// account's, as before.
		_, tok, err := a.CreateSession(context.Background(), uid, auth.Client{})
		if err != nil {
			t.Fatal(err)
		}
		if got := logoutHint(t, &tokensBrowser{a: a, session: tok}, "alpha"); got != "id-work" {
			t.Fatalf("logout of a session without a record: id_token_hint = %q, want the first account's", got)
		}

		// The native ID-token sign-in records its account too.
		alpha.profile = oauth.Profile{Subject: "personal", Tokens: oauth.TokenSet{AccessToken: "at-native", IDToken: "id-native"}}
		native := &tokensBrowser{a: a}
		if res, err := native.idToken("alpha", oauth.IDTokenRequest{IDToken: alpha.mint()}); err != nil || res.User.ID != uid {
			t.Fatalf("native sign-in through the second account = %+v %v", res, err)
		}
		if got := logoutHint(t, native, "alpha"); got != "id-native" {
			t.Fatalf("logout of the native sign-in through the second account: id_token_hint = %q, want id-native", got)
		}

		// A second factor: the pending session's record moves to the full
		// session the promotion makes.
		alpha.profile = oauth.Profile{Subject: "work", Tokens: oauth.TokenSet{AccessToken: "at-work-3", IDToken: "id-work-3"}}
		owner, _ := tokensSignIn(t, a, "alpha")
		enr := must[twofactor.EnrollResult](t)(tf.Enroll(owner.ctx()))
		must[twofactor.RecoveryCodes](t)(tf.Confirm(owner.ctx(), totpAt(t, enr.Secret, e.clock.Now())))
		signInWithFactor := func(idToken string) *tokensBrowser {
			t.Helper()
			e.clock.Advance(time.Minute)
			alpha.profile = oauth.Profile{Subject: "personal", Tokens: oauth.TokenSet{AccessToken: auth.Token("at-" + idToken), IDToken: auth.Token(idToken)}}
			b, res := tokensSignIn(t, a, "alpha")
			if !res.SecondFactorRequired {
				t.Fatalf("no second factor asked: %+v", res)
			}
			ctx := b.ctx()
			tokensMust(t, tf.Verify(ctx, totpAt(t, enr.Secret, e.clock.Now())))
			for _, ef := range auth.RequestEffects(ctx) {
				if ef.Kind == auth.EffectIssueSession && ef.Token != "" {
					b.session = ef.Token
				}
			}
			return b
		}
		if got := logoutHint(t, signInWithFactor("id-personal-4"), "alpha"); got != "id-personal-4" {
			t.Fatalf("logout after the second factor: id_token_hint = %q, want id-personal-4", got)
		}

		// The account this session signed in with is unlinked: no hint,
		// never the other account's ID token.
		gone := signInWithFactor("id-personal-5")
		var personalID string
		for _, acc := range must[[]oauth.Account](t)(oa.Accounts(context.Background(), uid)) {
			if acc.Subject == "personal" {
				personalID = acc.ID
			}
		}
		tokensMust(t, oa.UnlinkAccount(gone.ctx(), "alpha", personalID))
		if got := logoutHint(t, gone, "alpha"); got != "" {
			t.Fatalf("logout of a session whose account was unlinked: id_token_hint = %q, want none", got)
		}
	})
}

// initiatedLogouter is a provider that completes provider-initiated
// sign-ins and has an end-session endpoint.
type initiatedLogouter struct{ *tokensInitiated }

func (initiatedLogouter) EndSession(context.Context, *http.Client) (string, error) {
	return "https://corp.test/logout", nil
}

// TestOAuthLogout_HintAfterProviderInitiatedSignIn: a provider-initiated
// sign-in (a dashboard tile) through the second linked account records it
// too, so its logout names that account.
func TestOAuthLogout_HintAfterProviderInitiatedSignIn(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		corp := initiatedLogouter{newTokensInitiated("corp", oauth.Profile{Subject: "work", Tokens: oauth.TokenSet{AccessToken: "at-work", IDToken: "id-work"}})}
		oa := oauth.New(oauth.WithProviders(corp), oauth.AllowProviderInitiated("corp"), oauth.StoreTokens(tokensKey))
		a := e.newAuth(t, nil, oa)
		work, res := tokensSignIn(t, a, "corp")
		e.clock.Advance(time.Second)
		corp.profile = oauth.Profile{Subject: "personal", Tokens: oauth.TokenSet{AccessToken: "at-personal", IDToken: "id-personal"}}
		tokensLink(t, work, "corp")

		tile := &tokensBrowser{a: a}
		out := must[oauth.CallbackResult](t)(tile.initiated("corp", "dashboard-code"))
		if out.User.ID != res.User.ID {
			t.Fatalf("the tile signed in someone else: %+v", out)
		}
		tile.session = out.Token
		if got := logoutHint(t, tile, "corp"); got != "id-personal" {
			t.Fatalf("logout after a provider-initiated sign-in: id_token_hint = %q, want id-personal", got)
		}
	})
}

// TestOAuthLogout_HintRecordFaults: every database failure while a logout
// reads the session's record, and while a second-factor promotion moves
// it, reaches the caller.
func TestOAuthLogout_HintRecordFaults(t *testing.T) {
	setup := func(t *testing.T, e *faultEnv, promote bool) func(context.Context) error {
		alpha := newTokensNative("alpha", "work")
		alpha.profile.Tokens = oauth.TokenSet{AccessToken: "at-work", IDToken: "id-work"}
		oa := oauth.New(oauth.WithProviders(alpha), oauth.StoreTokens(tokensKey))
		tf := twofactor.New(twofactor.WithEncryptionKey(twoFactorKey), twofactor.WithPolicy(twofactor.AskEverySignIn))
		a := e.newAuth(t, nil, oa, tf)
		b, _ := tokensSignIn(t, a, "alpha")
		if !promote {
			return func(context.Context) error {
				_, err := tokensInvoke[oauth.LogoutResult](b.ctx(), a, oauth.LogoutEndpoint("alpha"), struct{}{})
				return err
			}
		}
		enr := must[twofactor.EnrollResult](t)(tf.Enroll(b.ctx()))
		must[twofactor.RecoveryCodes](t)(tf.Confirm(b.ctx(), totpAt(t, enr.Secret, e.clock.Now())))
		e.clock.Advance(time.Minute)
		alpha.profile.Tokens = oauth.TokenSet{AccessToken: "at-work-2", IDToken: "id-work-2"}
		pending, _ := tokensSignIn(t, a, "alpha")
		code := totpAt(t, enr.Secret, e.clock.Now())
		return func(context.Context) error { return tf.Verify(pending.ctx(), code) }
	}
	t.Run("logout", func(t *testing.T) {
		sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error { return setup(t, e, false) })
	})
	t.Run("promotion", func(t *testing.T) {
		sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error { return setup(t, e, true) })
	})
}
