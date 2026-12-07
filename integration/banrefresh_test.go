package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/admin"
	"github.com/ubgo/auth/plugin/jwt"
	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/auth/plugin/password"
)

// refreshOf is a refresh_token grant for reg.
func refreshOf(reg oauthprovider.Registration, rt string) oauthprovider.TokenRequest {
	return oauthprovider.TokenRequest{GrantType: "refresh_token", RefreshToken: rt, ClientID: reg.ClientID, ClientSecret: reg.Secret, ClientAuthMethod: oauthprovider.AuthMethodBasic}
}

// TestOAuthProvider_BannedUserRefusedAtEveryGrant: with the admin plugin
// beside the provider, a ban stops the user's refresh tokens at once (the
// next refresh is invalid_grant and the family is revoked, so lifting the
// ban does not bring it back), including a refresh token with no session
// (issued by IssueTokens, which no session end revokes) and one issued after
// the ban; a code issued before the ban cannot be exchanged, userinfo,
// VerifyAccessToken and introspection refuse the user's access token at
// once, and another user's tokens keep working.
func TestOAuthProvider_BannedUserRefusedAtEveryGrant(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		jw := jwt.New(jwt.WithSigningKey(key), jwt.Issuer(testBaseURL), jwt.SignOnly())
		op := oauthprovider.New(jw, oauthprovider.Issuer(testBaseURL), oauthprovider.LoginPage("/login"), oauthprovider.ConsentPage("/consent"))
		ad := admin.New()
		em, pw := e.emailPlugin(), e.passwordPlugin()
		a := e.newAuth(t, []auth.Option{auth.WithSecret([]byte(strings.Repeat("s", auth.MinSecretSize)))}, em, pw, jw, op, ad)
		alice := signUpVerified(t, e, a, pw, em)
		o := opEnv{pw: pw, e: e, a: a, jw: jw, op: op, user: alice.User, token: alice.Token}
		reg := o.client(t, oauthprovider.ClientSpec{SkipConsent: true})
		ctx := context.Background()

		// A session-bound refresh token from the code flow, a refresh token
		// with no session, a code not yet exchanged, and bob's tokens.
		flow := must[oauthprovider.TokenResponse](t)(op.Token(anon(a), exchange(reg, o.code(t, authzReq(reg.ClientID)), opVerifier)))
		noSession := must[oauthprovider.TokenResponse](t)(op.IssueTokens(ctx, oauthprovider.IssueRequest{GrantType: "urn:example:import", ClientID: reg.ClientID, UserID: alice.User.ID, Scopes: []string{"openid", "offline_access"}}))
		pending := o.code(t, authzReq(reg.ClientID))
		bob := must[password.SignInResult](t)(pw.SignUp(anon(a), password.SignUpRequest{Identifier: "bob@example.com", Password: secret, Name: "Bob"}))
		bobUp := must[oauthprovider.TokenResponse](t)(op.IssueTokens(ctx, oauthprovider.IssueRequest{GrantType: "urn:example:import", ClientID: reg.ClientID, UserID: bob.User.ID, Scopes: []string{"openid", "offline_access"}}))
		if flow.RefreshToken == "" || noSession.RefreshToken == "" || bobUp.RefreshToken == "" {
			t.Fatalf("no refresh tokens: %+v %+v %+v", flow, noSession, bobUp)
		}

		if err := ad.BanFor(ctx, alice.User.ID, "fraud", e.clock.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		// Issued after the ban, by trusted code that did not look: refused
		// at the grant itself.
		if _, err := op.IssueTokens(ctx, oauthprovider.IssueRequest{GrantType: "urn:example:import", ClientID: reg.ClientID, UserID: alice.User.ID, Scopes: []string{"openid", "offline_access"}}); !errors.Is(err, oauthprovider.ErrInvalidGrant) {
			t.Errorf("IssueTokens for a banned user: %v, want invalid_grant", err)
		}
		for name, rt := range map[string]string{"code flow": flow.RefreshToken, "no session": noSession.RefreshToken} {
			if _, err := op.Token(anon(a), refreshOf(reg, rt)); !errors.Is(err, oauthprovider.ErrInvalidGrant) {
				t.Errorf("%s refresh after the ban: %v, want invalid_grant", name, err)
			}
		}
		if _, err := op.Token(anon(a), exchange(reg, pending, opVerifier)); !errors.Is(err, oauthprovider.ErrInvalidGrant) {
			t.Errorf("code exchange after the ban: %v, want invalid_grant", err)
		}
		if _, err := op.UserInfo(ctx, noSession.AccessToken); !errors.Is(err, oauthprovider.ErrInvalidToken) {
			t.Errorf("userinfo after the ban: %v, want invalid_token", err)
		}
		if _, err := op.VerifyAccessToken(ctx, noSession.AccessToken); !errors.Is(err, oauthprovider.ErrInvalidToken) {
			t.Errorf("VerifyAccessToken after the ban: %v, want invalid_token", err)
		}
		if in := must[oauthprovider.Introspection](t)(op.Introspect(anon(a), oauthprovider.IntrospectRequest{Token: noSession.AccessToken, ClientID: reg.ClientID, ClientSecret: reg.Secret, ClientAuthMethod: oauthprovider.AuthMethodBasic})); in.Active {
			t.Errorf("introspection after the ban: active")
		}
		if _, err := op.VerifyAccessToken(ctx, bobUp.AccessToken); err != nil {
			t.Errorf("another user's access token: %v", err)
		}
		if _, err := op.Token(anon(a), refreshOf(reg, bobUp.RefreshToken)); err != nil {
			t.Errorf("another user's refresh: %v", err)
		}

		// The refused families are revoked: the ban lifting does not bring
		// the old refresh tokens back.
		e.clock.Advance(2 * time.Hour)
		if _, err := a.CheckedUser(ctx, alice.User.ID); err != nil {
			t.Fatalf("the ban did not lift: %v", err)
		}
		if _, err := op.Token(anon(a), refreshOf(reg, noSession.RefreshToken)); !errors.Is(err, oauthprovider.ErrInvalidGrant) {
			t.Errorf("refresh after the unban: %v, want invalid_grant", err)
		}
	})
}
