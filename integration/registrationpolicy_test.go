package integration

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/jwt"
	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/auth/plugin/password"
)

// TestOAuthProvider_RegistrationPolicy: the policy sees every dynamic
// registration that was let in, anonymous ones with no user, and may refuse
// or rewrite it before the provider's own checks; what it leaves is still
// checked, it cannot hand out a client_credentials ceiling, and it does not
// run for the app's own CreateClient or for a registration that was not let
// in.
func TestOAuthProvider_RegistrationPolicy(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		calls := 0
		var sawUser *auth.User
		policy := func(_ context.Context, c *auth.Call, m *oauthprovider.ClientMetadata) error {
			calls++
			sawUser = c.User
			if strings.EqualFold(strings.TrimSpace(m.Name), "Widgets") {
				return oauthprovider.ErrInvalidClientMetadata // the app's own client's name
			}
			// A connector is a public client with PKCE and no home page.
			m.AuthMethod, m.ClientURI = oauthprovider.AuthMethodNone, ""
			if m.Name == "escalate" {
				m.CredentialsScopes = []string{"api:read"}
			}
			if m.Name == "bad redirect" {
				m.RedirectURIs = []string{"http://evil.example.com/cb"}
			}
			return nil
		}
		o := newOPEnv(t, e, oauthprovider.MCP(), oauthprovider.AllowDynamicRegistration(), oauthprovider.RegistrationPolicy(policy),
			oauthprovider.Scopes("openid", "profile", "email", "offline_access", "api:read"))
		meta := func(name string) oauthprovider.ClientMetadata {
			return oauthprovider.ClientMetadata{Name: name, RedirectURIs: []string{opRedirect}, ClientURI: "https://connector.example.com", AuthMethod: oauthprovider.AuthMethodBasic}
		}
		if _, err := o.op.Register(anon(o.a), meta(" widgets ")); !errors.Is(err, oauthprovider.ErrInvalidClientMetadata) {
			t.Fatalf("a look-alike name: %v", err)
		}
		reg := must[oauthprovider.Registration](t)(o.op.Register(anon(o.a), meta("Docs connector")))
		if sawUser != nil {
			t.Fatalf("an anonymous registration's call had a user: %+v", sawUser)
		}
		got := must[oauthprovider.Client](t)(o.op.Client(context.Background(), reg.ClientID))
		if !got.Public || got.AuthMethod != oauthprovider.AuthMethodNone || got.ClientURI != "" || reg.Secret != "" {
			t.Fatalf("the rewrite was not kept: %+v secret=%q", got, reg.Secret)
		}
		must[oauthprovider.Registration](t)(o.op.Register(request(o.a, o.token), meta("Mine")))
		if sawUser == nil || sawUser.ID != o.user.ID {
			t.Fatalf("a signed-in registration's call = %+v", sawUser)
		}
		if _, err := o.op.Register(request(o.a, o.token), meta("escalate")); !errors.Is(err, oauthprovider.ErrInvalidClientMetadata) {
			t.Fatalf("a policy adding a client_credentials ceiling: %v", err)
		}
		if _, err := o.op.Register(anon(o.a), meta("bad redirect")); !errors.Is(err, oauthprovider.ErrInvalidRedirectURI) {
			t.Fatalf("a policy leaving a bad redirect URI: %v", err)
		}
		before := calls
		must[oauthprovider.Registration](t)(o.op.CreateClient(context.Background(), oauthprovider.ClientSpec{ClientMetadata: meta("Widgets")}))
		if calls != before {
			t.Fatal("the policy ran for the app's own CreateClient")
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		calls := 0
		policy := func(context.Context, *auth.Call, *oauthprovider.ClientMetadata) error { calls++; return nil }
		meta := oauthprovider.ClientMetadata{Name: "Docs connector", RedirectURIs: []string{opRedirect}}
		closed := newOPEnv(t, e, oauthprovider.AllowDynamicRegistration(), oauthprovider.RegistrationPolicy(policy))
		before := calls
		if _, err := closed.op.Register(anon(closed.a), meta); !errors.Is(err, oauthprovider.ErrRegistrationClosed) {
			t.Fatalf("anonymous without MCP: %v", err)
		}
		if calls != before {
			t.Fatal("the policy ran for a registration that was not let in")
		}
	})
}

// TestOAuthProvider_AccessTokenEmail: with AccessTokenEmail a JWT access
// token carries the user's primary address with email_verified true, but
// only while that address is verified; without the option it carries
// neither.
func TestOAuthProvider_AccessTokenEmail(t *testing.T) {
	for _, on := range []bool{true, false} {
		eachEngine(t, func(t *testing.T, e *env) {
			opts := []oauthprovider.Option{oauthprovider.Scopes("openid", "profile", "email", "offline_access", "api:read"), oauthprovider.ProtectedResource(opResource, "api:read"), oauthprovider.RegistrationDefaultResources(opResource)}
			if on {
				opts = append(opts, oauthprovider.AccessTokenEmail())
			}
			o := newOPEnv(t, e, opts...)
			reg := o.client(t, oauthprovider.ClientSpec{SkipConsent: true})
			bob := must[password.SignInResult](t)(o.pw.SignUp(anon(o.a), password.SignUpRequest{Identifier: "bob@example.com", Password: secret, Name: "Bob"}))
			v := jwt.Verifier{Keys: jwt.KeysFromJWKS(o.jw.PublicKeys()), Issuer: testBaseURL, Audience: opResource, Now: e.clock.Now, Types: []string{oauthprovider.AccessTokenType}}
			claimsOf := func(userID string) jwt.Verified {
				tok := must[oauthprovider.TokenResponse](t)(o.op.IssueTokens(context.Background(), oauthprovider.IssueRequest{GrantType: "urn:example:test", ClientID: reg.ClientID, UserID: userID, Scopes: []string{"api:read"}, Resource: opResource}))
				return must[jwt.Verified](t)(v.Verify(tok.AccessToken))
			}
			ac := claimsOf(o.user.ID)
			if on && (string(ac.Extra["email"]) != `"`+alice+`"` || string(ac.Extra["email_verified"]) != "true") {
				t.Fatalf("verified address: %s %s", ac.Extra["email"], ac.Extra["email_verified"])
			}
			if !on && (ac.Extra["email"] != nil || ac.Extra["email_verified"] != nil) {
				t.Fatalf("email claims without the option: %+v", ac.Extra)
			}
			if b := claimsOf(bob.User.ID); b.Extra["email"] != nil || b.Extra["email_verified"] != nil {
				t.Fatalf("an unverified address in the token (on=%v): %+v", on, b.Extra)
			}
		})
	}
}
