package integration

import (
	"context"
	"errors"
	"strings"
	"sync"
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

// TestOAuthProvider_AccessTokenEmailPerResource: with
// AccessTokenEmailForResources the verified address goes only into tokens
// whose resources are all chosen. The MCP server's JWT and its
// introspection carry it; the app's own API's token, a token for no
// resource, and a token for the MCP server together with the own API do
// not, nor does a token for a person whose address is unverified. A
// registry resource added at run time gets it through
// AccessTokenEmailWhen once the app's rule says so, and a rule that fails
// fails the issuance.
//
//ds:def id=testoauthprovider-accesstokenemailperresource-8vh3pk2n owner=@khanakia stability=stable
func TestOAuthProvider_AccessTokenEmailPerResource(t *testing.T) {
	const (
		mcp     = "https://mcp.example.com/mcp"
		own     = "https://api.example.com/own"
		runtime = "https://runtime.example.com/mcp"
	)
	eachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		var mu sync.Mutex
		chosen := map[string]bool{}
		var failRule error
		when := func(_ context.Context, resource string) (bool, error) {
			mu.Lock()
			defer mu.Unlock()
			return chosen[resource], failRule
		}
		o := newOPEnv(t, e, oauthprovider.Scopes("openid", "email", "offline_access", "mcp:tools", "api:read"), oauthprovider.ProtectedResource(mcp, "mcp:tools"),
			oauthprovider.ProtectedResource(own, "api:read"), oauthprovider.RegistrationDefaultResources(mcp, own),
			oauthprovider.AccessTokenEmailForResources(mcp), oauthprovider.AccessTokenEmailWhen(when))
		reg := o.client(t, oauthprovider.ClientSpec{SkipConsent: true})
		bob := must[password.SignInResult](t)(o.pw.SignUp(anon(o.a), password.SignUpRequest{Identifier: "bob@example.com", Password: secret, Name: "Bob"}))
		issue := func(userID, resource string) (oauthprovider.TokenResponse, error) {
			return o.op.IssueTokens(ctx, oauthprovider.IssueRequest{GrantType: "urn:example:test", ClientID: reg.ClientID, UserID: userID, Scopes: []string{"mcp:tools", "api:read"}, Resource: resource})
		}
		emailOf := func(tok oauthprovider.TokenResponse) any {
			intro := must[oauthprovider.Introspection](t)(o.op.Introspect(anon(o.a), oauthprovider.IntrospectRequest{Token: tok.AccessToken, ClientID: reg.ClientID, ClientSecret: reg.Secret, ClientAuthMethod: oauthprovider.AuthMethodBasic}))
			return intro.Extra["email"]
		}
		jwtEmail := func(tok oauthprovider.TokenResponse, audience string) string {
			v := jwt.Verifier{Keys: jwt.KeysFromJWKS(o.jw.PublicKeys()), Issuer: testBaseURL, Audience: audience, Now: e.clock.Now, Types: []string{oauthprovider.AccessTokenType}}
			return string(must[jwt.Verified](t)(v.Verify(tok.AccessToken)).Extra["email"])
		}

		mcpTok := must[oauthprovider.TokenResponse](t)(issue(o.user.ID, mcp))
		if got := jwtEmail(mcpTok, mcp); got != `"`+alice+`"` || emailOf(mcpTok) != alice {
			t.Fatalf("MCP server token: JWT %s, introspection %v", got, emailOf(mcpTok))
		}
		if got := jwtEmail(must[oauthprovider.TokenResponse](t)(issue(o.user.ID, own)), own); got != "" {
			t.Fatalf("own API token carries %s", got)
		}
		if got := emailOf(must[oauthprovider.TokenResponse](t)(issue(o.user.ID, ""))); got != nil {
			t.Fatalf("a token for no resource carries %v", got)
		}
		if got := jwtEmail(must[oauthprovider.TokenResponse](t)(issue(o.user.ID, mcp+" "+own)), own); got != "" {
			t.Fatalf("a token for the MCP server and the own API carries %s", got)
		}
		if got := jwtEmail(must[oauthprovider.TokenResponse](t)(issue(bob.User.ID, mcp)), mcp); got != "" {
			t.Fatalf("an unverified address in the MCP server token: %s", got)
		}

		// A registry resource added at run time, chosen by the app's rule.
		must[oauthprovider.Resource](t)(o.op.CreateResource(ctx, oauthprovider.Resource{Identifier: runtime}))
		must[bool](t)(o.op.LinkClient(ctx, runtime, reg.ClientID))
		if got := jwtEmail(must[oauthprovider.TokenResponse](t)(issue(o.user.ID, runtime)), runtime); got != "" {
			t.Fatalf("run-time resource before it is chosen carries %s", got)
		}
		mu.Lock()
		chosen[runtime] = true
		mu.Unlock()
		if got := jwtEmail(must[oauthprovider.TokenResponse](t)(issue(o.user.ID, runtime)), runtime); got != `"`+alice+`"` {
			t.Fatalf("run-time resource once chosen carries %q", got)
		}
		mu.Lock()
		failRule = errors.New("rule store down")
		mu.Unlock()
		if tok, err := issue(o.user.ID, runtime); err == nil {
			t.Fatalf("a failing rule issued a token: %s", tok.TokenType)
		}
	})
}
