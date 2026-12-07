package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/jwt"
	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/auth/plugin/password"
)

// The acme setup of AccessRule: one login server, two MCP servers registered
// as resources, every MCP client registering itself (MCP()), and a rule per
// person and resource: Alice may use docs, Bob docs and billing.
const (
	acmeDocs     = "https://docs.acme.example/mcp"
	acmeBilling  = "https://billing.acme.example/mcp"
	acmeScope    = "mcp:tools"
	acmeScopes   = "openid offline_access " + acmeScope
	acmeCallback = "http://127.0.0.1:3000/cb"
	bobAddress   = "bob@example.com"
	// acmeNoAccess is the no-access page of the stage tests.
	acmeNoAccess = "/no-access"
)

// accessEnv is a provider with the acme resources, an audit log, and two
// people: Alice (o.user, o.token) and Bob.
type accessEnv struct {
	opEnv
	au       *audit.Plugin
	bob      auth.UserView
	bobToken auth.Token
}

// newAccessEnv builds the acme provider with opts added (the rule under
// test).
func newAccessEnv(t *testing.T, e *env, opts ...oauthprovider.Option) accessEnv {
	t.Helper()
	return newAccessEnvWith(t, e, nil, opts...)
}

// newAccessEnvWith is newAccessEnv with core options added to auth.New.
func newAccessEnvWith(t *testing.T, e *env, authOpts []auth.Option, opts ...oauthprovider.Option) accessEnv {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	jw := jwt.New(jwt.WithSigningKey(key), jwt.Issuer(testBaseURL), jwt.SignOnly())
	base := []oauthprovider.Option{
		oauthprovider.Issuer(testBaseURL), oauthprovider.LoginPage("/login"), oauthprovider.ConsentPage("/consent"),
		oauthprovider.Scopes("openid", "offline_access", acmeScope),
		oauthprovider.ProtectedResource(acmeDocs, acmeScope), oauthprovider.ProtectedResource(acmeBilling, acmeScope),
		oauthprovider.MCP(), oauthprovider.RegistrationDefaultResources(acmeDocs, acmeBilling),
	}
	op := oauthprovider.New(jw, append(base, opts...)...)
	em, pw, au := e.emailPlugin(), e.passwordPlugin(), audit.New()
	a := e.newAuth(t, append([]auth.Option{auth.WithSecret([]byte(strings.Repeat("s", auth.MinSecretSize)))}, authOpts...), em, pw, jw, op, au)
	alice := signUpVerified(t, e, a, pw, em)
	a.WaitDeliveries()
	bob := must[password.SignInResult](t)(pw.SignUp(anon(a), password.SignUpRequest{Identifier: bobAddress, Password: secret, Name: "Bob"}))
	if _, err := em.Verify(anon(a), e.mail.LastToken(t, a, bobAddress)); err != nil {
		t.Fatalf("verify bob: %v", err)
	}
	return accessEnv{opEnv: opEnv{pw: pw, e: e, a: a, jw: jw, op: op, user: alice.User, token: alice.Token}, au: au, bob: bob.User, bobToken: bob.Token}
}

// register is a self-registered MCP client: public, no session.
func (x accessEnv) register(t *testing.T) oauthprovider.Registration {
	t.Helper()
	return must[oauthprovider.Registration](t)(x.op.Register(anon(x.a), oauthprovider.ClientMetadata{Name: "Agent", RedirectURIs: []string{acmeCallback}, AuthMethod: oauthprovider.AuthMethodNone, ApplicationType: "native"}))
}

// authzFor is an authorization request of reg for the resources.
func authzFor(reg oauthprovider.Registration, resources ...string) oauthprovider.AuthorizeRequest {
	return oauthprovider.AuthorizeRequest{ResponseType: "code", ClientID: reg.ClientID, RedirectURI: acmeCallback, Scope: acmeScopes, State: "st",
		CodeChallenge: opChallenge(opVerifier), CodeChallengeMethod: "S256", Resource: strings.Join(resources, " ")}
}

// pageOf returns the path and the query of an authorization result's
// redirect.
func pageOf(t *testing.T, res oauthprovider.AuthorizeResult) (string, string) {
	t.Helper()
	u := must[*url.URL](t)(url.Parse(res.RedirectTo))
	return u.Path, u.RawQuery
}

// codeFor runs authorize as the person signed in with tok, answers the
// consent page when it comes, and returns the code.
func (x accessEnv) codeFor(t *testing.T, tok auth.Token, reg oauthprovider.Registration, resources ...string) string {
	t.Helper()
	ctx := request(x.a, tok)
	res := must[oauthprovider.AuthorizeResult](t)(x.op.Authorize(ctx, authzFor(reg, resources...)))
	if path, q := pageOf(t, res); path == "/consent" {
		res = must[oauthprovider.AuthorizeResult](t)(x.op.Consent(ctx, oauthprovider.ConsentRequest{Query: q, Accept: true}))
	}
	code := must[*url.URL](t)(url.Parse(res.RedirectTo)).Query().Get("code")
	if code == "" {
		t.Fatalf("no code: %s", res.RedirectTo)
	}
	return code
}

// exchange redeems a code, asking for resource ("" keeps the code's).
func (x accessEnv) exchange(reg oauthprovider.Registration, code, resource string) (oauthprovider.TokenResponse, error) {
	return x.op.Token(anon(x.a), oauthprovider.TokenRequest{GrantType: "authorization_code", Code: code, RedirectURI: acmeCallback, CodeVerifier: opVerifier,
		ClientID: reg.ClientID, ClientAuthMethod: oauthprovider.AuthMethodNone, Resource: resource})
}

// refresh rotates a refresh token.
func (x accessEnv) refresh(reg oauthprovider.Registration, rt string) (oauthprovider.TokenResponse, error) {
	return x.op.Token(anon(x.a), oauthprovider.TokenRequest{GrantType: "refresh_token", RefreshToken: rt, ClientID: reg.ClientID, ClientAuthMethod: oauthprovider.AuthMethodNone})
}

// lists is a mutable per-resource allow list behind ResourceAllowList, and
// the record of every decision asked.
type lists struct {
	mu    sync.Mutex
	m     map[string]oauthprovider.AllowList
	asked []oauthprovider.AccessRequest
}

func newLists() *lists {
	return &lists{m: map[string]oauthprovider.AllowList{
		acmeDocs:    {Emails: []string{alice, bobAddress}},
		acmeBilling: {Emails: []string{bobAddress}},
	}}
}

// rule is ResourceAllowList over the lists, recording each request.
func (l *lists) rule() oauthprovider.AccessRuleFunc {
	allow := oauthprovider.ResourceAllowList(func(_ context.Context, r oauthprovider.Resource) (oauthprovider.AllowList, bool) {
		l.mu.Lock()
		defer l.mu.Unlock()
		v, ok := l.m[r.Identifier]
		return v, ok
	})
	return func(ctx context.Context, req oauthprovider.AccessRequest) error {
		l.mu.Lock()
		l.asked = append(l.asked, req)
		l.mu.Unlock()
		return allow(ctx, req)
	}
}

// set replaces one resource's list.
func (l *lists) set(resource string, emails ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.m[resource] = oauthprovider.AllowList{Emails: emails}
}

// last is the most recent decision asked at stage; false when none was.
func (l *lists) last(stage oauthprovider.AccessStage) (oauthprovider.AccessRequest, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := len(l.asked) - 1; i >= 0; i-- {
		if l.asked[i].Stage == stage {
			return l.asked[i], true
		}
	}
	return oauthprovider.AccessRequest{}, false
}

// count is how many decisions were asked.
func (l *lists) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.asked)
}

// identifiers are the resources of a decision.
func identifiers(req oauthprovider.AccessRequest) []string {
	out := []string{}
	for _, r := range req.Resources {
		out = append(out, r.Identifier)
	}
	return out
}

// mcpServer is an MCP server for resource in its own process: its route
// accepts only tokens issued for it with the acme scope.
func (x accessEnv) mcpServer(t *testing.T, resource string) string {
	t.Helper()
	srv := httptest.NewServer(x.op.RequireToken(oauthprovider.RequireOptions{Resource: resource, Scopes: []string{acmeScope}, JSONRPC: true})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	t.Cleanup(srv.Close)
	return srv.URL
}

// callMCP calls an MCP server with a bearer token and returns the status.
func callMCP(t *testing.T, srv, token string) int {
	t.Helper()
	req := must[*http.Request](t)(http.NewRequest(http.MethodPost, srv, nil))
	req.Header.Set("Authorization", "Bearer "+token)
	res := must[*http.Response](t)(http.DefaultClient.Do(req))
	res.Body.Close()
	return res.StatusCode
}

// The acme example: one login server, the docs and billing MCP servers,
// clients that register themselves. Alice gets a token for docs and is
// refused for billing; Bob gets both. Each MCP server accepts only tokens
// for itself (RequireToken with Resource).
//
//ds:def id=testoauthprovider-accessruleacme-5q8vn2kd owner=@khanakia stability=stable
func TestOAuthProvider_AccessRuleAcme(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		access := map[string]oauthprovider.AllowList{
			acmeDocs:    {Emails: []string{alice, bobAddress}},
			acmeBilling: {Emails: []string{bobAddress}},
		}
		x := newAccessEnv(t, e, oauthprovider.AccessRule(oauthprovider.ResourceAllowList(func(_ context.Context, r oauthprovider.Resource) (oauthprovider.AllowList, bool) {
			l, ok := access[r.Identifier]
			return l, ok
		})))
		docs, billing := x.mcpServer(t, acmeDocs), x.mcpServer(t, acmeBilling)

		// Alice's client registers itself and gets a token for docs.
		aliceClient := x.register(t)
		tok := must[oauthprovider.TokenResponse](t)(x.exchange(aliceClient, x.codeFor(t, x.token, aliceClient, acmeDocs), ""))
		if callMCP(t, docs, tok.AccessToken) != http.StatusNoContent || callMCP(t, billing, tok.AccessToken) != http.StatusUnauthorized {
			t.Fatal("alice's docs token must reach docs only")
		}
		// Billing refuses her at authorize: no code, no token.
		if _, err := x.op.Authorize(request(x.a, x.token), authzFor(aliceClient, acmeBilling)); !errors.Is(err, oauthprovider.ErrNoAccess) {
			t.Fatalf("alice for billing: %v", err)
		}

		// Bob's client, a different one, gets one token for both.
		bobClient := x.register(t)
		both := must[oauthprovider.TokenResponse](t)(x.exchange(bobClient, x.codeFor(t, x.bobToken, bobClient, acmeDocs, acmeBilling), ""))
		if callMCP(t, docs, both.AccessToken) != http.StatusNoContent || callMCP(t, billing, both.AccessToken) != http.StatusNoContent {
			t.Fatal("bob's token must reach docs and billing")
		}
	})
}

// AccessRule at the browser steps: authorize (allowed, refused, refused for
// one of two, no resource), continue, consent and the code's issue, with the
// stage, the resolved resources and the scopes it sees.
//
//ds:def id=testoauthprovider-accessrulebrowser-7k2wq9xc owner=@khanakia stability=stable
func TestOAuthProvider_AccessRuleBrowserSteps(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		l := newLists()
		x := newAccessEnv(t, e, oauthprovider.AccessRule(l.rule()), oauthprovider.NoAccessPage(acmeNoAccess))
		reg := x.register(t)
		ctx := request(x.a, x.token)

		// Allowed: the consent page, after a decision at authorize for docs
		// with the scopes as they will be granted.
		path, cq := pageOf(t, must[oauthprovider.AuthorizeResult](t)(x.op.Authorize(ctx, authzFor(reg, acmeDocs))))
		req, ok := l.last(oauthprovider.AccessStageAuthorize)
		if path != "/consent" || !ok || !slices.Equal(identifiers(req), []string{acmeDocs}) || req.User.User.ID != x.user.ID || req.Client.ClientID != reg.ClientID ||
			!slices.Equal(req.Scopes, strings.Fields(acmeScopes)) || !slices.Contains(req.User.VerifiedEmails, alice) {
			t.Fatalf("authorize for docs: %s, %+v", path, req)
		}
		// Refused: the no-access page.
		if path, _ := pageOf(t, must[oauthprovider.AuthorizeResult](t)(x.op.Authorize(ctx, authzFor(reg, acmeBilling)))); path != acmeNoAccess {
			t.Fatalf("authorize for billing: %s", path)
		}
		// Refused for one of two: the whole request, never a narrowed one.
		path, nq := pageOf(t, must[oauthprovider.AuthorizeResult](t)(x.op.Authorize(ctx, authzFor(reg, acmeDocs, acmeBilling))))
		if req, _ := l.last(oauthprovider.AccessStageAuthorize); path != acmeNoAccess || !slices.Equal(identifiers(req), []string{acmeDocs, acmeBilling}) {
			t.Fatalf("authorize for docs and billing: %s, %v", path, identifiers(req))
		}
		// No resource: the rule sees none (the provider applies no
		// default) and ResourceAllowList leaves it to the audience check.
		if path, _ := pageOf(t, must[oauthprovider.AuthorizeResult](t)(x.op.Authorize(ctx, authzFor(reg)))); path != "/consent" {
			t.Fatalf("authorize for no resource: %s", path)
		}
		if req, _ := l.last(oauthprovider.AccessStageAuthorize); len(req.Resources) != 0 {
			t.Fatalf("no resource asked, the rule saw %v", identifiers(req))
		}

		// Continue with the refused query: refused again, as continue.
		if r, err := x.op.Continue(ctx, oauthprovider.ContinueRequest{Query: nq, PostLogin: true}); err != nil || !strings.HasPrefix(r.RedirectTo, acmeNoAccess+"?") {
			t.Fatalf("continue while refused = %+v, %v", r, err)
		}
		if req, ok := l.last(oauthprovider.AccessStageContinue); !ok || !slices.Equal(identifiers(req), []string{acmeDocs, acmeBilling}) {
			t.Fatalf("continue decision = %+v", req)
		}
		// Once billing lets Alice in, the same query continues to consent.
		l.set(acmeBilling, alice)
		if r, err := x.op.Continue(ctx, oauthprovider.ContinueRequest{Query: nq, PostLogin: true}); err != nil || strings.HasPrefix(r.RedirectTo, acmeNoAccess) {
			t.Fatalf("continue once allowed = %+v, %v", r, err)
		}
		l.set(acmeBilling, bobAddress)

		// Consent: the page's answer after docs dropped her issues no code.
		l.set(acmeDocs, bobAddress)
		if r, err := x.op.Consent(ctx, oauthprovider.ConsentRequest{Query: cq, Accept: true}); err != nil || !strings.HasPrefix(r.RedirectTo, acmeNoAccess+"?") {
			t.Fatalf("consent after removal = %+v, %v", r, err)
		}
		if req, ok := l.last(oauthprovider.AccessStageConsent); !ok || !slices.Equal(identifiers(req), []string{acmeDocs}) {
			t.Fatalf("consent decision = %+v", req)
		}
		l.set(acmeDocs, alice, bobAddress)
		// Allowed, the code is issued with the scopes the person granted.
		res := must[oauthprovider.AuthorizeResult](t)(x.op.Consent(ctx, oauthprovider.ConsentRequest{Query: cq, Accept: true, Scope: "openid " + acmeScope}))
		if !strings.Contains(res.RedirectTo, "code=") {
			t.Fatalf("consent while allowed = %s", res.RedirectTo)
		}
		if req, ok := l.last(oauthprovider.AccessStageCodeIssue); !ok || !slices.Equal(req.Scopes, []string{"openid", acmeScope}) || !slices.Equal(identifiers(req), []string{acmeDocs}) {
			t.Fatalf("code issue decision = %+v", req)
		}
	})
}

// A rule that refuses only when the code would be issued: the last word
// before a code exists holds whatever route led there.
func TestOAuthProvider_AccessRuleCodeIssue(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newAccessEnv(t, e, oauthprovider.AccessRule(func(_ context.Context, req oauthprovider.AccessRequest) error {
			if req.Stage == oauthprovider.AccessStageCodeIssue {
				return errors.New("not at issue")
			}
			return nil
		}))
		reg := x.register(t)
		ctx := request(x.a, x.token)
		_, cq := pageOf(t, must[oauthprovider.AuthorizeResult](t)(x.op.Authorize(ctx, authzFor(reg, acmeDocs))))
		if _, err := x.op.Consent(ctx, oauthprovider.ConsentRequest{Query: cq, Accept: true}); !errors.Is(err, oauthprovider.ErrNoAccess) {
			t.Fatalf("code issue refused: %v", err)
		}
	})
}

// AccessRule at the token endpoint: the code exchange (refused after the
// person was removed, narrowed to one resource), a refresh after removal,
// an extension grant and IssueTokens, each refused with invalid_grant;
// client_credentials is never asked.
//
//ds:def id=testoauthprovider-accessruletoken-3m9xv6qp owner=@khanakia stability=stable
func TestOAuthProvider_AccessRuleTokenSteps(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		const grantType = "urn:example:grant"
		l := newLists()
		var grantUser, grantResource string
		grant := oauthprovider.ExtensionGrant{Type: grantType, Handle: func(context.Context, oauthprovider.Client, oauthprovider.TokenRequest) (oauthprovider.GrantDecision, error) {
			return oauthprovider.GrantDecision{UserID: grantUser, Scopes: []string{acmeScope}, Resource: grantResource}, nil
		}}
		x := newAccessEnv(t, e, oauthprovider.AccessRule(l.rule()), oauthprovider.WithGrant(grant))
		reg := x.register(t)

		// Removed between the code and its exchange: invalid_grant, never
		// invalid_target.
		code := x.codeFor(t, x.token, reg, acmeDocs)
		l.set(acmeDocs, bobAddress)
		if _, err := x.exchange(reg, code, ""); !errors.Is(err, oauthprovider.ErrInvalidGrant) {
			t.Fatalf("exchange after removal: %v", err)
		}
		if req, ok := l.last(oauthprovider.AccessStageCodeExchange); !ok || !slices.Equal(identifiers(req), []string{acmeDocs}) {
			t.Fatalf("exchange decision = %+v", req)
		}
		l.set(acmeDocs, alice, bobAddress)

		// Bob's code for both, exchanged for docs only: the rule sees what
		// the token will carry.
		bobReg := x.register(t)
		bobTok := must[oauthprovider.TokenResponse](t)(x.exchange(bobReg, x.codeFor(t, x.bobToken, bobReg, acmeDocs, acmeBilling), acmeDocs))
		if req, _ := l.last(oauthprovider.AccessStageCodeExchange); !slices.Equal(identifiers(req), []string{acmeDocs}) {
			t.Fatalf("narrowed exchange decision = %v", identifiers(req))
		}

		// A refresh after the person was removed from the resource.
		tok := must[oauthprovider.TokenResponse](t)(x.exchange(reg, x.codeFor(t, x.token, reg, acmeDocs), ""))
		tok = must[oauthprovider.TokenResponse](t)(x.refresh(reg, tok.RefreshToken))
		if req, ok := l.last(oauthprovider.AccessStageRefresh); !ok || !slices.Equal(identifiers(req), []string{acmeDocs}) {
			t.Fatalf("refresh decision = %+v", req)
		}
		l.set(acmeDocs, bobAddress)
		if _, err := x.refresh(reg, tok.RefreshToken); !errors.Is(err, oauthprovider.ErrInvalidGrant) {
			t.Fatalf("refresh after removal: %v", err)
		}
		// Bob, still on the list, refreshes.
		if _, err := x.refresh(bobReg, bobTok.RefreshToken); err != nil {
			t.Fatalf("bob's refresh: %v", err)
		}

		// An extension grant and IssueTokens for Alice and billing.
		ext := x.client(t, oauthprovider.ClientSpec{ClientMetadata: oauthprovider.ClientMetadata{GrantTypes: []string{grantType}, Scope: acmeScope}})
		grantUser, grantResource = x.user.ID, acmeBilling
		if _, err := x.op.Token(anon(x.a), oauthprovider.TokenRequest{GrantType: grantType, ClientID: ext.ClientID, ClientSecret: ext.Secret, ClientAuthMethod: oauthprovider.AuthMethodBasic}); !errors.Is(err, oauthprovider.ErrInvalidGrant) {
			t.Fatalf("extension grant for billing: %v", err)
		}
		if req, ok := l.last(oauthprovider.AccessStageExtensionGrant); !ok || !slices.Equal(identifiers(req), []string{acmeBilling}) {
			t.Fatalf("extension decision = %+v", req)
		}
		grantUser = x.bob.ID
		if _, err := x.op.Token(anon(x.a), oauthprovider.TokenRequest{GrantType: grantType, ClientID: ext.ClientID, ClientSecret: ext.Secret, ClientAuthMethod: oauthprovider.AuthMethodBasic}); err != nil {
			t.Fatalf("extension grant for bob: %v", err)
		}
		issue := oauthprovider.IssueRequest{GrantType: grantType, ClientID: ext.ClientID, UserID: x.user.ID, Scopes: []string{acmeScope}, Resource: acmeBilling}
		if _, err := x.op.IssueTokens(context.Background(), issue); !errors.Is(err, oauthprovider.ErrInvalidGrant) {
			t.Fatalf("IssueTokens for billing: %v", err)
		}
		if _, ok := l.last(oauthprovider.AccessStageIssueTokens); !ok {
			t.Fatal("IssueTokens did not ask the rule")
		}

		// client_credentials acts for nobody: never asked.
		m2m := x.client(t, oauthprovider.ClientSpec{ClientCredentialsScopes: []string{acmeScope}, ClientMetadata: oauthprovider.ClientMetadata{GrantTypes: []string{"client_credentials"}, Scope: acmeScope}})
		before := l.count()
		if _, err := x.op.Token(anon(x.a), oauthprovider.TokenRequest{GrantType: "client_credentials", Resource: acmeBilling, ClientID: m2m.ClientID, ClientSecret: m2m.Secret, ClientAuthMethod: oauthprovider.AuthMethodBasic}); err != nil {
			t.Fatalf("client_credentials: %v", err)
		}
		if l.count() != before {
			t.Fatal("client_credentials asked the rule")
		}
	})
}

// Tokens already issued: introspection and VerifyAccessToken ask the rule,
// so a person removed from a resource is cut off at once, a JWT access
// token for a resource and an opaque one alike.
//
//ds:def id=testoauthprovider-accessruletokencheck-8w4kd2mz owner=@khanakia stability=stable
func TestOAuthProvider_AccessRuleTokenCheck(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		l := newLists()
		var refuseAll bool
		rule := l.rule()
		x := newAccessEnv(t, e, oauthprovider.AccessRule(func(ctx context.Context, req oauthprovider.AccessRequest) error {
			if refuseAll && req.Stage == oauthprovider.AccessStageTokenCheck {
				return errors.New("removed")
			}
			return rule(ctx, req)
		}))
		reg := x.register(t)
		rs := x.client(t, oauthprovider.ClientSpec{IntrospectAny: true})
		introspect := func(token string) bool {
			return must[oauthprovider.Introspection](t)(x.op.Introspect(anon(x.a), oauthprovider.IntrospectRequest{Token: token, ClientID: rs.ClientID, ClientSecret: rs.Secret, ClientAuthMethod: oauthprovider.AuthMethodBasic})).Active
		}
		jwtTok := must[oauthprovider.TokenResponse](t)(x.exchange(reg, x.codeFor(t, x.token, reg, acmeDocs), ""))
		opaque := must[oauthprovider.TokenResponse](t)(x.exchange(reg, x.codeFor(t, x.token, reg), ""))
		if !introspect(jwtTok.AccessToken) || !introspect(jwtTok.RefreshToken) || !introspect(opaque.AccessToken) {
			t.Fatal("tokens inactive while allowed")
		}
		if req, ok := l.last(oauthprovider.AccessStageTokenCheck); !ok || req.User.User.ID != x.user.ID {
			t.Fatalf("token check decision = %+v", req)
		}
		l.set(acmeDocs, bobAddress)
		if introspect(jwtTok.AccessToken) || introspect(jwtTok.RefreshToken) {
			t.Fatal("a removed person's docs token is still active")
		}
		if _, err := x.op.VerifyAccessToken(context.Background(), jwtTok.AccessToken); !errors.Is(err, oauthprovider.ErrInvalidToken) {
			t.Fatalf("VerifyAccessToken after removal: %v", err)
		}
		refuseAll = true
		if introspect(opaque.AccessToken) {
			t.Fatal("an opaque token the rule refuses is still active")
		}
		if _, err := x.op.VerifyAccessToken(context.Background(), opaque.AccessToken); !errors.Is(err, oauthprovider.ErrInvalidToken) {
			t.Fatalf("VerifyAccessToken of a refused opaque token: %v", err)
		}
	})
}

// With ClientAccess and AccessRule both set, both must allow, ClientAccess
// first: a person it refuses never reaches the rule.
func TestOAuthProvider_AccessRuleWithClientAccess(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		l := newLists()
		var clientRefuses bool
		x := newAccessEnv(t, e, oauthprovider.AccessRule(l.rule()), oauthprovider.ClientAccess(func(context.Context, oauthprovider.Client, oauthprovider.AccessUser) error {
			if clientRefuses {
				return errors.New("not this client")
			}
			return nil
		}))
		reg := x.register(t)
		ctx := request(x.a, x.token)
		clientRefuses = true
		before := l.count()
		if _, err := x.op.Authorize(ctx, authzFor(reg, acmeDocs)); !errors.Is(err, oauthprovider.ErrNoAccess) || l.count() != before {
			t.Fatalf("ClientAccess refusal: %v, rule asked %d times", err, l.count()-before)
		}
		clientRefuses = false
		if _, err := x.op.Authorize(ctx, authzFor(reg, acmeBilling)); !errors.Is(err, oauthprovider.ErrNoAccess) {
			t.Fatalf("rule refusal with ClientAccess allowing: %v", err)
		}
		if path, _ := pageOf(t, must[oauthprovider.AuthorizeResult](t)(x.op.Authorize(ctx, authzFor(reg, acmeDocs)))); path != "/consent" {
			t.Fatalf("both allowing: %s", path)
		}
	})
}

// The audit log names the client, the person and the resources of a
// refusal: at the token endpoint, where nobody is signed in, the person is
// the subject; at consent the person is the actor.
//
//ds:def id=testoauthprovider-accessruleaudit-6r2nt8wy owner=@khanakia stability=stable
func TestOAuthProvider_AccessRuleAudit(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		l := newLists()
		x := newAccessEnv(t, e, oauthprovider.AccessRule(l.rule()), oauthprovider.NoAccessPage(acmeNoAccess))
		reg := x.register(t)
		code := x.codeFor(t, x.token, reg, acmeDocs)
		l.set(acmeDocs, bobAddress)
		if _, err := x.exchange(reg, code, ""); !errors.Is(err, oauthprovider.ErrInvalidGrant) {
			t.Fatalf("exchange after removal: %v", err)
		}
		// The test clock stands still, so events share an instant and the
		// newest-first order is the id's: each event is found by its facts.
		events := func(op auth.EndpointID) []audit.Event {
			return must[audit.Page](t)(x.au.Events(context.Background(), audit.Query{Op: op})).Events
		}
		refused := func(ev audit.Event) bool { return ev.ClientID != "" }
		tokenEvents := events(oauthprovider.EndpointToken)
		if len(tokenEvents) != 1 {
			t.Fatalf("token events = %+v", tokenEvents)
		}
		if ev := tokenEvents[0]; ev.OK || ev.Code != "oauthprovider.invalid_grant" || ev.ClientID != reg.ClientID || ev.Resources != acmeDocs || ev.SubjectID != x.user.ID || ev.ActorID != "" {
			t.Fatalf("token refusal event = %+v", ev)
		}
		// A successful exchange carries none of it.
		l.set(acmeDocs, alice)
		must[oauthprovider.TokenResponse](t)(x.exchange(reg, x.codeFor(t, x.token, reg, acmeDocs), ""))
		tokenEvents = events(oauthprovider.EndpointToken)
		if i := slices.IndexFunc(tokenEvents, func(ev audit.Event) bool { return ev.OK }); len(tokenEvents) != 2 || i < 0 || refused(tokenEvents[i]) || tokenEvents[i].SubjectID != "" {
			t.Fatalf("token events after a success = %+v", tokenEvents)
		}

		// Consent refused (prompt=consent asks again): the person is the
		// actor, not repeated as subject.
		_, consentQuery := pageOf(t, must[oauthprovider.AuthorizeResult](t)(x.op.Authorize(request(x.a, x.token), oauthprovider.AuthorizeRequest{
			ResponseType: "code", ClientID: reg.ClientID, RedirectURI: acmeCallback, Scope: "openid " + acmeScope, State: "st2",
			CodeChallenge: opChallenge(opVerifier), CodeChallengeMethod: "S256", Resource: acmeDocs, Prompt: "consent"})))
		l.set(acmeDocs, bobAddress)
		must[oauthprovider.AuthorizeResult](t)(x.op.Consent(request(x.a, x.token), oauthprovider.ConsentRequest{Query: consentQuery, Accept: true}))
		consents := events(oauthprovider.EndpointConsent)
		i := slices.IndexFunc(consents, refused)
		if i < 0 {
			t.Fatalf("no consent refusal among %+v", consents)
		}
		if ev := consents[i]; ev.ActorID != x.user.ID || ev.SubjectID != "" || ev.ClientID != reg.ClientID || ev.Resources != acmeDocs {
			t.Fatalf("consent refusal event = %+v", ev)
		}
	})
}

// RevokeUserForResource ends one person's tokens for one resource at every
// client, and nothing else: the person's tokens for another resource and
// another person's for the same one stay active.
//
//ds:def id=testoauthprovider-revokeuserforresource-4p7ck3vn owner=@khanakia stability=stable
func TestOAuthProvider_RevokeUserForResource(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newAccessEnv(t, e)
		first, second := x.register(t), x.register(t)
		billing := must[oauthprovider.TokenResponse](t)(x.exchange(first, x.codeFor(t, x.bobToken, first, acmeBilling), ""))
		both := must[oauthprovider.TokenResponse](t)(x.exchange(second, x.codeFor(t, x.bobToken, second, acmeDocs, acmeBilling), ""))
		docs := must[oauthprovider.TokenResponse](t)(x.exchange(first, x.codeFor(t, x.bobToken, first, acmeDocs), ""))
		aliceClient := x.register(t)
		aliceDocs := must[oauthprovider.TokenResponse](t)(x.exchange(aliceClient, x.codeFor(t, x.token, aliceClient, acmeDocs), ""))

		ctx := context.Background()
		n, err := x.op.RevokeUserForResource(ctx, oauthprovider.RevokeResourceRequest{UserID: x.bob.ID, Resource: acmeBilling})
		if err != nil || n != 2 {
			t.Fatalf("revoke = %d, %v; want the billing token and the one for both", n, err)
		}
		for name, tok := range map[string]string{"billing": billing.AccessToken, "both": both.AccessToken} {
			if _, err := x.op.VerifyAccessToken(ctx, tok); !errors.Is(err, oauthprovider.ErrInvalidToken) {
				t.Fatalf("%s token after revoke: %v", name, err)
			}
		}
		if _, err := x.refresh(first, billing.RefreshToken); !errors.Is(err, oauthprovider.ErrInvalidGrant) {
			t.Fatalf("refresh of a revoked billing token: %v", err)
		}
		for name, tok := range map[string]string{"bob's docs": docs.AccessToken, "alice's docs": aliceDocs.AccessToken} {
			if _, err := x.op.VerifyAccessToken(ctx, tok); err != nil {
				t.Fatalf("%s token after revoke: %v", name, err)
			}
		}
		if n, err := x.op.RevokeUserForResource(ctx, oauthprovider.RevokeResourceRequest{UserID: x.bob.ID, Resource: acmeBilling}); err != nil || n != 0 {
			t.Fatalf("second revoke = %d, %v", n, err)
		}
		if _, err := x.op.RevokeUserForResource(ctx, oauthprovider.RevokeResourceRequest{UserID: x.bob.ID}); !errors.Is(err, oauthprovider.ErrNoResource) {
			t.Fatalf("no resource: %v", err)
		}
		if _, err := x.op.RevokeUserForResource(ctx, oauthprovider.RevokeResourceRequest{UserID: "usr_missing", Resource: acmeDocs}); !errors.Is(err, auth.ErrUserNotFound) {
			t.Fatalf("unknown user: %v", err)
		}
	})
}

// Every database call of a refresh and an introspection under AccessRule
// (the person, their addresses, the resources), failed in turn, reaches the
// caller: a failed read is an error, never a refusal or an inactive token.
func TestOAuthProvider_AccessRuleFaults(t *testing.T) {
	for _, step := range []string{"refresh", "introspect"} {
		t.Run(step, func(t *testing.T) {
			sweepFaults(t, func(t *testing.T, e *faultEnv) func(ctx context.Context) error {
				x := newAccessEnv(t, e.env, oauthprovider.AccessRule(newLists().rule()))
				reg := x.register(t)
				rs := x.client(t, oauthprovider.ClientSpec{IntrospectAny: true})
				tok := must[oauthprovider.TokenResponse](t)(x.exchange(reg, x.codeFor(t, x.token, reg, acmeDocs), ""))
				return func(ctx context.Context) error {
					if step == "refresh" {
						_, err := x.op.Token(ctx, oauthprovider.TokenRequest{GrantType: "refresh_token", RefreshToken: tok.RefreshToken, ClientID: reg.ClientID, ClientAuthMethod: oauthprovider.AuthMethodNone})
						return err
					}
					res, err := x.op.Introspect(ctx, oauthprovider.IntrospectRequest{Token: tok.AccessToken, ClientID: rs.ClientID, ClientSecret: rs.Secret, ClientAuthMethod: oauthprovider.AuthMethodBasic})
					if err == nil && !res.Active {
						t.Error("a failed read answered inactive")
					}
					return err
				}
			})
		})
	}
}

// Every database call RevokeUserForResource makes, failed in turn, reaches
// the caller, and the transaction leaves nothing half revoked.
func TestOAuthProvider_RevokeUserForResourceFaults(t *testing.T) {
	sweepFaults(t, func(t *testing.T, e *faultEnv) func(ctx context.Context) error {
		x := newAccessEnv(t, e.env)
		first, second := x.register(t), x.register(t)
		one := must[oauthprovider.TokenResponse](t)(x.exchange(first, x.codeFor(t, x.bobToken, first, acmeBilling), ""))
		must[oauthprovider.TokenResponse](t)(x.exchange(second, x.codeFor(t, x.bobToken, second, acmeBilling), ""))
		return func(ctx context.Context) error {
			_, err := x.op.RevokeUserForResource(ctx, oauthprovider.RevokeResourceRequest{UserID: x.bob.ID, Resource: acmeBilling})
			if err != nil {
				if _, verr := x.op.VerifyAccessToken(context.Background(), one.AccessToken); verr != nil {
					t.Errorf("a failed revoke left the token revoked: %v", verr)
				}
			}
			return err
		}
	})
}
