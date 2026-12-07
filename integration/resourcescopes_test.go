package integration

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/ubgo/auth/plugin/oauthprovider"
)

// The ResourceScopePolicy setup: two MCP servers declared in code, docs
// serving docs:read and docs:write and billing serving billing:read, a
// provider that supports a scope neither serves (admin), and connectors that
// register themselves.
const (
	scopeDocs    = "https://docs.example.com/mcp"
	scopeBilling = "https://billing.example.com/mcp"
	scopeCB      = "http://127.0.0.1:3000/cb"
)

// scopeEnv is the provider of the ResourceScopePolicy tests.
type scopeEnv struct{ opEnv }

func newScopeEnv(t *testing.T, e *env, opts ...oauthprovider.Option) scopeEnv {
	t.Helper()
	base := []oauthprovider.Option{
		oauthprovider.Scopes("openid", "profile", "email", "offline_access", "docs:read", "docs:write", "billing:read", "admin"),
		oauthprovider.ProtectedResource(scopeDocs, "docs:read", "docs:write"), oauthprovider.ProtectedResource(scopeBilling, "billing:read"),
		oauthprovider.MCP(), oauthprovider.RegistrationDefaultResources(scopeDocs, scopeBilling),
	}
	return scopeEnv{newOPEnv(t, e, append(base, opts...)...)}
}

// register is a self-registered connector; scope is its registered scope
// ("" asks for none, so any supported scope may be requested).
func (x scopeEnv) register(t *testing.T, scope string) oauthprovider.Registration {
	t.Helper()
	return must[oauthprovider.Registration](t)(x.op.Register(anon(x.a), oauthprovider.ClientMetadata{Name: "Agent", RedirectURIs: []string{scopeCB}, AuthMethod: oauthprovider.AuthMethodNone, ApplicationType: "native", Scope: scope}))
}

// authz is reg's authorization request for scope and resources.
func (x scopeEnv) authz(reg oauthprovider.Registration, scope string, resources ...string) oauthprovider.AuthorizeRequest {
	return oauthprovider.AuthorizeRequest{ResponseType: "code", ClientID: reg.ClientID, RedirectURI: scopeCB, Scope: scope, State: "st",
		CodeChallenge: opChallenge(opVerifier), CodeChallengeMethod: "S256", Resource: strings.Join(resources, " ")}
}

// consentPage runs authorize up to the consent page and returns its query.
func (x scopeEnv) consentPage(t *testing.T, in oauthprovider.AuthorizeRequest) url.Values {
	t.Helper()
	res, err := x.op.Authorize(request(x.a, x.token), in)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	u := must[*url.URL](t)(url.Parse(res.RedirectTo))
	if u.Path != "/consent" {
		t.Fatalf("no consent page: %s", res.RedirectTo)
	}
	return u.Query()
}

// grant runs authorize, accepts the consent page with answer ("" accepts
// what it shows), and exchanges the code.
func (x scopeEnv) grant(t *testing.T, reg oauthprovider.Registration, in oauthprovider.AuthorizeRequest, answer string) (oauthprovider.TokenResponse, error) {
	t.Helper()
	ctx := request(x.a, x.token)
	res, err := x.op.Authorize(ctx, in)
	if err != nil {
		return oauthprovider.TokenResponse{}, err
	}
	if u := must[*url.URL](t)(url.Parse(res.RedirectTo)); u.Path == "/consent" {
		if res, err = x.op.Consent(ctx, oauthprovider.ConsentRequest{Query: u.RawQuery, Accept: true, Scope: answer}); err != nil {
			return oauthprovider.TokenResponse{}, err
		}
	}
	code := must[*url.URL](t)(url.Parse(res.RedirectTo)).Query().Get("code")
	if code == "" {
		t.Fatalf("no code: %s", res.RedirectTo)
	}
	return x.op.Token(anon(x.a), oauthprovider.TokenRequest{GrantType: "authorization_code", Code: code, RedirectURI: scopeCB, CodeVerifier: opVerifier, ClientID: reg.ClientID, ClientAuthMethod: oauthprovider.AuthMethodNone})
}

// refreshScope rotates a refresh token, asking for scope ("" keeps the
// grant's).
func (x scopeEnv) refreshScope(reg oauthprovider.Registration, rt, scope string) (oauthprovider.TokenResponse, error) {
	return x.op.Token(anon(x.a), oauthprovider.TokenRequest{GrantType: "refresh_token", RefreshToken: rt, Scope: scope, ClientID: reg.ClientID, ClientAuthMethod: oauthprovider.AuthMethodNone})
}

// Without ResourceScopePolicy nothing changes: a scope declared in code is
// advertised but not enforced, so a docs token can carry a scope docs never
// serves; a registry row's list narrows every scope, user scopes included.
// ds:def id=testoauthprovider-resourcescopesdefaultunchanged-6xu9wq3d owner=@khanakia stability=stable
func TestOAuthProvider_ResourceScopesDefaultUnchanged(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newScopeEnv(t, e)
		reg := x.register(t, "")
		tok := must[oauthprovider.TokenResponse](t)(x.grant(t, reg, x.authz(reg, "openid offline_access docs:read billing:read admin", scopeDocs), ""))
		if tok.Scope != "openid offline_access docs:read billing:read admin" {
			t.Fatalf("default = %q", tok.Scope)
		}
		must[oauthprovider.Resource](t)(x.op.CreateResource(context.Background(), oauthprovider.Resource{Identifier: scopeBilling, AllowedScopes: []string{"billing:read"}}))
		tok = must[oauthprovider.TokenResponse](t)(x.grant(t, reg, x.authz(reg, "openid offline_access billing:read", scopeBilling), ""))
		if tok.Scope != "billing:read" || tok.RefreshToken != "" {
			t.Fatalf("registry row = %q refresh %v", tok.Scope, tok.RefreshToken != "")
		}
		if _, err := x.grant(t, reg, x.authz(reg, "nope docs:read", scopeDocs), ""); !errors.Is(err, oauthprovider.ErrInvalidScope) {
			t.Fatalf("unknown scope: %v", err)
		}
	})
}

// With the zero rules a request for a resource gets only what it serves:
// user scopes beside them, anything else refused (unknown, unserved, another
// resource's, another case), a request naming no served scope refused, and
// duplicates folded.
func TestOAuthProvider_ResourceScopesRefuse(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newScopeEnv(t, e, oauthprovider.ResourceScopePolicy(oauthprovider.ResourceScopeRules{}))
		reg := x.register(t, "")
		tok := must[oauthprovider.TokenResponse](t)(x.grant(t, reg, x.authz(reg, "openid offline_access docs:read docs:read", scopeDocs), ""))
		if tok.Scope != "openid offline_access docs:read" || tok.RefreshToken == "" || tok.IDToken == "" {
			t.Fatalf("served = %q refresh %v id %v", tok.Scope, tok.RefreshToken != "", tok.IDToken != "")
		}
		for name, scope := range map[string]string{
			"another resource's": "docs:read billing:read",
			"served by none":     "docs:read admin",
			"unknown":            "docs:read nope",
			"other case":         "DOCS:READ",
			"user scopes only":   "openid offline_access",
			"user scope cased":   "docs:read OPENID",
		} {
			if _, err := x.grant(t, reg, x.authz(reg, scope, scopeDocs), ""); !errors.Is(err, oauthprovider.ErrInvalidScope) {
				t.Errorf("%s (%q): %v", name, scope, err)
			}
		}
		// No resource: the provider's scopes as before.
		tok = must[oauthprovider.TokenResponse](t)(x.grant(t, reg, x.authz(reg, "openid admin"), ""))
		if tok.Scope != "openid admin" {
			t.Fatalf("no resource = %q", tok.Scope)
		}
	})
}

// A request for several resources gets only the scopes every one of them
// serves: a resource that serves another's scope cannot carry it onto that
// resource's token (without the option it can, which the first half pins).
// ds:def id=testoauthprovider-resourcescopesmultiresource-8n2sy4rf owner=@khanakia stability=stable
func TestOAuthProvider_ResourceScopesMultiResource(t *testing.T) {
	for _, on := range []bool{false, true} {
		eachEngine(t, func(t *testing.T, e *env) {
			var opts []oauthprovider.Option
			if on {
				opts = append(opts, oauthprovider.ResourceScopePolicy(oauthprovider.ResourceScopeRules{Unserved: oauthprovider.ScopeDrop}))
			}
			x := newScopeEnv(t, e, opts...)
			ctx := context.Background()
			// billing's row serves admin, which docs (declared in code with
			// docs:read and docs:write) does not; the smuggling attempt asks
			// for docs and billing at once to get admin onto a token whose
			// audience includes docs.
			must[oauthprovider.Resource](t)(x.op.CreateResource(ctx, oauthprovider.Resource{Identifier: scopeBilling, AllowedScopes: []string{"billing:read", "admin", "openid", "offline_access"}}))
			reg := x.register(t, "")
			tok, err := x.grant(t, reg, x.authz(reg, "openid offline_access admin docs:read", scopeDocs, scopeBilling), "")
			if !on {
				// Today: docs declares no enforced list, billing's row lets
				// admin through, so a token whose audience includes docs
				// carries admin, which docs does not serve.
				if err != nil || !strings.Contains(tok.Scope, "admin") {
					t.Fatalf("default multi-resource = %q %v", tok.Scope, err)
				}
				return
			}
			if !errors.Is(err, oauthprovider.ErrInvalidScope) {
				t.Fatalf("nothing served by both = %q %v", tok.Scope, err)
			}
			// A scope both serve is granted; one only billing serves is not.
			must[oauthprovider.Resource](t)(x.op.PatchResource(ctx, scopeBilling, oauthprovider.ResourcePatch{AllowedScopes: &[]string{"billing:read", "docs:read", "admin"}}))
			tok = must[oauthprovider.TokenResponse](t)(x.grant(t, reg, x.authz(reg, "openid offline_access admin docs:read billing:read", scopeDocs, scopeBilling), ""))
			if tok.Scope != "openid offline_access docs:read" {
				t.Fatalf("both = %q", tok.Scope)
			}
		})
	}
}

// The consent page is shown the scopes as granted, and its answer can only
// narrow them: a scope outside them is refused even when the provider and
// the client allow it, and an answer that leaves no served scope is refused.
// ds:def id=testoauthprovider-resourcescopesconsentanswer-g83vbgct owner=@khanakia stability=stable
func TestOAuthProvider_ResourceScopesConsentAnswer(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newScopeEnv(t, e, oauthprovider.ResourceScopePolicy(oauthprovider.ResourceScopeRules{Unserved: oauthprovider.ScopeDrop}))
		reg := x.register(t, "")
		in := x.authz(reg, "openid offline_access docs:read billing:read admin", scopeDocs)
		if got := x.consentPage(t, in).Get("scope"); got != "openid offline_access docs:read" {
			t.Fatalf("consent page scope = %q", got)
		}
		ctx := request(x.a, x.token)
		page := must[oauthprovider.AuthorizeResult](t)(x.op.Authorize(ctx, in))
		query := must[*url.URL](t)(url.Parse(page.RedirectTo)).RawQuery
		for name, answer := range map[string]string{
			"dropped scope":        "openid docs:read billing:read",
			"served but not asked": "docs:read docs:write",
			"another case":         "DOCS:READ",
			"no served scope left": "openid offline_access",
		} {
			// Refused by the consent answer itself, before any code exists.
			if _, err := x.op.Consent(ctx, oauthprovider.ConsentRequest{Query: query, Accept: true, Scope: answer}); !errors.Is(err, oauthprovider.ErrInvalidScope) {
				t.Errorf("%s (%q): %v", name, answer, err)
			}
		}
		tok := must[oauthprovider.TokenResponse](t)(x.grant(t, reg, in, "docs:read offline_access"))
		if tok.Scope != "docs:read offline_access" {
			t.Fatalf("narrowed answer = %q", tok.Scope)
		}
	})
}

// ScopeDrop leaves out what is not served and grants the rest; with
// nothing served left the fallback decides: refused, or every scope the
// resource serves that the client may ask for, shown on the consent page.
// ds:def id=testoauthprovider-resourcescopesdropandfallback-6z49s2q6 owner=@khanakia stability=stable
func TestOAuthProvider_ResourceScopesDropAndFallback(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newScopeEnv(t, e, oauthprovider.ResourceScopePolicy(oauthprovider.ResourceScopeRules{Unserved: oauthprovider.ScopeDrop}))
		reg := x.register(t, "")
		tok := must[oauthprovider.TokenResponse](t)(x.grant(t, reg, x.authz(reg, "nope DOCS:READ docs:read billing:read admin offline_access docs:read", scopeDocs), ""))
		if tok.Scope != "docs:read offline_access" {
			t.Fatalf("dropped = %q", tok.Scope)
		}
		if _, err := x.grant(t, reg, x.authz(reg, "openid offline_access billing:read", scopeDocs), ""); !errors.Is(err, oauthprovider.ErrInvalidScope) {
			t.Fatalf("nothing served, no fallback: %v", err)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		f := newScopeEnv(t, e, oauthprovider.ResourceScopePolicy(oauthprovider.ResourceScopeRules{Unserved: oauthprovider.ScopeDrop, Fallback: oauthprovider.ScopeFallbackServed}))
		open := f.register(t, "")
		in := f.authz(open, "openid offline_access billing:read", scopeDocs)
		if got := f.consentPage(t, in).Get("scope"); got != "openid offline_access docs:read docs:write" {
			t.Fatalf("fallback consent page = %q", got)
		}
		tok := must[oauthprovider.TokenResponse](t)(f.grant(t, open, in, ""))
		if tok.Scope != "openid offline_access docs:read docs:write" {
			t.Fatalf("fallback = %q", tok.Scope)
		}
		// The fallback stays within the client's registered scope.
		narrow := f.register(t, "openid offline_access docs:read")
		tok = must[oauthprovider.TokenResponse](t)(f.grant(t, narrow, f.authz(narrow, "", scopeDocs), ""))
		if tok.Scope != "openid offline_access docs:read" {
			t.Fatalf("registered scope = %q", tok.Scope)
		}
		tok = must[oauthprovider.TokenResponse](t)(f.grant(t, narrow, f.authz(narrow, "openid", scopeDocs), ""))
		if tok.Scope != "openid docs:read" {
			t.Fatalf("fallback within the registration = %q", tok.Scope)
		}
		// A client registered for no served scope still gets none.
		none := f.register(t, "openid offline_access")
		if _, err := f.grant(t, none, f.authz(none, "openid", scopeDocs), ""); !errors.Is(err, oauthprovider.ErrInvalidScope) {
			t.Fatalf("fallback beyond the registration: %v", err)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		// Under ScopeRefuse the fallback still serves a request that named
		// nothing to refuse.
		r := newScopeEnv(t, e, oauthprovider.ResourceScopePolicy(oauthprovider.ResourceScopeRules{Fallback: oauthprovider.ScopeFallbackServed}))
		rr := r.register(t, "")
		tok := must[oauthprovider.TokenResponse](t)(r.grant(t, rr, r.authz(rr, "offline_access", scopeBilling), ""))
		if tok.Scope != "offline_access billing:read" {
			t.Fatalf("refuse + fallback = %q", tok.Scope)
		}
		if _, err := r.grant(t, rr, r.authz(rr, "offline_access admin", scopeBilling), ""); !errors.Is(err, oauthprovider.ErrInvalidScope) {
			t.Fatalf("refuse before fallback: %v", err)
		}
	})
}

// UserScopesListed treats user scopes like any other: a list without
// offline_access gets no refresh token, one that names it does.
func TestOAuthProvider_ResourceScopesUserScopesListed(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newScopeEnv(t, e, oauthprovider.ResourceScopePolicy(oauthprovider.ResourceScopeRules{UserScopes: oauthprovider.UserScopesListed, Unserved: oauthprovider.ScopeDrop}))
		reg := x.register(t, "")
		tok := must[oauthprovider.TokenResponse](t)(x.grant(t, reg, x.authz(reg, "openid offline_access docs:read", scopeDocs), ""))
		if tok.Scope != "docs:read" || tok.RefreshToken != "" || tok.IDToken != "" {
			t.Fatalf("listed, not named = %q", tok.Scope)
		}
		must[oauthprovider.Resource](t)(x.op.CreateResource(context.Background(), oauthprovider.Resource{Identifier: scopeDocs, AllowedScopes: []string{"docs:read", "offline_access"}}))
		tok = must[oauthprovider.TokenResponse](t)(x.grant(t, reg, x.authz(reg, "openid offline_access docs:read", scopeDocs), ""))
		if tok.Scope != "offline_access docs:read" || tok.RefreshToken == "" {
			t.Fatalf("listed, named = %q", tok.Scope)
		}
	})
}

// The code exchange and every refresh narrow to what the resource serves
// now and never add a scope: a list widened after the grant gives the grant
// nothing, a refresh asking for more is refused, the fallback never applies,
// and a refresh left with no served scope is invalid_scope without burning
// the token.
// ds:def id=testoauthprovider-resourcescopesneverwiden-vedk8jwu owner=@khanakia stability=stable
func TestOAuthProvider_ResourceScopesNeverWiden(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newScopeEnv(t, e, oauthprovider.ResourceScopePolicy(oauthprovider.ResourceScopeRules{Unserved: oauthprovider.ScopeDrop, Fallback: oauthprovider.ScopeFallbackServed}))
		ctx := context.Background()
		reg := x.register(t, "")
		// Narrowed between authorize and the code exchange.
		must[oauthprovider.Resource](t)(x.op.CreateResource(ctx, oauthprovider.Resource{Identifier: scopeDocs, AllowedScopes: []string{"docs:read", "docs:write"}}))
		in := x.authz(reg, "offline_access docs:read docs:write", scopeDocs)
		res := must[oauthprovider.AuthorizeResult](t)(x.op.Authorize(request(x.a, x.token), in))
		q := must[*url.URL](t)(url.Parse(res.RedirectTo)).RawQuery
		res = must[oauthprovider.AuthorizeResult](t)(x.op.Consent(request(x.a, x.token), oauthprovider.ConsentRequest{Query: q, Accept: true}))
		code := must[*url.URL](t)(url.Parse(res.RedirectTo)).Query().Get("code")
		must[oauthprovider.Resource](t)(x.op.PatchResource(ctx, scopeDocs, oauthprovider.ResourcePatch{AllowedScopes: &[]string{"docs:read"}}))
		tok := must[oauthprovider.TokenResponse](t)(x.op.Token(anon(x.a), oauthprovider.TokenRequest{GrantType: "authorization_code", Code: code, RedirectURI: scopeCB, CodeVerifier: opVerifier, ClientID: reg.ClientID, ClientAuthMethod: oauthprovider.AuthMethodNone}))
		if tok.Scope != "offline_access docs:read" {
			t.Fatalf("exchange after narrowing = %q", tok.Scope)
		}
		// Widened after the grant: the refresh keeps the grant's scopes.
		must[oauthprovider.Resource](t)(x.op.PatchResource(ctx, scopeDocs, oauthprovider.ResourcePatch{AllowedScopes: &[]string{"docs:read", "docs:write", "admin"}}))
		tok = must[oauthprovider.TokenResponse](t)(x.refreshScope(reg, tok.RefreshToken, ""))
		if tok.Scope != "offline_access docs:read" {
			t.Fatalf("refresh after widening = %q", tok.Scope)
		}
		for _, scope := range []string{"docs:read docs:write", "admin", "offline_access docs:read openid"} {
			if _, err := x.refreshScope(reg, tok.RefreshToken, scope); !errors.Is(err, oauthprovider.ErrInvalidScope) {
				t.Errorf("refresh asking %q: %v", scope, err)
			}
		}
		// Narrowing a refresh to user scopes only leaves nothing served:
		// refused, never filled from the fallback.
		if _, err := x.refreshScope(reg, tok.RefreshToken, "offline_access"); !errors.Is(err, oauthprovider.ErrInvalidScope) {
			t.Fatalf("refresh with nothing served: %v", err)
		}
		// The list no longer serves the grant: refused, the token kept.
		must[oauthprovider.Resource](t)(x.op.PatchResource(ctx, scopeDocs, oauthprovider.ResourcePatch{AllowedScopes: &[]string{"docs:write"}}))
		if _, err := x.refreshScope(reg, tok.RefreshToken, ""); !errors.Is(err, oauthprovider.ErrInvalidScope) {
			t.Fatalf("refresh of an unserved grant: %v", err)
		}
		must[oauthprovider.Resource](t)(x.op.PatchResource(ctx, scopeDocs, oauthprovider.ResourcePatch{AllowedScopes: &[]string{"docs:read"}}))
		if tok = must[oauthprovider.TokenResponse](t)(x.refreshScope(reg, tok.RefreshToken, "")); tok.Scope != "offline_access docs:read" {
			t.Fatalf("refresh after the list came back = %q", tok.Scope)
		}
	})
}

// CheckScopes (the device and back-channel modules) decides as authorize
// does under the rules.
func TestOAuthProvider_ResourceScopesCheckScopes(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		x := newScopeEnv(t, e, oauthprovider.ResourceScopePolicy(oauthprovider.ResourceScopeRules{Unserved: oauthprovider.ScopeDrop, Fallback: oauthprovider.ScopeFallbackServed}))
		reg := x.register(t, "")
		cl := must[oauthprovider.Client](t)(x.op.Client(context.Background(), reg.ClientID))
		got := must[[]string](t)(x.op.CheckScopes(context.Background(), cl, []string{"billing:read", "offline_access", "nope"}, scopeDocs))
		if strings.Join(got, " ") != "offline_access docs:read docs:write" {
			t.Fatalf("CheckScopes = %v", got)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		r := newScopeEnv(t, e, oauthprovider.ResourceScopePolicy(oauthprovider.ResourceScopeRules{}))
		rr := r.register(t, "")
		rcl := must[oauthprovider.Client](t)(r.op.Client(context.Background(), rr.ClientID))
		if _, err := r.op.CheckScopes(context.Background(), rcl, []string{"billing:read"}, scopeDocs); !errors.Is(err, oauthprovider.ErrInvalidScope) {
			t.Fatalf("CheckScopes refuse: %v", err)
		}
	})
}

// Every database call of an authorization and a refresh under the rules
// (the resource rows, the client links), failed in turn, reaches the
// caller: a failed read is an error, never a narrower or wider grant.
func TestOAuthProvider_ResourceScopesFaults(t *testing.T) {
	rules := oauthprovider.ResourceScopePolicy(oauthprovider.ResourceScopeRules{Unserved: oauthprovider.ScopeDrop, Fallback: oauthprovider.ScopeFallbackServed})
	t.Run("authorize", func(t *testing.T) {
		sweepFaults(t, func(t *testing.T, fe *faultEnv) func(ctx context.Context) error {
			x := newScopeEnv(t, fe.env, rules)
			reg := x.register(t, "")
			in := x.authz(reg, "openid billing:read", scopeDocs)
			return func(context.Context) error {
				_, err := x.op.Authorize(request(x.a, x.token), in)
				return err
			}
		})
	})
	t.Run("refresh", func(t *testing.T) {
		sweepFaults(t, func(t *testing.T, fe *faultEnv) func(ctx context.Context) error {
			x := newScopeEnv(t, fe.env, rules)
			reg := x.register(t, "")
			tok := must[oauthprovider.TokenResponse](t)(x.grant(t, reg, x.authz(reg, "offline_access docs:read", scopeDocs), ""))
			return func(ctx context.Context) error {
				_, err := x.op.Token(ctx, oauthprovider.TokenRequest{GrantType: "refresh_token", RefreshToken: tok.RefreshToken, ClientID: reg.ClientID, ClientAuthMethod: oauthprovider.AuthMethodNone})
				return err
			}
		})
	})
}
