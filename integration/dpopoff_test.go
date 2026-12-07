package integration

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/jwt"
	"github.com/ubgo/auth/plugin/oauthprovider"
)

// dpopOffMCP is the MCP server the DisableDPoP tests issue tokens for, and
// dpopOffStrict a resource that requires DPoP.
const (
	dpopOffMCP    = "https://mcp.example.com/mcp"
	dpopOffStrict = "https://strict.example.com/api"
	dpopOffScopes = "openid offline_access mcp:tools"
)

// dpopOffOptions are the provider options both DisableDPoP tests share.
func dpopOffOptions(extra ...oauthprovider.Option) []oauthprovider.Option {
	return append([]oauthprovider.Option{
		oauthprovider.Scopes("openid", "offline_access", "mcp:tools"), oauthprovider.ProtectedResource(dpopOffMCP, "mcp:tools"),
		oauthprovider.RegistrationDefaultResources(dpopOffMCP),
	}, extra...)
}

// getDoc reads a JSON document from the provider's handler.
func getDoc(t *testing.T, url string) map[string]any {
	t.Helper()
	res := must[*http.Response](t)(http.Get(url))
	defer res.Body.Close()
	var doc map[string]any
	if err := json.NewDecoder(res.Body).Decode(&doc); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d %v", url, res.StatusCode, err)
	}
	return doc
}

// TestOAuthProvider_DisableDPoP: with DisableDPoP the provider does not
// support DPoP. Discovery and the resource's metadata advertise none; a
// registration asking for dpop_bound_access_tokens is registered without
// it; dpop_jkt at authorize and a proof at the token endpoint are ignored,
// so the client gets Bearer tokens (refresh included) that a ResourceGuard
// MCP server accepts; and the app's own code cannot require or bind DPoP.
// Without the option the same discovery advertises DPoP, as before.
//
//ds:def id=testoauthprovider-disabledpop-8kq3wv5n owner=@khanakia stability=stable
func TestOAuthProvider_DisableDPoP(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		o := newOPEnv(t, e, dpopOffOptions(oauthprovider.MCP(), oauthprovider.DisableDPoP())...)
		srv := httptest.NewServer(o.op.Handler())
		t.Cleanup(srv.Close)
		for _, path := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server", "/.well-known/oauth-protected-resource/mcp"} {
			if doc := getDoc(t, srv.URL+path); doc["dpop_signing_alg_values_supported"] != nil {
				t.Fatalf("%s advertises DPoP: %v", path, doc["dpop_signing_alg_values_supported"])
			}
		}

		// Registration, dynamic or from Go, keeps no DPoP flag.
		meta := oauthprovider.ClientMetadata{Name: "Tool", RedirectURIs: []string{opRedirect}, AuthMethod: oauthprovider.AuthMethodNone, DPoPBoundAccessTokens: true}
		dyn := must[oauthprovider.Registration](t)(o.op.Register(anon(o.a), meta))
		stored := must[oauthprovider.Client](t)(o.op.Client(ctx, dyn.ClientID))
		if dyn.DPoPBoundAccessTokens || stored.DPoPBoundAccessTokens {
			t.Fatalf("dynamic registration kept dpop_bound_access_tokens: answer %v, stored %v", dyn.DPoPBoundAccessTokens, stored.DPoPBoundAccessTokens)
		}
		reg := o.client(t, oauthprovider.ClientSpec{SkipConsent: true, ClientMetadata: oauthprovider.ClientMetadata{DPoPBoundAccessTokens: true}})
		if reg.DPoPBoundAccessTokens {
			t.Fatal("CreateClient kept dpop_bound_access_tokens")
		}

		// dpop_jkt names one key, the proof is of another: both ignored.
		key, other := newDPoPKey(t, e.clock.Now), newDPoPKey(t, e.clock.Now)
		in := authzReq(reg.ClientID)
		in.Scope, in.Resource, in.DPoPJKT = dpopOffScopes, dpopOffMCP, key.jkt
		req := exchange(reg, o.code(t, in), opVerifier)
		req.DPoPProof = other.proof(t, "POST", testBaseURL+"/oauth2/token", "", 0, nil)
		tok := must[oauthprovider.TokenResponse](t)(o.op.Token(anon(o.a), req))
		if tok.TokenType != "Bearer" {
			t.Fatalf("token type with a proof = %s", tok.TokenType)
		}
		intro := must[oauthprovider.Introspection](t)(o.op.Introspect(anon(o.a), oauthprovider.IntrospectRequest{Token: tok.AccessToken, ClientID: reg.ClientID, ClientSecret: reg.Secret, ClientAuthMethod: oauthprovider.AuthMethodBasic}))
		if intro.Confirmation != nil {
			t.Fatalf("a token bound while DPoP is off: %+v", intro.Confirmation)
		}
		keys := jwt.KeysFromJWKS(o.jw.PublicKeys())
		guard := oauthprovider.ResourceGuard{Issuer: testBaseURL, Audience: dpopOffMCP, Now: e.clock.Now, Scopes: []string{"mcp:tools"},
			Keys: func(kid string) (crypto.PublicKey, bool) { k, ok := keys[kid]; return k, ok }}
		mcp := httptest.NewServer(guard.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })))
		t.Cleanup(mcp.Close)
		call := must[*http.Request](t)(http.NewRequest(http.MethodPost, mcp.URL, nil))
		call.Header.Set("Authorization", "Bearer "+tok.AccessToken)
		if res := must[*http.Response](t)(http.DefaultClient.Do(call)); res.StatusCode != http.StatusNoContent {
			t.Fatalf("the MCP server refused the token: %d", res.StatusCode)
		}
		refreshed := must[oauthprovider.TokenResponse](t)(o.op.Token(anon(o.a), oauthprovider.TokenRequest{GrantType: "refresh_token", RefreshToken: tok.RefreshToken,
			ClientID: reg.ClientID, ClientSecret: reg.Secret, ClientAuthMethod: oauthprovider.AuthMethodBasic, DPoPProof: other.proof(t, "POST", testBaseURL+"/oauth2/token", "", 0, nil)}))
		if refreshed.TokenType != "Bearer" {
			t.Fatalf("refreshed token type = %s", refreshed.TokenType)
		}

		// The app's own code cannot require or bind DPoP.
		yes := true
		if _, err := o.op.CreateResource(ctx, oauthprovider.Resource{Identifier: dpopOffStrict, DPoPRequired: true}); !errors.Is(err, oauthprovider.ErrDPoPDisabled) {
			t.Fatalf("CreateResource with DPoPRequired: %v", err)
		}
		if err := o.op.SeedResources(ctx, oauthprovider.SeedMerge, oauthprovider.ResourceSeed{Identifier: dpopOffStrict, ResourcePatch: oauthprovider.ResourcePatch{DPoPRequired: &yes}}); !errors.Is(err, oauthprovider.ErrDPoPDisabled) {
			t.Fatalf("SeedResources with DPoPRequired: %v", err)
		}
		must[oauthprovider.Resource](t)(o.op.CreateResource(ctx, oauthprovider.Resource{Identifier: dpopOffStrict}))
		if _, err := o.op.PatchResource(ctx, dpopOffStrict, oauthprovider.ResourcePatch{DPoPRequired: &yes}); !errors.Is(err, oauthprovider.ErrDPoPDisabled) {
			t.Fatalf("PatchResource to DPoPRequired: %v", err)
		}
		if _, err := o.op.IssueTokens(ctx, oauthprovider.IssueRequest{GrantType: "urn:example:test", ClientID: reg.ClientID, UserID: o.user.ID, Scopes: []string{"openid"},
			Confirmation: &oauthprovider.Confirmation{JKT: key.jkt}}); !errors.Is(err, oauthprovider.ErrDPoPDisabled) {
			t.Fatalf("IssueTokens with a DPoP key: %v", err)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		o := newOPEnv(t, e, dpopOffOptions()...)
		srv := httptest.NewServer(o.op.Handler())
		t.Cleanup(srv.Close)
		if doc := getDoc(t, srv.URL+"/.well-known/oauth-authorization-server"); doc["dpop_signing_alg_values_supported"] == nil {
			t.Fatal("without DisableDPoP discovery no longer advertises DPoP")
		}
	})
}

// TestOAuthProvider_DisableDPoPOverBoundState: DPoP is turned off on a
// database that holds what DPoP made: a refresh token bound to a key, a
// client registered with dpop_bound_access_tokens, and a resource that
// requires DPoP. The bound refresh token is refused (invalid_grant) rather
// than traded for an unbound token, and is not revoked: with DPoP back on,
// its key still refreshes it. The flagged client gets Bearer tokens, and
// a token for the strict resource is refused (invalid_target).
//
//ds:def id=testoauthprovider-disabledpopoverboundstate-3vn7kq2w owner=@khanakia stability=stable
func TestOAuthProvider_DisableDPoPOverBoundState(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		_, signing, _ := ed25519.GenerateKey(rand.Reader)
		signer := func() *jwt.Plugin {
			return jwt.New(jwt.WithSigningKey(signing), jwt.Issuer(testBaseURL), jwt.SignOnly())
		}
		secret := []auth.Option{auth.WithSecret([]byte(strings.Repeat("s", auth.MinSecretSize)))}
		on := newOPEnvJWT(t, e, signer(), secret, dpopOffOptions()...)
		key := newDPoPKey(t, e.clock.Now)
		tokenURL := testBaseURL + "/oauth2/token"
		reg := on.client(t, oauthprovider.ClientSpec{SkipConsent: true, ClientMetadata: oauthprovider.ClientMetadata{DPoPBoundAccessTokens: true}})
		in := authzReq(reg.ClientID)
		in.Scope = dpopOffScopes
		req := exchange(reg, on.code(t, in), opVerifier)
		req.DPoPProof = key.proof(t, "POST", tokenURL, "", 0, nil)
		bound := must[oauthprovider.TokenResponse](t)(on.op.Token(anon(on.a), req))
		if bound.TokenType != "DPoP" || bound.RefreshToken == "" {
			t.Fatalf("bound tokens = %s, refresh %t", bound.TokenType, bound.RefreshToken != "")
		}
		must[oauthprovider.Resource](t)(on.op.CreateResource(ctx, oauthprovider.Resource{Identifier: dpopOffStrict, DPoPRequired: true}))
		must[bool](t)(on.op.LinkClient(ctx, dpopOffStrict, reg.ClientID))

		jw := signer()
		op := oauthprovider.New(jw, append([]oauthprovider.Option{oauthprovider.Issuer(testBaseURL), oauthprovider.LoginPage("/login"), oauthprovider.ConsentPage("/consent")},
			dpopOffOptions(oauthprovider.DisableDPoP())...)...)
		a := e.newAuth(t, secret, e.emailPlugin(), e.passwordPlugin(), jw, op)
		off := opEnv{e: e, a: a, jw: jw, op: op, user: on.user, token: on.token}

		refresh := func(o opEnv) (oauthprovider.TokenResponse, error) {
			return o.op.Token(anon(o.a), oauthprovider.TokenRequest{GrantType: "refresh_token", RefreshToken: bound.RefreshToken, ClientID: reg.ClientID, ClientSecret: reg.Secret,
				ClientAuthMethod: oauthprovider.AuthMethodBasic, DPoPProof: key.proof(t, "POST", tokenURL, "", 0, nil)})
		}
		if _, err := refresh(off); !errors.Is(err, oauthprovider.ErrInvalidGrant) {
			t.Fatalf("a bound refresh token with DPoP off: %v", err)
		}
		if res, err := refresh(on); err != nil || res.TokenType != "DPoP" {
			t.Fatalf("the bound family after the refusal, DPoP on again: %+v %v", res, err)
		}

		tok := must[oauthprovider.TokenResponse](t)(off.op.Token(anon(off.a), exchange(reg, off.code(t, in), opVerifier)))
		if tok.TokenType != "Bearer" {
			t.Fatalf("a client stored with dpop_bound_access_tokens, DPoP off: %s", tok.TokenType)
		}
		strict := authzReq(reg.ClientID)
		strict.Scope, strict.Resource = dpopOffScopes, dpopOffStrict
		if _, err := off.op.Token(anon(off.a), exchange(reg, off.code(t, strict), opVerifier)); !errors.Is(err, oauthprovider.ErrInvalidTarget) {
			t.Fatalf("a resource stored with DPoPRequired, DPoP off: %v", err)
		}
	})
}

// dpopOwnAPI is the app's own API in the per-resource DPoP tests: its
// clients keep DPoP while the MCP server's tokens are Bearer.
const dpopOwnAPI = "https://api.example.com/own"

// TestOAuthProvider_DisableDPoPForResources: DPoP off for the MCP server
// only. The app's own clients keep DPoP: a token for the own API, a token
// for no resource, and a request naming both the MCP server and the own
// API are bound to the proof's key, and a bound refresh token for the own
// API keeps refreshing with its key. A token for the MCP server alone is
// Bearer (dpop_jkt and the proof ignored, the client's
// dpop_bound_access_tokens not honoured) and the ResourceGuard MCP server
// accepts it. Discovery and the own API's metadata advertise DPoP; the MCP
// server's does not. The app's code cannot bind or require DPoP for the
// MCP server, but can for the own API. A registry resource added at run
// time is off through DisableDPoPWhen, and a rule that fails fails the
// request instead of deciding the binding.
//
//ds:def id=testoauthprovider-disabledpopforresources-5rk2mw8t owner=@khanakia stability=stable
func TestOAuthProvider_DisableDPoPForResources(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		const runtimeMCP = "https://runtime.example.com/mcp"
		var mu sync.Mutex
		offAtRunTime := map[string]bool{}
		var failRule error
		when := func(_ context.Context, resource string) (bool, error) {
			mu.Lock()
			defer mu.Unlock()
			return offAtRunTime[resource], failRule
		}
		o := newOPEnv(t, e, oauthprovider.Scopes("openid", "offline_access", "mcp:tools", "api:read"), oauthprovider.ProtectedResource(dpopOffMCP, "mcp:tools"),
			oauthprovider.ProtectedResource(dpopOwnAPI, "api:read"), oauthprovider.RegistrationDefaultResources(dpopOffMCP, dpopOwnAPI),
			oauthprovider.DisableDPoPForResources(dpopOffMCP), oauthprovider.DisableDPoPWhen(when))
		srv := httptest.NewServer(o.op.Handler())
		t.Cleanup(srv.Close)
		for path, want := range map[string]bool{"/.well-known/openid-configuration": true, "/.well-known/oauth-authorization-server": true,
			"/.well-known/oauth-protected-resource/own": true, "/.well-known/oauth-protected-resource/mcp": false} {
			if got := getDoc(t, srv.URL+path)["dpop_signing_alg_values_supported"] != nil; got != want {
				t.Fatalf("%s advertises DPoP = %v, want %v", path, got, want)
			}
		}

		key, other := newDPoPKey(t, e.clock.Now), newDPoPKey(t, e.clock.Now)
		tokenURL := testBaseURL + "/oauth2/token"
		reg := o.client(t, oauthprovider.ClientSpec{SkipConsent: true, ClientMetadata: oauthprovider.ClientMetadata{DPoPBoundAccessTokens: true}})
		if !reg.DPoPBoundAccessTokens {
			t.Fatal("a per-resource switch stripped dpop_bound_access_tokens from a registration")
		}
		issue := func(resource, jkt string, k dpopKey) (oauthprovider.TokenResponse, error) {
			in := authzReq(reg.ClientID)
			in.Scope, in.Resource, in.DPoPJKT = "openid offline_access mcp:tools api:read", resource, jkt
			req := exchange(reg, o.code(t, in), opVerifier)
			req.DPoPProof = k.proof(t, "POST", tokenURL, "", 0, nil)
			return o.op.Token(anon(o.a), req)
		}
		boundTo := func(tok oauthprovider.TokenResponse) string {
			intro := must[oauthprovider.Introspection](t)(o.op.Introspect(anon(o.a), oauthprovider.IntrospectRequest{Token: tok.AccessToken, ClientID: reg.ClientID, ClientSecret: reg.Secret, ClientAuthMethod: oauthprovider.AuthMethodBasic}))
			if intro.Confirmation == nil {
				return ""
			}
			return intro.Confirmation.JKT
		}

		// The MCP server alone: Bearer, dpop_jkt of one key and a proof of
		// another both ignored, accepted by its ResourceGuard.
		mcpTok := must[oauthprovider.TokenResponse](t)(issue(dpopOffMCP, key.jkt, other))
		if mcpTok.TokenType != "Bearer" || boundTo(mcpTok) != "" {
			t.Fatalf("MCP token = %s bound %q", mcpTok.TokenType, boundTo(mcpTok))
		}
		keys := jwt.KeysFromJWKS(o.jw.PublicKeys())
		guard := oauthprovider.ResourceGuard{Issuer: testBaseURL, Audience: dpopOffMCP, Now: e.clock.Now, Scopes: []string{"mcp:tools"},
			Keys: func(kid string) (crypto.PublicKey, bool) { k, ok := keys[kid]; return k, ok }}
		mcp := httptest.NewServer(guard.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })))
		t.Cleanup(mcp.Close)
		call := must[*http.Request](t)(http.NewRequest(http.MethodPost, mcp.URL, nil))
		call.Header.Set("Authorization", "Bearer "+mcpTok.AccessToken)
		if res := must[*http.Response](t)(http.DefaultClient.Do(call)); res.StatusCode != http.StatusNoContent {
			t.Fatalf("the MCP server refused the token: %d", res.StatusCode)
		}

		// The own API, no resource, and the MCP server with the own API: bound.
		for _, resource := range []string{dpopOwnAPI, "", dpopOffMCP + " " + dpopOwnAPI} {
			tok := must[oauthprovider.TokenResponse](t)(issue(resource, "", key))
			if tok.TokenType != "DPoP" || boundTo(tok) != key.jkt {
				t.Fatalf("resource %q: token = %s bound %q", resource, tok.TokenType, boundTo(tok))
			}
		}
		// The client asked for bound tokens: without a proof, the own API's
		// token is refused as before; the MCP server's is issued Bearer.
		in := authzReq(reg.ClientID)
		in.Scope, in.Resource = "openid offline_access api:read", dpopOwnAPI
		if _, err := o.op.Token(anon(o.a), exchange(reg, o.code(t, in), opVerifier)); !errors.Is(err, oauthprovider.ErrInvalidDPoPProof) {
			t.Fatalf("own API without a proof, bound client: %v", err)
		}
		in.Scope, in.Resource = "openid offline_access mcp:tools", dpopOffMCP
		if tok, err := o.op.Token(anon(o.a), exchange(reg, o.code(t, in), opVerifier)); err != nil || tok.TokenType != "Bearer" {
			t.Fatalf("MCP server without a proof, bound client: %+v %v", tok, err)
		}

		// The own API's bound refresh token keeps refreshing with its key.
		own := must[oauthprovider.TokenResponse](t)(issue(dpopOwnAPI, "", key))
		refreshed := must[oauthprovider.TokenResponse](t)(o.op.Token(anon(o.a), oauthprovider.TokenRequest{GrantType: "refresh_token", RefreshToken: own.RefreshToken,
			ClientID: reg.ClientID, ClientSecret: reg.Secret, ClientAuthMethod: oauthprovider.AuthMethodBasic, DPoPProof: key.proof(t, "POST", tokenURL, "", 0, nil)}))
		if refreshed.TokenType != "DPoP" {
			t.Fatalf("own API refresh = %s", refreshed.TokenType)
		}

		// The app's own code: no DPoP for the MCP server, DPoP for the own API.
		if _, err := o.op.IssueTokens(ctx, oauthprovider.IssueRequest{GrantType: "urn:example:test", ClientID: reg.ClientID, UserID: o.user.ID, Scopes: []string{"mcp:tools"},
			Resource: dpopOffMCP, Confirmation: &oauthprovider.Confirmation{JKT: key.jkt}}); !errors.Is(err, oauthprovider.ErrDPoPDisabled) {
			t.Fatalf("IssueTokens with a DPoP key for the MCP server: %v", err)
		}
		if tok, err := o.op.IssueTokens(ctx, oauthprovider.IssueRequest{GrantType: "urn:example:test", ClientID: reg.ClientID, UserID: o.user.ID, Scopes: []string{"api:read"},
			Resource: dpopOwnAPI, Confirmation: &oauthprovider.Confirmation{JKT: key.jkt}}); err != nil || tok.TokenType != "DPoP" {
			t.Fatalf("IssueTokens with a DPoP key for the own API: %+v %v", tok, err)
		}
		if _, err := o.op.CreateResource(ctx, oauthprovider.Resource{Identifier: dpopOffMCP, DPoPRequired: true}); !errors.Is(err, oauthprovider.ErrDPoPDisabled) {
			t.Fatalf("CreateResource with DPoPRequired for the MCP server: %v", err)
		}
		must[oauthprovider.Resource](t)(o.op.CreateResource(ctx, oauthprovider.Resource{Identifier: dpopOffStrict, DPoPRequired: true}))

		// A registry resource added at run time, off by DisableDPoPWhen.
		must[oauthprovider.Resource](t)(o.op.CreateResource(ctx, oauthprovider.Resource{Identifier: runtimeMCP}))
		must[bool](t)(o.op.LinkClient(ctx, runtimeMCP, reg.ClientID))
		if tok := must[oauthprovider.TokenResponse](t)(issue(runtimeMCP, "", key)); tok.TokenType != "DPoP" {
			t.Fatalf("run-time resource before it is off = %s", tok.TokenType)
		}
		mu.Lock()
		offAtRunTime[runtimeMCP] = true
		mu.Unlock()
		if tok := must[oauthprovider.TokenResponse](t)(issue(runtimeMCP, "", key)); tok.TokenType != "Bearer" {
			t.Fatalf("run-time resource once off = %s", tok.TokenType)
		}
		if _, err := o.op.PatchResource(ctx, runtimeMCP, oauthprovider.ResourcePatch{DPoPRequired: ptr(true)}); !errors.Is(err, oauthprovider.ErrDPoPDisabled) {
			t.Fatalf("PatchResource to DPoPRequired on an off resource: %v", err)
		}

		// A failing rule fails the request; it never decides the binding.
		in.Resource, in.Scope = runtimeMCP, "openid mcp:tools"
		code := o.code(t, in)
		mu.Lock()
		failRule = errors.New("rule store down")
		mu.Unlock()
		req := exchange(reg, code, opVerifier)
		req.DPoPProof = key.proof(t, "POST", tokenURL, "", 0, nil)
		if tok, err := o.op.Token(anon(o.a), req); err == nil {
			t.Fatalf("a failing rule issued a %s token", tok.TokenType)
		}
	})
}

// TestOAuthProvider_DisableDPoPForResourcesOverBoundState: DPoP is turned
// off for the MCP server on a database that holds bound refresh tokens for
// the MCP server and for the own API. The MCP server's is refused
// (invalid_grant), as under DisableDPoP; the own API's keeps refreshing
// with its key, which DisableDPoP would have refused.
//
//ds:def id=testoauthprovider-disabledpopforresourcesoverboundstate-9pd4ks2h owner=@khanakia stability=stable
func TestOAuthProvider_DisableDPoPForResourcesOverBoundState(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		_, signing, _ := ed25519.GenerateKey(rand.Reader)
		signer := func() *jwt.Plugin {
			return jwt.New(jwt.WithSigningKey(signing), jwt.Issuer(testBaseURL), jwt.SignOnly())
		}
		secret := []auth.Option{auth.WithSecret([]byte(strings.Repeat("s", auth.MinSecretSize)))}
		opts := func(extra ...oauthprovider.Option) []oauthprovider.Option {
			return append([]oauthprovider.Option{oauthprovider.Scopes("openid", "offline_access", "mcp:tools", "api:read"), oauthprovider.ProtectedResource(dpopOffMCP, "mcp:tools"),
				oauthprovider.ProtectedResource(dpopOwnAPI, "api:read"), oauthprovider.RegistrationDefaultResources(dpopOffMCP, dpopOwnAPI)}, extra...)
		}
		on := newOPEnvJWT(t, e, signer(), secret, opts()...)
		key := newDPoPKey(t, e.clock.Now)
		tokenURL := testBaseURL + "/oauth2/token"
		reg := on.client(t, oauthprovider.ClientSpec{SkipConsent: true})
		bound := map[string]string{}
		for _, resource := range []string{dpopOffMCP, dpopOwnAPI} {
			in := authzReq(reg.ClientID)
			in.Scope, in.Resource = "openid offline_access mcp:tools api:read", resource
			req := exchange(reg, on.code(t, in), opVerifier)
			req.DPoPProof = key.proof(t, "POST", tokenURL, "", 0, nil)
			tok := must[oauthprovider.TokenResponse](t)(on.op.Token(anon(on.a), req))
			if tok.TokenType != "DPoP" || tok.RefreshToken == "" {
				t.Fatalf("%s: bound tokens = %s, refresh %t", resource, tok.TokenType, tok.RefreshToken != "")
			}
			bound[resource] = tok.RefreshToken
		}

		jw := signer()
		op := oauthprovider.New(jw, append([]oauthprovider.Option{oauthprovider.Issuer(testBaseURL), oauthprovider.LoginPage("/login"), oauthprovider.ConsentPage("/consent")},
			opts(oauthprovider.DisableDPoPForResources(dpopOffMCP))...)...)
		a := e.newAuth(t, secret, e.emailPlugin(), e.passwordPlugin(), jw, op)
		refresh := func(rt string) (oauthprovider.TokenResponse, error) {
			return op.Token(anon(a), oauthprovider.TokenRequest{GrantType: "refresh_token", RefreshToken: rt, ClientID: reg.ClientID, ClientSecret: reg.Secret,
				ClientAuthMethod: oauthprovider.AuthMethodBasic, DPoPProof: key.proof(t, "POST", tokenURL, "", 0, nil)})
		}
		if _, err := refresh(bound[dpopOffMCP]); !errors.Is(err, oauthprovider.ErrInvalidGrant) {
			t.Fatalf("a bound refresh token for the MCP server, DPoP off for it: %v", err)
		}
		if res, err := refresh(bound[dpopOwnAPI]); err != nil || res.TokenType != "DPoP" {
			t.Fatalf("the own API's bound refresh token, DPoP off for the MCP server only: %+v %v", res, err)
		}
	})
}
