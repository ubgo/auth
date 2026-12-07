package oauthprovider

import (
	"errors"
	"slices"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/jwt"
)

// ResourceScopePolicy refuses a value that is not one of its constants at
// auth.New, and reads the empty fields as the documented defaults.
func TestResourceScopePolicy_Validate(t *testing.T) {
	ok := []Option{Issuer(testIssuer), LoginPage("/login")}
	for name, rules := range map[string]ResourceScopeRules{
		"user scopes": {UserScopes: "all"},
		"unserved":    {Unserved: "ignore"},
		"fallback":    {Fallback: "everything"},
		"case":        {Unserved: "Drop"},
	} {
		err := build(t, func(j *jwt.Plugin) []auth.Plugin {
			return []auth.Plugin{j, New(j, append(ok, ResourceScopePolicy(rules))...)}
		})
		if !errors.Is(err, ErrBadResourceScopes) {
			t.Errorf("%s: got %v, want ErrBadResourceScopes", name, err)
		}
	}
	p := New(newSigner(testIssuer), append(ok, ResourceScopePolicy(ResourceScopeRules{}))...)
	if err := p.validateResourceScopes(); err != nil {
		t.Fatal(err)
	}
	if *p.scopeRules != (ResourceScopeRules{UserScopes: UserScopesGranted, Unserved: ScopeRefuse, Fallback: ScopeFallbackRefuse}) {
		t.Fatalf("defaults = %+v", *p.scopeRules)
	}
	rules := ResourceScopeRules{Unserved: ScopeDrop}
	p = New(newSigner(testIssuer), ResourceScopePolicy(rules))
	rules.Unserved = ScopeRefuse
	if p.scopeRules.Unserved != ScopeDrop {
		t.Fatal("the option kept a reference to the caller's value")
	}
}

// narrowServed keeps a scope only when every list serves it (a request for
// several resources never carries one resource's scope onto another's
// token), lets user scopes through in the granted mode only, and reports
// whether a served scope is left. Scopes are compared exactly (RFC 6749
// section 3.3: case-sensitive).
func TestNarrowServed(t *testing.T) {
	docs, billing := []string{"docs:read", "docs:write", "shared"}, []string{"billing:read", "shared", "openid"}
	for _, c := range []struct {
		name          string
		mode          UserScopeMode
		scopes        []string
		lists         [][]string
		kept, dropped []string
		served        bool
	}{
		{"no list", UserScopesGranted, []string{"anything", "openid"}, nil, []string{"anything", "openid"}, nil, true},
		{"one list", UserScopesGranted, []string{"docs:read", "billing:read", "openid", "offline_access"}, [][]string{docs}, []string{"docs:read", "openid", "offline_access"}, []string{"billing:read"}, true},
		{"user scopes only", UserScopesGranted, []string{"openid", "offline_access"}, [][]string{docs}, []string{"openid", "offline_access"}, nil, false},
		{"listed mode drops user scopes", UserScopesListed, []string{"docs:read", "openid", "offline_access"}, [][]string{docs}, []string{"docs:read"}, []string{"openid", "offline_access"}, true},
		{"listed mode keeps a listed one", UserScopesListed, []string{"openid", "billing:read"}, [][]string{billing}, []string{"openid", "billing:read"}, nil, true},
		{"two lists intersect", UserScopesGranted, []string{"docs:read", "billing:read", "shared"}, [][]string{docs, billing}, []string{"shared"}, []string{"docs:read", "billing:read"}, true},
		{"two lists nothing shared", UserScopesGranted, []string{"docs:read", "billing:read", "offline_access"}, [][]string{docs, billing}, []string{"offline_access"}, []string{"docs:read", "billing:read"}, false},
		{"case differs", UserScopesGranted, []string{"DOCS:READ", "Openid"}, [][]string{docs}, nil, []string{"DOCS:READ", "Openid"}, false},
	} {
		p := &Plugin{scopeRules: &ResourceScopeRules{UserScopes: c.mode}}
		kept, dropped, served := p.narrowServed(c.scopes, c.lists)
		if !slices.Equal(kept, c.kept) || !slices.Equal(dropped, c.dropped) || served != c.served {
			t.Errorf("%s: kept %v dropped %v served %v, want %v %v %v", c.name, kept, dropped, served, c.kept, c.dropped, c.served)
		}
	}
}

// A resource's list is its row's AllowedScopes, else the scopes
// ProtectedResource declared; a declaration without scopes is no list.
func TestServedList(t *testing.T) {
	p := New(newSigner(testIssuer), ProtectedResource("https://docs.example.com/mcp", "docs:read"), ProtectedResource("https://open.example.com/mcp"))
	if got := p.servedList(Resource{Identifier: "https://docs.example.com/mcp"}); !slices.Equal(got, []string{"docs:read"}) {
		t.Fatalf("declared = %v", got)
	}
	if got := p.servedList(Resource{Identifier: "https://docs.example.com/mcp", AllowedScopes: []string{"docs:write"}}); !slices.Equal(got, []string{"docs:write"}) {
		t.Fatalf("row = %v", got)
	}
	if got := p.servedList(Resource{Identifier: "https://open.example.com/mcp"}); got != nil {
		t.Fatalf("no scopes declared = %v", got)
	}
	if got := p.servedList(Resource{Identifier: "https://other.example.com"}); got != nil {
		t.Fatalf("undeclared = %v", got)
	}
}
