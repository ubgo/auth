package oauthprovider

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// UserScopeMode is how ResourceScopePolicy treats the provider's user scopes
// (openid, profile, email, offline_access) on a request for resources.
type UserScopeMode string

// The user scope modes.
const (
	// UserScopesGranted grants a user scope beside the resources' scopes
	// whatever their lists say, when the provider supports it and the client
	// may ask for it: an ID token, the userinfo claims and a refresh token are
	// the provider's own, not a resource's API. The default ("" reads as it).
	UserScopesGranted UserScopeMode = "granted"
	// UserScopesListed grants a user scope only when every requested
	// resource with a list names it, as a registry row's AllowedScopes did
	// before ResourceScopePolicy: a list without offline_access gets no refresh
	// token.
	UserScopesListed UserScopeMode = "listed"
)

// ScopeAction is what ResourceScopePolicy does with a requested scope the
// provider would not grant: one it does not support, one the client is not
// registered for, or one a requested resource does not serve.
type ScopeAction string

// The scope actions.
const (
	// ScopeRefuse answers invalid_scope, as an unknown scope always was. The
	// default ("" reads as it).
	ScopeRefuse ScopeAction = "refuse"
	// ScopeDrop leaves the scope out and grants the rest (RFC 6749 section
	// 3.3: the token response's scope names what was granted).
	ScopeDrop ScopeAction = "drop"
)

// ScopeFallback is what ResourceScopePolicy does at authorization when no scope a
// requested resource serves is left: the request named none, named only user
// scopes, or every one it named was dropped.
type ScopeFallback string

// The fallbacks.
const (
	// ScopeFallbackRefuse answers invalid_scope. The default ("" reads as
	// it).
	ScopeFallbackRefuse ScopeFallback = "refuse"
	// ScopeFallbackServed grants every scope the requested resources serve
	// (each one served by all of them) that the client may ask for, beside
	// the user scopes left; invalid_scope when there is none. The consent
	// page is shown the scopes as granted, never the request's.
	ScopeFallbackServed ScopeFallback = "served"
)

// ResourceScopeRules configures ResourceScopePolicy. The zero value is the
// strictest: user scopes granted, anything else not served refused, no
// fallback.
// ds:def id=resourcescoperules-xxhwh22u owner=@khanakia stability=stable
type ResourceScopeRules struct {
	// UserScopes is how openid, profile, email and offline_access are
	// treated; "" is UserScopesGranted.
	UserScopes UserScopeMode
	// Unserved is what a requested scope the provider would not grant
	// gets at authorization (authorize, the consent page's re-check, the
	// device and back-channel requests through CheckScopes); "" is
	// ScopeRefuse. At the token endpoint (a code exchange, a refresh, a
	// narrower resource) scopes are only ever narrowed, silently.
	Unserved ScopeAction
	// Fallback is what authorization does when no scope a requested
	// resource serves is left; "" is ScopeFallbackRefuse.
	Fallback ScopeFallback
}

// ErrBadResourceScopes is a ResourceScopePolicy value that is not one of its
// named constants, refused when auth.New runs.
var ErrBadResourceScopes = errors.New("oauthprovider: invalid ResourceScopePolicy rules")

// ResourceScopePolicy makes a token for resources carry only the scopes those
// resources serve. A resource serves the scopes its registry row's
// AllowedScopes lists or, when the row lists none or there is no row, the
// scopes ProtectedResource declared for it in code (without this option
// those are advertised in its metadata but not enforced). A resource with no
// list at all serves any scope, as before.
//
// What stays true with it set:
//   - every scope on a token for resources is served by every one of them
//     that has a list (a request for several resources never carries one
//     resource's scope onto another's token), apart from the user scopes
//     UserScopesGranted lets through;
//   - a token for a resource with a list carries at least one scope it
//     serves; a request left with none is refused or falls back
//     (Fallback), and a code exchange or refresh left with none is
//     invalid_scope;
//   - the code exchange and every refresh narrow the granted scopes to what
//     the resources serve now and never add one: a list widened after the
//     grant gives an old grant nothing new, and Fallback never applies
//     there;
//   - the consent page receives the scopes as they will be granted, and its
//     answer can only narrow them.
//
// Without the option nothing changes: a registry row's list narrows every
// scope (user scopes too) and answers invalid_scope when none is left, a
// scope declared in code is advertised only, and an unknown scope is
// invalid_scope.
// ds:def id=resourcescopepolicy-494udx8x owner=@khanakia stability=stable
func ResourceScopePolicy(rules ResourceScopeRules) Option {
	return func(p *Plugin) { r := rules; p.scopeRules = &r }
}

// validateResourceScopes refuses a value that is not a named constant and
// fills the defaults.
func (p *Plugin) validateResourceScopes() error {
	r := p.scopeRules
	if r == nil {
		return nil
	}
	if r.UserScopes == "" {
		r.UserScopes = UserScopesGranted
	}
	if r.Unserved == "" {
		r.Unserved = ScopeRefuse
	}
	if r.Fallback == "" {
		r.Fallback = ScopeFallbackRefuse
	}
	switch {
	case r.UserScopes != UserScopesGranted && r.UserScopes != UserScopesListed:
		return fmt.Errorf("%w: UserScopes %q", ErrBadResourceScopes, r.UserScopes)
	case r.Unserved != ScopeRefuse && r.Unserved != ScopeDrop:
		return fmt.Errorf("%w: Unserved %q", ErrBadResourceScopes, r.Unserved)
	case r.Fallback != ScopeFallbackRefuse && r.Fallback != ScopeFallbackServed:
		return fmt.Errorf("%w: Fallback %q", ErrBadResourceScopes, r.Fallback)
	}
	return nil
}

// declaredScopes is the scopes ProtectedResource declared for identifier, or
// nil when it was not declared or declared none.
func (p *Plugin) declaredScopes(identifier string) []string {
	for _, s := range p.resources {
		if s.url == identifier && len(s.scopes) > 0 {
			return s.scopes
		}
	}
	return nil
}

// servedList is the list of scopes a resource serves under ResourceScopePolicy:
// its row's AllowedScopes, else its declared scopes; nil is no list.
func (p *Plugin) servedList(r Resource) []string {
	if r.AllowedScopes != nil {
		return r.AllowedScopes
	}
	return p.declaredScopes(r.Identifier)
}

// servedBy reports whether every list names s.
func servedBy(s string, lists [][]string) bool {
	for _, l := range lists {
		if !slices.Contains(l, s) {
			return false
		}
	}
	return true
}

// userPass reports whether s is a user scope UserScopesGranted lets through
// every list.
func (p *Plugin) userPass(s string) bool {
	return p.scopeRules.UserScopes != UserScopesListed && slices.Contains(userScopes, s)
}

// narrowServed keeps the scopes every list serves (and the user scopes the
// mode lets through); dropped is what it left out, and served whether a
// scope the resources serve is kept (always true when there is no list).
func (p *Plugin) narrowServed(scopes []string, lists [][]string) (kept, dropped []string, served bool) {
	served = len(lists) == 0
	for _, s := range scopes {
		switch {
		case len(lists) > 0 && servedBy(s, lists) && !p.userPass(s):
			kept, served = append(kept, s), true
		case len(lists) == 0 || servedBy(s, lists) || p.userPass(s):
			kept = append(kept, s)
		default:
			dropped = append(dropped, s)
		}
	}
	return kept, dropped, served
}

// servedPolicy resolves every identifier of a (space-separated) resource
// request as resourcePolicyOne does, without the scopes: the combined
// policy and the list of each resource that has one.
func (p *Plugin) servedPolicy(ctx context.Context, identifier, clientID string) ([][]string, Resource, error) {
	ids := splitResources(identifier)
	combined := Resource{Identifier: identifier}
	var lists [][]string
	for _, id := range ids {
		pol, err := p.resourceAccess(ctx, id, clientID)
		if err != nil {
			return nil, Resource{}, err
		}
		if l := p.servedList(pol); l != nil {
			lists = append(lists, l)
		}
		if len(ids) == 1 {
			return lists, pol, nil
		}
		if err := combinePolicy(&combined, pol); err != nil {
			return nil, Resource{}, err
		}
	}
	return lists, combined, nil
}

// servedScopes is resourcePolicy under ResourceScopePolicy: the scopes narrowed
// silently to what the resources serve, invalid_scope when none they serve
// is left. It is what every issuance runs, so it never adds a scope.
func (p *Plugin) servedScopes(ctx context.Context, identifier, clientID string, scopes []string) ([]string, Resource, error) {
	if identifier == "" {
		return scopes, Resource{}, nil
	}
	lists, pol, err := p.servedPolicy(ctx, identifier, clientID)
	if err != nil {
		return nil, Resource{}, err
	}
	kept, _, served := p.narrowServed(scopes, lists)
	if !served || len(kept) == 0 {
		return nil, Resource{}, ErrInvalidScope
	}
	return kept, pol, nil
}

// requestScopes decides the scopes an authorization request (authorize,
// the consent page's re-check, CheckScopes) is granted under
// ResourceScopePolicy: requested deduplicated; a scope the provider or the client
// does not allow, or the resources do not serve, refused or dropped
// (Unserved); then Fallback when no served scope is left.
func (p *Plugin) requestScopes(ctx context.Context, cl Client, requested []string, identifier string) ([]string, Resource, error) {
	var known []string
	for _, s := range dedupe(requested) {
		if p.scopesAllowed(cl, []string{s}) {
			known = append(known, s)
		} else if p.scopeRules.Unserved == ScopeRefuse {
			return nil, Resource{}, ErrInvalidScope
		}
	}
	if identifier == "" {
		if len(known) == 0 {
			return nil, Resource{}, ErrInvalidScope
		}
		return known, Resource{}, nil
	}
	lists, pol, err := p.servedPolicy(ctx, identifier, cl.ClientID)
	if err != nil {
		return nil, Resource{}, err
	}
	kept, dropped, served := p.narrowServed(known, lists)
	if len(dropped) > 0 && p.scopeRules.Unserved == ScopeRefuse {
		return nil, Resource{}, ErrInvalidScope
	}
	if !served && p.scopeRules.Fallback == ScopeFallbackServed {
		for _, s := range lists[0] {
			if servedBy(s, lists) && !p.userPass(s) && !slices.Contains(kept, s) && p.scopesAllowed(cl, []string{s}) {
				kept, served = append(kept, s), true
			}
		}
	}
	if !served || len(kept) == 0 {
		return nil, Resource{}, ErrInvalidScope
	}
	return kept, pol, nil
}
