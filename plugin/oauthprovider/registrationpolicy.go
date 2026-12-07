package oauthprovider

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/email"
)

// RegistrationPolicyFunc checks, and may rewrite, the metadata of a dynamic
// registration (RFC 7591, /oauth2/register and Register) before the
// provider's own registration rules and checks run: refuse a name that
// imitates one of the app's own clients, allow only the redirect hosts the
// app knows, force a public client with PKCE, drop fields it does not want
// stored. c is the registration's call (its User is nil for an anonymous
// registration, its Client says where it came from). Returning an
// *auth.Error, such as ErrInvalidClientMetadata or ErrInvalidRedirectURI,
// refuses with that answer; any other error fails the registration as a
// server error. Whatever it leaves in m is still checked as every
// registration is, so it cannot widen what the provider accepts.
type RegistrationPolicyFunc func(ctx context.Context, c *auth.Call, m *ClientMetadata) error

// RegistrationPolicy installs a RegistrationPolicyFunc. It runs after the
// registration is let in (AllowDynamicRegistration, an anonymous caller
// under AllowUnauthenticatedRegistration, or a valid initial access token)
// and before the server-owned registration rules (RegistrationAllowedScopes,
// required PKCE, secret expiry). It does not run for clients the app creates
// itself (CreateClient, create-client) or for client ID metadata documents,
// which have CIMDPolicy.
//
//ds:def id=oauthprovider-registrationpolicy-6vk3qw9n owner=@khanakia stability=stable
func RegistrationPolicy(fn RegistrationPolicyFunc) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauthprovider.RegistrationPolicy", fn) {
			return
		}
		p.registrationPolicy = fn
	}
}

// AccessTokenEmail puts the user's primary email address into JWT access
// tokens and introspection answers, as email with email_verified true, but
// only while that address is verified; a user whose primary address is not
// verified gets neither claim. For a resource server (an MCP server) that
// decides who may use it by address and must not trust an address anyone
// could have typed at sign-up. Off by default, because an access token is
// read by every resource it is sent to. AccessTokenClaims, the resource's
// CustomClaims and an extension can still set or replace the claims. For
// the tokens of some resources only (an app's MCP servers, while its own
// clients' tokens stay as they were), use AccessTokenEmailForResources or
// AccessTokenEmailWhen instead.
//
//ds:def id=oauthprovider-accesstokenemail-2hx7nm4c owner=@khanakia stability=stable
func AccessTokenEmail() Option { return func(p *Plugin) { p.accessEmail = true } }

// AccessTokenEmailFunc reports whether access tokens for one resource (an
// RFC 8707 resource identifier) carry the verified email claim. At the
// token endpoint it runs inside the request's transaction, so a lookup in
// the app's own tables reads through auth.Conn(ctx) or the library's Go API
// with ctx, never a *sql.DB of the app's own (a second pool connection
// while this one is held); an error fails the issuance or the
// introspection it was asked for, so a failed lookup never decides who
// reads the address.
type AccessTokenEmailFunc func(ctx context.Context, resource string) (bool, error)

// AccessTokenEmailForResources is AccessTokenEmail for the tokens of these
// resources only: an access token (and its introspection answer) carries
// the verified primary address when it has at least one resource and every
// one of them is among ids. A token for another resource, for no resource
// (an opaque token for userinfo or the app's own API), or for a named
// resource together with one not named carries no address, since every
// resource in its audience reads it. So an app can give its MCP servers the
// address they decide by while its own clients' tokens stay as they were.
// Repeated, the lists add up. An empty or blank id fails auth.New, and so
// does setting it beside AccessTokenEmail, which puts the address in every
// token and would make the narrowing a no-op. For resources added at run
// time use AccessTokenEmailWhen.
//
//ds:def id=oauthprovider-accesstokenemailforresources-6tn3vk8q owner=@khanakia stability=stable
func AccessTokenEmailForResources(ids ...string) Option {
	return func(p *Plugin) {
		for _, id := range ids {
			if id == "" || strings.ContainsFunc(id, unicode.IsSpace) {
				p.optErrs.JoinOptionErr(fmt.Errorf("oauthprovider.AccessTokenEmailForResources: %q is not one resource identifier", id))
				return
			}
		}
		set := slices.Clone(ids)
		p.accessEmailFor = append(p.accessEmailFor, func(_ context.Context, resource string) (bool, error) { return slices.Contains(set, resource), nil })
	}
}

// AccessTokenEmailWhen is AccessTokenEmailForResources with the decision
// made per resource when a token is issued or introspected, by fn: for
// resources the app adds at run time (registry resources, connectors kept
// in its own tables). The same rule applies: every resource of the token
// must be chosen. Repeated, a resource is chosen when any of them says so.
// A nil fn fails auth.New.
//
//ds:def id=oauthprovider-accesstokenemailwhen-2mc8wr5k owner=@khanakia stability=stable
func AccessTokenEmailWhen(fn AccessTokenEmailFunc) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauthprovider.AccessTokenEmailWhen", fn) {
			return
		}
		p.accessEmailFor = append(p.accessEmailFor, fn)
	}
}

// validateAccessEmail refuses AccessTokenEmail beside the per-resource
// forms at auth.New.
func (p *Plugin) validateAccessEmail() error {
	if p.accessEmail && len(p.accessEmailFor) > 0 {
		return errors.New("oauthprovider: AccessTokenEmail puts the address in every access token, so AccessTokenEmailForResources or AccessTokenEmailWhen would narrow nothing; set one of them")
	}
	return nil
}

// emailClaimFor reports whether an access token for these resources (space
// separated) carries the verified email claim: always under
// AccessTokenEmail; under the per-resource forms only when there is at
// least one resource and each is chosen.
func (p *Plugin) emailClaimFor(ctx context.Context, joined string) (bool, error) {
	if p.accessEmail {
		return true, nil
	}
	ids := splitResources(joined)
	if len(ids) == 0 || len(p.accessEmailFor) == 0 {
		return false, nil
	}
	for _, id := range ids {
		chosen := false
		for _, f := range p.accessEmailFor {
			ok, err := f(ctx, id)
			if err != nil {
				return false, err
			}
			if ok {
				chosen = true
				break
			}
		}
		if !chosen {
			return false, nil
		}
	}
	return true, nil
}

// verifiedEmailClaims are AccessTokenEmail's claims for userID: the primary
// email when it is verified, nothing otherwise.
func (p *Plugin) verifiedEmailClaims(ctx context.Context, userID string) (map[string]any, error) {
	ids, err := p.core.Identities(ctx, userID)
	if err != nil {
		return nil, err
	}
	e, ok := primaryEmail(ids)
	if !ok || e.Kind != email.KindEmail || !e.Verified() {
		return nil, nil
	}
	return map[string]any{claimEmail: e.Value, claimEmailVerified: true}, nil
}
