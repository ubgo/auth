package oauthprovider

import (
	"context"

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
// CustomClaims and an extension can still set or replace the claims.
//
//ds:def id=oauthprovider-accesstokenemail-2hx7nm4c owner=@khanakia stability=stable
func AccessTokenEmail() Option { return func(p *Plugin) { p.accessEmail = true } }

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
