package oauthprovider

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/ubgo/auth"
)

// minGeneratedLength is the shortest client id or secret a custom generator
// may return: 22 base64url characters are 128 bits.
const minGeneratedLength = 22

// ErrShortGenerated is a GenerateClientID or GenerateClientSecret function
// that returned fewer than 22 characters, or a client id shaped like a
// metadata document URL: a programming error, so registration fails.
var ErrShortGenerated = errors.New("oauthprovider: a generated client id or secret is at least 22 characters, and a client id is never an https URL")

// RedirectValidator decides a redirect URI at authorize: it gets the requested
// URI, the client's registered ones and the built-in exact-match result, and
// its answer replaces that result, both for issuing the code and for whether
// early errors may be sent to the URI. It relaxes RFC 9700's exact matching, so
// accept only hosts you control.
type RedirectValidator func(uri string, registered []string, defaultResult bool) bool

// LoopbackLocalhostAnyPort lets a redirect URI on the host name localhost
// use any port, as one on 127.0.0.1 or [::1] already may (RFC 8252 section
// 7.3): a client that registered http://localhost/callback, or declared it
// in its client ID metadata document, may come back on
// http://localhost:49152/callback. Scheme (http), host (localhost, spelled
// exactly so), path and query must still match the registered URI, and the
// registered URI must name localhost: it never matches 127.0.0.1, a host
// that only starts with localhost, or any other host, and a non-loopback
// host never matches on another port. It applies wherever the provider
// matches a redirect URI at authorize (registered clients, client ID
// metadata documents, pushed requests); the code exchange still compares
// the redirect URI with the one authorize used, exactly. Off by default:
// RFC 8252 section 8.3 prefers the IP literal, because the name localhost
// is resolved by the device and may not mean its loopback interface, and
// on any port another program of the same device could be listening. The
// first risk is already taken by a client registered on localhost at a
// fixed port; the second is the same as for 127.0.0.1, and PKCE (required
// for public clients) keeps a code caught by another program useless
// without the verifier the client holds. Turn it on for MCP clients and
// other desktop tools that declare a localhost callback without a port.
//
//ds:def id=oauthprovider-loopbacklocalhostanyport-6dk2wn9r owner=@khanakia stability=stable
func LoopbackLocalhostAnyPort() Option { return func(p *Plugin) { p.localhostAnyPort = true } }

// AccessTokenClaimsInfo is what AccessTokenClaims receives.
type AccessTokenClaimsInfo struct {
	// User is the token's user; nil for a client_credentials token.
	User     *auth.User
	ClientID string
	Scopes   []string
	Resource string
	// ReferenceID is the post-login reference (PostLogin's
	// ConsentReferenceID), or "".
	ReferenceID string
}

// AccessTokenClaimsFunc adds claims to a JWT access token. A registered or
// provider claim it returns is ignored.
type AccessTokenClaimsFunc func(ctx context.Context, info AccessTokenClaimsInfo) map[string]any

// RequestURIResolverFunc returns the stored parameters of a pushed
// authorization request (RFC 9126); nil values mean the request_uri is unknown
// or expired.
type RequestURIResolverFunc func(ctx context.Context, requestURI, clientID string) (url.Values, error)

// RequestURIResolver accepts request_uri at authorize: every parameter
// comes from the stored request, except client_id, which the authorization
// URL carries. Without it, request_uri is request_uri_not_supported.
func RequestURIResolver(fn RequestURIResolverFunc) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauthprovider.RequestURIResolver", fn) {
			return
		}
		p.requestURIResolver = fn
	}
}

// RegistrationRequirePKCE(false) lets confidential clients created by
// dynamic registration omit PKCE (default true: required). Public clients
// always need it.
func RegistrationRequirePKCE(on bool) Option { return func(p *Plugin) { p.dcrOptionalPKCE = !on } }

// RegistrationSecretExpiration gives secrets of dynamically registered
// confidential clients a lifetime; 0 (the default) never expires.
func RegistrationSecretExpiration(d time.Duration) Option {
	return func(p *Plugin) { p.dcrSecretTTL = d }
}

// RegistrationSecretExpiresAt ends the secrets of dynamically registered
// confidential clients at one instant; a time already past on the app's clock
// (auth.WithClock) is refused at auth.New (ErrBadTTL). With
// RegistrationSecretExpiration too, the earlier end wins.
func RegistrationSecretExpiresAt(t time.Time) Option {
	return func(p *Plugin) { p.dcrSecretAt = t }
}

// RegistrationDefaultScopes are the scopes a dynamically registered client
// gets when its registration names none; nil gives it every scope (Scopes).
func RegistrationDefaultScopes(scopes ...string) Option {
	return func(p *Plugin) { p.dcrDefaultScopes = scopes }
}

// RegistrationAllowedScopes widens what a registration may ask for beyond
// RegistrationDefaultScopes: a registration naming a scope outside both lists
// is invalid_scope. With neither option, any scope the provider supports may be
// registered.
func RegistrationAllowedScopes(scopes ...string) Option {
	return func(p *Plugin) { p.dcrAllowedScopes = scopes }
}

// registrationScopes applies the registration scope policy to a dynamic
// registration: the default scopes for none, and a requested set within
// defaults and allowed.
func (p *Plugin) registrationScopes(requested string) (string, error) {
	if p.dcrDefaultScopes == nil && p.dcrAllowedScopes == nil {
		return requested, nil
	}
	defaults := p.dcrDefaultScopes
	if defaults == nil {
		defaults = p.scopes
	}
	if strings.TrimSpace(requested) == "" {
		return strings.Join(defaults, listSeparator), nil
	}
	for _, s := range strings.Fields(requested) {
		if !slices.Contains(defaults, s) && !slices.Contains(p.dcrAllowedScopes, s) {
			return "", ErrInvalidScope
		}
	}
	return requested, nil
}

// TokenFieldsInfo is what TokenResponseFields receives.
type TokenFieldsInfo struct {
	GrantType string
	ClientID  string
	Scopes    []string
	// UserID is "" for a client's own token.
	UserID string
}

// TokenResponseFields adds members to the token response envelope (not to
// the token); the standard members cannot be replaced, and an error from fn
// fails the request.
func TokenResponseFields(fn func(ctx context.Context, info TokenFieldsInfo) (map[string]any, error)) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauthprovider.TokenResponseFields", fn) {
			return
		}
		p.responseFields = fn
	}
}

// InitialAccessTokenFunc validates an RFC 7591 initial access token sent
// as a Bearer token to the registration endpoint: ok admits the registration
// (even when open registration is off), and referenceID becomes the client's
// ReferenceID.
type InitialAccessTokenFunc func(ctx context.Context, token string) (referenceID string, ok bool)

// ValidateInitialAccessToken installs an InitialAccessTokenFunc. Without
// one, a registration that presents a token is refused (invalid_token)
// rather than falling through to open registration.
func ValidateInitialAccessToken(fn InitialAccessTokenFunc) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauthprovider.ValidateInitialAccessToken", fn) {
			return
		}
		p.initialToken = fn
	}
}

// ConsentTTL makes a stored consent expire d after the user last approved
// it: the next authorization then asks again (or answers consent_required
// without a ConsentPage, or for prompt=none). Approving again renews it, and
// an approval after expiry replaces the old grant rather than adding to it.
// Tokens already issued are not revoked; a client that must stop at the
// expiry also needs MaxAuthAge or RefreshTokenTTL. 0, the default, never
// expires a consent; a negative d is ErrBadTTL. Clients with SkipConsent
// never ask.
//
//ds:def id=oauthprovider-consentttl-2dhamaaw owner=@khanakia stability=stable
func ConsentTTL(d time.Duration) Option { return func(p *Plugin) { p.consentTTL = d } }

// ConsentEveryTime asks the user for consent at every authorization of a
// client, whatever consent is stored, as if every request carried
// prompt=consent: for clients that register themselves (an AI tool's MCP
// connector), where a person should see what they approve each time.
// Without a ConsentPage, or for prompt=none, the answer is
// consent_required, as for any consent that is needed.
//
// A client created with SkipConsent (a first-party client the operator
// marked) is still never asked: SkipConsent is the operator's decision for
// one client, this is the provider's rule for stored consents. ConsentTTL
// then has no effect on the decision. An approval is still recorded as a
// consent (added to the stored one): that record is what the user's
// consent list shows and what revoking a consent withdraws, together with
// the client's tokens, so a person can see and end what they approved; and
// turning the option off later falls back to the latest approval. Off by
// default: a stored consent is reused, as before. Setting ConsentTTL to a
// nanosecond had the same effect with the intent hidden.
//
//ds:def id=oauthprovider-consenteverytime-8rm3kq6v owner=@khanakia stability=stable
func ConsentEveryTime() Option { return func(p *Plugin) { p.consentEvery = true } }

// ConsentEveryTimeFunc reports whether an authorization of client for these
// resources (RFC 8707 identifiers; none for a request without a resource)
// asks for consent whatever is stored. At authorize it runs inside the
// request's transaction, so a lookup in the app's own tables reads through
// auth.Conn(ctx) or the library's Go API with ctx, never a *sql.DB of the
// app's own; an error fails the authorization rather than skipping the
// consent page.
type ConsentEveryTimeFunc func(ctx context.Context, client Client, resources []string) (bool, error)

// ConsentEveryTimeWhen is ConsentEveryTime decided per authorization by fn:
// ask every time for the clients or resources it names (the connectors to
// an app's MCP servers), keep remembered consent for the app's other
// clients. Repeated, a request asks every time when any of them says so.
// SkipConsent clients are never asked and fn is not called for them. A nil
// fn fails auth.New.
//
//ds:def id=oauthprovider-consenteverytimewhen-4tz9ph2c owner=@khanakia stability=stable
func ConsentEveryTimeWhen(fn ConsentEveryTimeFunc) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauthprovider.ConsentEveryTimeWhen", fn) {
			return
		}
		p.consentEveryWhen = append(p.consentEveryWhen, fn)
	}
}

// consentEveryTime reports whether this authorization asks for consent
// whatever is stored.
func (p *Plugin) consentEveryTime(ctx context.Context, c Client, resources []string) (bool, error) {
	if p.consentEvery {
		return true, nil
	}
	for _, fn := range p.consentEveryWhen {
		every, err := fn(ctx, c, slices.Clone(resources))
		if err != nil || every {
			return every, err
		}
	}
	return false, nil
}

// consentExpired reports whether a consent last approved at updated is past
// ConsentTTL.
func (p *Plugin) consentExpired(updated time.Time) bool {
	return p.consentTTL > 0 && !p.core.Now().Before(updated.Add(p.consentTTL))
}

// SignupPage is where prompt=create sends the browser, with the authorize
// parameters. Without it, prompt=create goes to LoginPage.
func SignupPage(u string) Option { return func(p *Plugin) { p.signupPage = u } }

// M2MAccessTokenTTL is the lifetime of a client_credentials access token;
// 0 takes AccessTokenTTL.
func M2MAccessTokenTTL(d time.Duration) Option { return func(p *Plugin) { p.m2mTTL = d } }

// ScopeExpirations gives scopes shorter access-token lifetimes: a token
// carrying several gets the earliest. A value longer than the default changes
// nothing.
func ScopeExpirations(ttls map[string]time.Duration) Option {
	return func(p *Plugin) { p.scopeTTLs = ttls }
}

// ValidateRedirectURI installs a RedirectValidator.
func ValidateRedirectURI(fn RedirectValidator) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauthprovider.ValidateRedirectURI", fn) {
			return
		}
		p.redirectValidator = fn
	}
}

// AccessTokenClaims installs an AccessTokenClaimsFunc.
func AccessTokenClaims(fn AccessTokenClaimsFunc) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauthprovider.AccessTokenClaims", fn) {
			return
		}
		p.accessClaims = fn
	}
}

// AdvertisedScopes replaces scopes_supported in discovery with a subset of
// Scopes; the provider still serves every scope.
func AdvertisedScopes(scopes ...string) Option {
	return func(p *Plugin) { p.advertisedScopes = scopes }
}

// AdvertisedClaims replaces claims_supported in discovery.
func AdvertisedClaims(claims ...string) Option {
	return func(p *Plugin) { p.advertisedClaims = claims }
}

// GenerateClientID replaces the client id generator. It must return at least 22
// characters and never an https URL (ErrShortGenerated otherwise, at
// registration).
func GenerateClientID(fn func() string) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauthprovider.GenerateClientID", fn) {
			return
		}
		p.genClientID = fn
	}
}

// GenerateClientSecret replaces the random part of a client secret (after
// the ubos_ prefix); at least 22 characters from a cryptographic source.
func GenerateClientSecret(fn func() string) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauthprovider.GenerateClientSecret", fn) {
			return
		}
		p.genSecret = fn
	}
}

// validateOptions checks the options of this file for Validate.
func (p *Plugin) validateOptions() error {
	if p.refreshFormat != nil && (p.refreshFormat.Encode == nil || p.refreshFormat.Decode == nil) {
		return errors.New("oauthprovider: FormatRefreshToken needs Encode and Decode")
	}
	// Each refusal names the option that set the value, so the error says
	// which setting to fix; ErrBadScopes and ErrBadTTL stay the sentinels.
	for _, set := range []struct {
		option string
		scopes []string
	}{
		{"oauthprovider.AdvertisedScopes", p.advertisedScopes},
		{"oauthprovider.RegistrationDefaultScopes", p.dcrDefaultScopes},
		{"oauthprovider.RegistrationAllowedScopes", p.dcrAllowedScopes},
	} {
		for _, s := range set.scopes {
			if !slices.Contains(p.scopes, s) {
				return fmt.Errorf("%w: %s: %q is not in Scopes", ErrBadScopes, set.option, s)
			}
		}
	}
	for s, d := range p.scopeTTLs {
		if d <= 0 || !slices.Contains(p.scopes, s) {
			return fmt.Errorf("%w: oauthprovider.ScopeExpirations: scope %q lifetime %v", ErrBadTTL, s, d)
		}
	}
	if p.m2mTTL < 0 {
		return fmt.Errorf("%w: oauthprovider.M2MAccessTokenTTL(%v) is negative", ErrBadTTL, p.m2mTTL)
	}
	for _, l := range []struct {
		option string
		n      int64
	}{
		{"oauthprovider.MaxRequestBytes", p.maxRequestBytes},
		{"oauthprovider.ClientJWKSFetchLimits timeout", int64(p.jwksTimeout)},
		{"oauthprovider.ClientJWKSFetchLimits maxBytes", p.jwksMaxBytes},
	} {
		if l.n <= 0 {
			return fmt.Errorf("%w: %s(%d)", ErrBadLimit, l.option, l.n)
		}
	}
	if c := p.cimd; c != nil && (c.timeout <= 0 || c.maxBytes <= 0) {
		return fmt.Errorf("%w: oauthprovider.CIMDFetchLimits(%v, %d)", ErrBadLimit, c.timeout, c.maxBytes)
	}
	return p.validateScopeClaims()
}

// newClientID is a generated client id: the custom generator's, checked,
// or the default.
func (p *Plugin) newClientID() (string, error) {
	if p.genClientID == nil {
		return p.core.NewID(clientIDPrefix)
	}
	id := p.genClientID()
	if len(id) < minGeneratedLength || isCIMDCandidate(id) || strings.ContainsAny(id, " \t\n") {
		return "", ErrShortGenerated
	}
	return id, nil
}

// newClientSecret is a client secret: the prefix and a random part.
func (p *Plugin) newClientSecret() (string, error) {
	if p.genSecret == nil {
		return PrefixClientSecret + auth.NewToken().Reveal(), nil
	}
	r := p.genSecret()
	if len(r) < minGeneratedLength {
		return "", ErrShortGenerated
	}
	return PrefixClientSecret + r, nil
}

// refreshTTLFor is the refresh-token lifetime: the provider's, or the
// resource's when shorter.
func (p *Plugin) refreshTTLFor(is issuance) time.Duration {
	ttl := p.refreshTTL
	if r := is.policy.RefreshTTL; r != nil && *r > 0 && time.Duration(*r)*time.Second < ttl {
		ttl = time.Duration(*r) * time.Second
	}
	return ttl
}

// accessTTLFor is an issuance's access-token lifetime: the M2M one for a
// client's own token, then the earliest of its scopes' expirations.
func (p *Plugin) accessTTLFor(is issuance) time.Duration {
	ttl := p.accessTTL
	if is.userID == "" && p.m2mTTL > 0 {
		ttl = p.m2mTTL
	}
	for _, s := range is.scopes {
		if d, ok := p.scopeTTLs[s]; ok && d < ttl {
			ttl = d
		}
	}
	if r := is.policy.AccessTTL; r != nil && *r > 0 && time.Duration(*r)*time.Second < ttl {
		ttl = time.Duration(*r) * time.Second
	}
	return ttl
}

// RefreshTokenFormat encodes refresh tokens on the wire (a JWE carrying the
// session id, say). Encode receives the random token and the session id, Decode
// answers the random token back; PrefixRefreshToken goes before the encoding,
// and the stored hash is always the random token's, so a format can be added or
// changed without touching stored rows, and a token Decode refuses is simply
// unknown.
type RefreshTokenFormat struct {
	Encode func(ctx context.Context, token, sessionID string) (string, error)
	Decode func(ctx context.Context, encoded string) (string, error)
}

// FormatRefreshToken installs a RefreshTokenFormat; both functions are
// required.
func FormatRefreshToken(f RefreshTokenFormat) Option {
	return func(p *Plugin) { p.refreshFormat = &f }
}

// encodeRefresh is the wire form of a random refresh token.
func (p *Plugin) encodeRefresh(ctx context.Context, raw, sessionID string) (string, error) {
	if p.refreshFormat == nil {
		return PrefixRefreshToken + raw, nil
	}
	enc, err := p.refreshFormat.Encode(ctx, raw, sessionID)
	if err != nil {
		return "", err
	}
	return PrefixRefreshToken + enc, nil
}

// refreshHash is the stored hash of a presented refresh token; false when
// it lacks the prefix or the format cannot decode it.
func (p *Plugin) refreshHash(ctx context.Context, presented string) ([]byte, bool) {
	rest, ok := strings.CutPrefix(presented, PrefixRefreshToken)
	if !ok || rest == "" {
		return nil, false
	}
	if p.refreshFormat != nil {
		raw, err := p.refreshFormat.Decode(ctx, rest)
		if err != nil || raw == "" {
			return nil, false
		}
		rest = raw
	}
	return p.hashSecret(SecretRefresh, PrefixRefreshToken+rest), true
}
