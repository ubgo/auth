package oauthprovider

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ubgo/auth"
)

// A ready-made RegistrationPolicy for connectors: the MCP clients an AI tool
// registers, with no session, when a person adds an MCP server. Anyone can
// call /oauth2/register then, so what such a registration may carry is
// narrowed to what a connector needs: redirect URIs only on the AI tools'
// own hosts (or the person's machine), a public client with PKCE, a name
// that cannot hide behind control or direction characters or imitate the
// app's own clients, and none of the fields a consent page would show or
// the provider would fetch.

// DefaultConnectorNameRunes is the longest connector name kept, in runes,
// when ConnectorRegistration.NameMaxRunes is 0: long enough for a tool's
// name, short enough that a consent page cannot be filled with text the
// client chose.
//
//ds:def id=oauthprovider-defaultconnectornamerunes-4wq8zn2v owner=@khanakia stability=stable
const DefaultConnectorNameRunes = 40

// ErrBadConnectorRegistration is a ConnectorRegistration that
// ConnectorRegistrationPolicy refuses to build: no allowed redirect at all
// (which would refuse every connector, or, worse, be read as "allow all"),
// or an entry that is not what its field takes. The error names the field.
//
//ds:def id=errbadconnectorregistration-bttzgvm9 owner=@khanakia stability=stable
var ErrBadConnectorRegistration = errors.New("oauthprovider: invalid ConnectorRegistration")

// ConnectorRegistration configures ConnectorRegistrationPolicy. At least one
// of RedirectURIs, RedirectHosts and AllowLoopback must allow something.
//
//ds:def id=connectorregistration-ueutcydt owner=@khanakia stability=stable
type ConnectorRegistration struct {
	// RedirectURIs are redirect URIs a connector may register, compared as
	// exact strings: https on a host, or http on a loopback host. A web AI
	// tool's callback goes here.
	RedirectURIs []string
	// RedirectHosts are https hosts on which a connector may register any
	// redirect URI: "tool.example", or "tool.example:8443" for another port.
	// Lowercase ASCII (a registered host is compared without case, as DNS
	// does), no scheme, path, trailing dot or user information. A
	// registered URI on any other host, on this host with another port, with
	// http, or with user information is refused.
	RedirectHosts []string
	// AllowLoopback accepts http redirect URIs on 127.0.0.1, [::1] and
	// localhost at any port (RFC 8252 section 7.3), for a connector that
	// runs on the person's own machine; the client is registered as native.
	AllowLoopback bool
	// NameMaxRunes caps the cleaned name; 0 is DefaultConnectorNameRunes,
	// and more than the provider's own cap (100) is refused.
	NameMaxRunes int
	// AllowEmptyName accepts a registration whose name is empty once
	// cleaned. Off, it is refused: a consent page would name nobody.
	AllowEmptyName bool
	// ReservedNames are names a connector may not take: a name whose letters
	// and digits, lowercased, contain those of a reserved name is refused
	// ("Acme Docs", "acme-docs" and "ACME DOCS (official)" all contain
	// "acmedocs"). A reserved name of fewer than three letters and digits
	// ("AI") refuses only a name that is exactly it, not every name that
	// contains those letters. List the app's own clients and brand here.
	ReservedNames []string
	// ReservedNamesFunc returns more reserved names, asked at every
	// registration, for names that change while the app runs (its clients'
	// names, the connectors an admin added): compared exactly as
	// ReservedNames. It runs inside the registration's transaction (read
	// the app's tables through auth.Conn(ctx) or the library's Go API with
	// ctx, never a *sql.DB of the app's own); an error fails the
	// registration as a server error, so a failed lookup never lets a name
	// through. An entry with no letter or digit is skipped.
	ReservedNamesFunc func(ctx context.Context) ([]string, error)
	// FoldConfusables compares names and reserved names by their skeleton
	// instead of their lowercased letters and digits: fullwidth and
	// mathematical letters and digits become ASCII, the Cyrillic, Greek
	// and Armenian letters that pass for Latin ones become those, Latin
	// letters lose their diacritics, and 1, i and l count as one letter, as
	// do 0 and o. So "Ａｃｍｅ Docs" (fullwidth) and "Асме Docs" (Cyrillic)
	// are refused for a reserved "Acme"; letter pairs that pass for one
	// letter ("rn" for "m") are not folded. The same comparison (containment,
	// and the short-name rule) applies to the skeletons. Off by default: the
	// comparison stays as described at ReservedNames.
	FoldConfusables bool
	// RefuseMixedScripts refuses a name whose letters come from more than
	// one of the Latin, Cyrillic, Greek and Armenian scripts ("Аcme" with a
	// Cyrillic А), whatever the reserved names: a name spelled across them
	// is how a look-alike is built. Letters of other scripts, digits and
	// symbols do not count, so "Acme 日本" passes. Off by default.
	RefuseMixedScripts bool
	// NameAllowed is the app's own check of the cleaned name (a list kept
	// elsewhere, a rule the options here do not cover); false refuses.
	NameAllowed func(name string) bool
	// KeepDisplayURIs keeps client_uri, logo_uri, tos_uri and policy_uri.
	// Off, they are dropped: a page would show or load URLs the client
	// chose.
	KeepDisplayURIs bool
	// Scopes caps the scopes a connector registers: a registration naming
	// none gets these, one naming some keeps those among them, and one whose
	// every scope is outside them is ErrInvalidScope. nil sets no cap.
	Scopes []string
	// Then is the app's own policy, run last on the metadata these rules
	// left. Whatever it leaves is still checked as every registration is.
	Then RegistrationPolicyFunc
}

// ConnectorRegistrationPolicy builds a RegistrationPolicyFunc from cfg, for
// RegistrationPolicy. A configuration that allows no redirect, or holds an
// entry its field does not take, is ErrBadConnectorRegistration, so a
// mistyped setting stops the start instead of opening registration.
//
// Every registration it lets through:
//   - has only redirect URIs that cfg allows (ErrInvalidRedirectURI
//     otherwise): an exact RedirectURIs entry, https on a RedirectHosts host,
//     or loopback http under AllowLoopback; any URI with a fragment, user
//     information, a backslash, whitespace, a control or a non-ASCII
//     character is refused;
//   - is a public client: token_endpoint_auth_method none whatever it
//     asked, so it gets no secret and must use PKCE; grant and response
//     types are the provider's defaults (authorization_code, refresh_token
//     when served; code);
//   - has a name trimmed, stripped of control, format (bidirectional and
//     zero-width) and private-use characters, with runs of spaces made one,
//     capped at NameMaxRunes, and checked against RefuseMixedScripts,
//     ReservedNames and ReservedNamesFunc (folded under FoldConfusables)
//     and NameAllowed (ErrInvalidClientMetadata);
//   - carries none of: contacts, jwks, jwks_uri, post-logout redirect URIs,
//     the back-channel logout URI, software_statement,
//     dpop_bound_access_tokens, unknown members, and, unless
//     KeepDisplayURIs, client_uri, logo_uri, tos_uri and policy_uri;
//   - has its scopes capped by Scopes.
//
//ds:def id=connectorregistrationpolicy-kp9m6rmn owner=@khanakia stability=stable
func ConnectorRegistrationPolicy(cfg ConnectorRegistration) (RegistrationPolicyFunc, error) {
	c, err := cfg.checked()
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, call *auth.Call, m *ClientMetadata) error {
		loopback, err := c.redirects(m.RedirectURIs)
		if err != nil {
			return err
		}
		if loopback {
			m.ApplicationType = ApplicationTypeNative
		}
		if m.Name, err = c.name(ctx, m.Name); err != nil {
			return err
		}
		m.AuthMethod, m.GrantTypes, m.ResponseTypes = AuthMethodNone, nil, nil
		m.Contacts, m.JWKS, m.JWKSURI, m.PostLogoutRedirectURIs = nil, nil, "", nil
		m.BackchannelLogoutURI, m.BackchannelLogoutSessionRequired = "", false
		m.SoftwareStatement, m.DPoPBoundAccessTokens, m.Extra = "", false, nil
		if !c.KeepDisplayURIs {
			m.ClientURI, m.LogoURI, m.TosURI, m.PolicyURI = "", "", "", ""
		}
		if m.Scope, err = c.scope(m.Scope); err != nil {
			return err
		}
		if c.Then != nil {
			return c.Then(ctx, call, m)
		}
		return nil
	}, nil
}

// connectorRules is a checked ConnectorRegistration, its lists copied and
// its reserved names reduced to the form names are compared in.
type connectorRules struct {
	ConnectorRegistration
	reserved []string
}

// checked validates cfg and copies its lists, so a caller changing them
// later changes nothing.
func (cfg ConnectorRegistration) checked() (connectorRules, error) {
	bad := func(field, format string, args ...any) error {
		return fmt.Errorf("%w: %s: %s", ErrBadConnectorRegistration, field, fmt.Sprintf(format, args...))
	}
	c := connectorRules{ConnectorRegistration: cfg}
	c.RedirectURIs, c.RedirectHosts, c.Scopes = slices.Clone(cfg.RedirectURIs), slices.Clone(cfg.RedirectHosts), slices.Clone(cfg.Scopes)
	if len(c.RedirectURIs) == 0 && len(c.RedirectHosts) == 0 && !c.AllowLoopback {
		return c, bad("RedirectURIs, RedirectHosts, AllowLoopback", "nothing is allowed, so every connector would be refused; name the AI tools' redirect URIs or hosts")
	}
	for _, u := range c.RedirectURIs {
		if _, ok := connectorURL(u); !ok {
			return c, bad("RedirectURIs", "%q is not an https URL with a host or a loopback http URL without fragment or user information", u)
		}
	}
	for _, h := range c.RedirectHosts {
		if !validConnectorHost(h) {
			return c, bad("RedirectHosts", "%q is not a lowercase ASCII host[:port] with no scheme, path or trailing dot", h)
		}
	}
	switch {
	case c.NameMaxRunes == 0:
		c.NameMaxRunes = DefaultConnectorNameRunes
	case c.NameMaxRunes < 0 || c.NameMaxRunes > maxNameRunes:
		return c, bad("NameMaxRunes", "%d is outside 0 to %d", c.NameMaxRunes, maxNameRunes)
	}
	for _, r := range cfg.ReservedNames {
		k := nameKeyFolded(r, c.FoldConfusables)
		if k == "" {
			return c, bad("ReservedNames", "%q has no letter or digit", r)
		}
		c.reserved = append(c.reserved, k)
	}
	for _, s := range c.Scopes {
		if s == "" || strings.ContainsFunc(s, unicode.IsSpace) {
			return c, bad("Scopes", "%q is not one scope", s)
		}
	}
	return c, nil
}

// connectorURL parses a redirect URI a connector may use at all: printable
// ASCII with no backslash, absolute, no fragment, no user information, and
// https on a host or http on a loopback host. loopback reports the second.
func connectorURL(raw string) (loopback bool, ok bool) {
	for i := 0; i < len(raw); i++ {
		if b := raw[i]; b <= ' ' || b >= utf8.RuneSelf || b == '\\' || b == '#' {
			return false, false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" || u.Host == "" || u.Fragment != "" {
		return false, false
	}
	switch u.Scheme {
	case schemeHTTPS:
		return false, !isLoopback(u.Hostname())
	case schemeHTTP:
		return true, slices.Contains(nativeLoopbackHosts, strings.TrimSuffix(u.Host, portOf(u)))
	}
	return false, false
}

// validConnectorHost is a RedirectHosts entry: a lowercase ASCII host with
// an optional port, nothing else.
func validConnectorHost(h string) bool {
	if h == "" || h != strings.ToLower(h) || strings.HasSuffix(h, ".") || strings.ContainsAny(h, "/@\\#?") {
		return false
	}
	u, err := url.Parse(schemeHTTPS + "://" + h)
	if err != nil || u.Host != h || u.Path != "" || u.Hostname() == "" || strings.HasSuffix(u.Hostname(), ".") {
		return false
	}
	for i := 0; i < len(h); i++ {
		if h[i] <= ' ' || h[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// redirects refuses a registration with a redirect URI the rules do not
// allow, and reports whether one is a loopback URI.
func (c connectorRules) redirects(uris []string) (loopback bool, err error) {
	for _, raw := range uris {
		lb, ok := connectorURL(raw)
		switch {
		case !ok:
			return false, ErrInvalidRedirectURI
		case slices.Contains(c.RedirectURIs, raw):
		case lb && c.AllowLoopback:
		case !lb && c.hostAllowed(raw):
		default:
			return false, ErrInvalidRedirectURI
		}
		loopback = loopback || lb
	}
	return loopback, nil
}

// hostAllowed reports whether an https URI's host (with its port, as
// written) is a RedirectHosts entry, compared without case.
func (c connectorRules) hostAllowed(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == schemeHTTPS && slices.Contains(c.RedirectHosts, strings.ToLower(u.Host))
}

// name cleans a connector's name and applies the name rules.
func (c connectorRules) name(ctx context.Context, raw string) (string, error) {
	name := strings.TrimSpace(auth.TruncateRunes(cleanName(raw), c.NameMaxRunes))
	if name == "" {
		if c.AllowEmptyName {
			return "", nil
		}
		return "", ErrInvalidClientMetadata
	}
	if c.RefuseMixedScripts && mixedScripts(name) {
		return "", ErrInvalidClientMetadata
	}
	key := nameKeyFolded(name, c.FoldConfusables)
	for _, r := range c.reserved {
		if reservedHit(key, r) {
			return "", ErrInvalidClientMetadata
		}
	}
	if c.ReservedNamesFunc != nil {
		more, err := c.ReservedNamesFunc(ctx)
		if err != nil {
			return "", err
		}
		for _, r := range more {
			if reservedHit(key, nameKeyFolded(r, c.FoldConfusables)) {
				return "", ErrInvalidClientMetadata
			}
		}
	}
	if c.NameAllowed != nil && !c.NameAllowed(name) {
		return "", ErrInvalidClientMetadata
	}
	return name, nil
}

// cleanName drops control, format (bidirectional controls, zero-width
// characters), private-use, surrogate and replacement characters, and makes
// every run of white space one space, trimmed.
func cleanName(s string) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			space = true
			continue
		case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs), r == utf8.RuneError:
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	return b.String()
}

// scope applies the Scopes cap to a registration's scope.
func (c connectorRules) scope(requested string) (string, error) {
	if c.Scopes == nil {
		return requested, nil
	}
	asked := strings.Fields(requested)
	if len(asked) == 0 {
		return strings.Join(c.Scopes, listSeparator), nil
	}
	kept := slices.DeleteFunc(asked, func(s string) bool { return !slices.Contains(c.Scopes, s) })
	if len(kept) == 0 {
		return "", ErrInvalidScope
	}
	return strings.Join(kept, listSeparator), nil
}

// CIMDAllowOrigins admits client ID metadata documents only from these
// origins, before any fetch: "https://tool.example", or with a port
// ("https://tool.example:8443"), lowercase, no path. A client_id is
// admitted when it is https, has no user information, and its scheme and
// host (with the port, as written, compared without case) are one of them;
// any other is refused as an unknown client. It is checked at every use,
// a stored document included, so an origin taken off the list stops at
// once. It applies on top of CIMDAllow, whichever comes first. No origins,
// or an origin that is not exactly scheme and host, fails auth.New with
// ErrBadConnectorRegistration.
//
//ds:def id=cimdalloworigins-kzr7zcr3 owner=@khanakia stability=stable
func CIMDAllowOrigins(origins ...string) CIMDOption {
	return func(c *cimdConfig) {
		if len(origins) == 0 {
			c.optErrs.JoinOptionErr(fmt.Errorf("%w: oauthprovider.CIMDAllowOrigins: no origin, so every document would be refused", ErrBadConnectorRegistration))
			return
		}
		hosts := make([]string, 0, len(origins))
		for _, o := range origins {
			h, ok := strings.CutPrefix(o, schemeHTTPS+"://")
			if !ok || !validConnectorHost(h) {
				c.optErrs.JoinOptionErr(fmt.Errorf("%w: oauthprovider.CIMDAllowOrigins: %q is not https://host[:port], lowercase, with no path", ErrBadConnectorRegistration, o))
				return
			}
			hosts = append(hosts, h)
		}
		c.allowHosts = append(c.allowHosts, hosts...)
	}
}

// cimdOriginAllowed applies CIMDAllowOrigins to a client_id; true when no
// origins were set.
func (c *cimdConfig) cimdOriginAllowed(clientID string) bool {
	if c.allowHosts == nil {
		return true
	}
	u, err := url.Parse(clientID)
	return err == nil && u.Scheme == schemeHTTPS && u.User == nil && slices.Contains(c.allowHosts, strings.ToLower(u.Host))
}
