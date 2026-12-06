package auth

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Return URLs: where a browser flow (an OAuth callback, a magic link, a
// sign-in page) may send the user afterwards. A redirect to an attacker's
// site after a sign-in is an open redirect, so the target must be the app's
// own path or an origin the deployment trusts, or, for a native app, a
// custom scheme the deployment listed.

// WithLoopbackReturn lets a flow send the browser back to http://127.0.0.1
// or http://[::1] on ANY port, with a path: the return address of a native
// app that signs in through the system browser and listens on an ephemeral
// loopback port (RFC 8252 section 7.3, which says the server must accept any
// port there because the app cannot know it in advance). It affects
// TrustsReturnURL only. It never makes a loopback origin trusted for
// cookie-authenticated mutations: a page served from any local port would
// then be able to make credentialed requests, which is the CSRF the origin
// check exists to refuse, so TrustsOrigin ignores it. Only the two literal
// addresses count, never "localhost": the RFC says not to rely on name
// resolution, and a hosts file can point the name anywhere. Scheme http
// only: TLS on loopback has no certificate to pin. A desktop flow does put a
// credential in that URL (examples/desktop-sign-in sends the hand-off token
// in the query, as RFC 8252 sends the authorization code): it is single-use,
// expires within minutes, goes only to a listener on this machine, and is
// exchanged for a session over bearer. It is not yet bound to the app
// instance that started the flow (no PKCE-style verifier), which is the
// remaining gap for custom-scheme returns, where another app can register
// the same scheme.
//
//ds:def id=opt-withloopbackreturn-6tn4wq8k owner=@khanakia stability=stable
func WithLoopbackReturn() Option { return func(s *settings) { s.loopbackReturn = true } }

// loopbackReturnScheme is the only scheme a loopback return may use.
const loopbackReturnScheme = "http"

// isLoopbackReturn reports whether u is an http URL on the IPv4 or IPv6
// loopback address literal, any port, as WithLoopbackReturn accepts.
func isLoopbackReturn(u *url.URL) bool {
	if !strings.EqualFold(u.Scheme, loopbackReturnScheme) || u.Hostname() == "" {
		return false
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return false
	}
	// Unmap so ::ffff:127.0.0.1 is 127.0.0.1; IsLoopback then covers both
	// 127.0.0.0/8 and ::1, which is what RFC 8252 names.
	return addr.Unmap().IsLoopback()
}

// schemeOnlyPattern matches a trusted-origin entry that names a custom
// scheme and nothing else: "myapp://" or "com.example.app:/".
var schemeOnlyPattern = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*):/+$`)

// parseSchemeOnly returns the scheme of a scheme-only entry, lower-cased.
func parseSchemeOnly(raw string) (string, bool) {
	m := schemeOnlyPattern.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return "", false
	}
	return strings.ToLower(m[1]), true
}

// TrustsReturnURL reports whether target may be the place a flow sends the
// browser to afterwards: a same-site path (IsSameSitePath: "/account", not
// "//evil", no backslash, no control or invisible character, also after
// percent-decoding), an absolute URL whose origin TrustsOrigin accepts, or a
// URL in a custom scheme WithTrustedOrigins listed as "myapp://" (a deep link
// back into a native app), or, under WithLoopbackReturn, an http URL on the
// loopback address on any port. Every target is at most MaxReturnURLLength
// bytes of valid UTF-8 and holds no character IsSameSitePath refuses
// anywhere (a control character, whitespace, an invisible format character,
// a backslash or a slash look-alike). Everything else, "" included, is
// refused. It is the one rule every returnTo and redirectTo goes through. A
// custom-scheme return must carry nothing secret: any app on the device can
// register the scheme, so the session travels as a bearer token in the
// response, never in the URL. Under WithoutOriginCheck every non-empty
// target is accepted unless it is too long or holds one of those
// characters.
//
//ds:def id=core-trustsreturnurl-9tk2mq4w owner=@khanakia stability=stable
func (a *Auth) TrustsReturnURL(target string) bool {
	if !plainReturnTarget(target) {
		return false
	}
	if a.noOriginCheck {
		// WithoutOriginCheck: any destination. The character floor above
		// still holds: it guards the Location header against injection and
		// URL confusion, which is not a destination policy. See its comment
		// for the risk.
		return true
	}
	if strings.HasPrefix(target, "/") {
		return IsSameSitePath(target)
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme == "" {
		return false
	}
	if _, ok := a.trustedSchemes[strings.ToLower(u.Scheme)]; ok {
		return true
	}
	if a.loopbackReturn && isLoopbackReturn(u) {
		return true
	}
	return u.Host != "" && a.TrustsOrigin(u.Scheme+"://"+u.Host)
}

// MaxReturnURLLength is the longest return target, in bytes, that
// TrustsReturnURL and IsSameSitePath accept. A real page address with its
// query fits well inside it; a longer one is refused rather than trimmed. It
// is fixed, not an option: no app needs a longer return address, and a
// setting could only widen what a crafted link may carry.
//
//ds:def id=core-maxreturnurllength-4hx8wd2p owner=@khanakia stability=stable
const MaxReturnURLLength = 4096

// returnPathDecodeRounds is how many times IsSameSitePath percent-decodes a
// path and checks it again: once for the server or router that decodes it,
// once more for a second hop that decodes what the first passed on
// ("%252F" is "%2F" and then "/").
const returnPathDecodeRounds = 2

// Characters a return target never holds, raw or decoded.
const (
	// c0End is the first rune after the C0 control characters
	// (U+0000-U+001F): tab, line feed and carriage return among them, which
	// browsers delete from a URL before parsing it, so "/\t/evil" is
	// "//evil" to them.
	c0End = 0x20
	// asciiDelete is U+007F, a control character outside C0.
	asciiDelete = 0x7f
	// c1Start and c1End bound the C1 control characters (U+0080-U+009F).
	c1Start = 0x80
	c1End   = 0x9f
	// backslash is read as a slash by browsers in an http(s) URL, so "/\evil"
	// is "//evil".
	backslash = '\\'
)

// isSlashLookalike reports whether r looks like or normalizes (Unicode
// NFKC, IDNA) to a slash or a backslash. None is ever part of a real return
// address, and a host name or a later normalization can turn one into a
// real separator.
func isSlashLookalike(r rune) bool {
	switch r {
	case '\u2044', // FRACTION SLASH
		'\u2215', // DIVISION SLASH
		'\u2216', // SET MINUS
		'\u2571', // BOX DRAWINGS LIGHT DIAGONAL UPPER RIGHT TO LOWER LEFT
		'\u2572', // BOX DRAWINGS LIGHT DIAGONAL UPPER LEFT TO LOWER RIGHT
		'\u29f5', // REVERSE SOLIDUS OPERATOR
		'\u29f8', // BIG SOLIDUS
		'\u29f9', // BIG REVERSE SOLIDUS
		'\u0337', // COMBINING SHORT SOLIDUS OVERLAY
		'\u0338', // COMBINING LONG SOLIDUS OVERLAY
		'\ufe68', // SMALL REVERSE SOLIDUS
		'\uff0f', // FULLWIDTH SOLIDUS
		'\uff3c': // FULLWIDTH REVERSE SOLIDUS
		return true
	}
	return false
}

// unsafeReturnRune reports whether r may never appear in a return target: a
// control character (C0, DEL, C1), whitespace or a line or paragraph
// separator, an invisible format character (zero-width space, a direction
// override, the byte-order mark), the Unicode replacement character, a
// backslash or a slash look-alike. allowSpace lets the ASCII space through,
// for a decoded "%20", which is how a real query writes a space.
func unsafeReturnRune(r rune, allowSpace bool) bool {
	switch {
	case r < c0End, r == asciiDelete, r >= c1Start && r <= c1End:
		return true
	case r == ' ':
		return !allowSpace
	case r == backslash, r == utf8.RuneError:
		return true
	case unicode.IsSpace(r), unicode.In(r, unicode.Z, unicode.Cf):
		return true
	}
	return isSlashLookalike(r)
}

// plainReturnTarget is the floor every return target meets, path or URL:
// non-empty, at most MaxReturnURLLength bytes of valid UTF-8, and no rune
// unsafeReturnRune refuses.
func plainReturnTarget(s string) bool {
	if s == "" || len(s) > MaxReturnURLLength || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unsafeReturnRune(r, false) {
			return false
		}
	}
	return true
}

// IsSameSitePath reports whether s is a path on this site and can be
// nothing else to a browser, a router or a server that decodes it: the rule
// TrustsReturnURL applies to a path, exported for an app's own redirect
// (a ?next= on its own page, a gate in front of a route). s must:
//
//   - be at most MaxReturnURLLength bytes of valid UTF-8 and start with
//     exactly one "/" (not "//" or "/\", which a browser reads as another
//     host);
//   - hold no control character (U+0000-U+001F, U+007F, U+0080-U+009F),
//     whitespace, invisible format character, backslash or slash look-alike
//     anywhere: browsers delete tabs and line breaks from a URL, so
//     "/\t/evil" is "//evil" to them, and a line break in a Location header
//     is header injection;
//   - still start with exactly one "/" once its dot segments are resolved
//     ("/..//evil" is "//evil" to a router that normalizes it);
//   - pass the same checks after percent-decoding, once and twice
//     ("/%2F%2Fevil", "/%5Cevil", "/%09/evil", "/%252F/evil"), except that a
//     decoded space is allowed, as a query writes one;
//   - parse as a URL with no scheme, no host and no user.
//
// A query and a fragment are allowed ("/a?tab=2#top"). It never changes s:
// a caller that refuses it falls back to its own default page.
//
//ds:def id=core-issamesitepath-7qp3vz9k owner=@khanakia stability=stable
func IsSameSitePath(s string) bool {
	if !plainReturnTarget(s) || !sameSitePathShape(s) {
		return false
	}
	cur := s
	for range returnPathDecodeRounds {
		dec, err := url.PathUnescape(cur)
		if err != nil || dec == cur {
			// Nothing left to decode, or an escape no decoder accepts
			// ("50%off"): a browser keeps it as written.
			break
		}
		if !utf8.ValidString(dec) || !sameSitePathShape(dec) {
			return false
		}
		for _, r := range dec {
			if unsafeReturnRune(r, true) {
				return false
			}
		}
		cur = dec
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "" && u.Host == "" && u.User == nil && u.Opaque == "" && strings.HasPrefix(u.Path, "/")
}

// sameSitePathShape reports whether s starts with exactly one slash, before
// and after its dot segments are resolved.
func sameSitePathShape(s string) bool {
	if !singleLeadingSlash(s) {
		return false
	}
	path := s
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	return singleLeadingSlash(removeDotSegments(path))
}

// singleLeadingSlash reports whether s starts with "/" followed by anything
// but another "/" or a backslash.
func singleLeadingSlash(s string) bool {
	return strings.HasPrefix(s, "/") && (len(s) == 1 || (s[1] != '/' && s[1] != backslash))
}

// removeDotSegments resolves "." and ".." segments of an absolute path the
// way RFC 3986 section 5.2.4 and browsers do ("/a/../b" is "/b", "/..//x" is
// "//x"). Empty segments are kept, which is what makes "//x" visible.
func removeDotSegments(path string) string {
	segs := strings.Split(path, "/")[1:]
	out := make([]string, 0, len(segs))
	for i, seg := range segs {
		last := i == len(segs)-1
		switch seg {
		case ".":
			if last {
				out = append(out, "")
			}
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			if last {
				out = append(out, "")
			}
		default:
			out = append(out, seg)
		}
	}
	return "/" + strings.Join(out, "/")
}
