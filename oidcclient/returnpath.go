package oidcclient

import (
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxReturnPathLength is the longest return path, in bytes, isSameSitePath
// accepts, auth.MaxReturnURLLength.
const maxReturnPathLength = 4096

// returnPathDecodeRounds is how many times isSameSitePath percent-decodes a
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
// non-empty, at most maxReturnPathLength bytes of valid UTF-8, and no rune
// unsafeReturnRune refuses.
func plainReturnTarget(s string) bool {
	if s == "" || len(s) > maxReturnPathLength || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unsafeReturnRune(r, false) {
			return false
		}
	}
	return true
}

// isSameSitePath is the return-URL floor, the rule of auth.IsSameSitePath
// (this module depends on no other, so it keeps its own copy, and both run
// testdata/return-paths.json): a path on this origin that starts with
// exactly one "/", before and after its dot segments are resolved and
// after percent-decoding once and twice; no control character, whitespace,
// invisible format character, backslash or slash look-alike, raw or
// decoded (a decoded space aside); at most maxReturnPathLength bytes of
// valid UTF-8; no scheme, host or user. Browsers strip tabs and line breaks
// from a URL before parsing it, so "/\t/evil" would become "//evil", and a
// line break in a Location header is header injection.
func isSameSitePath(s string) bool {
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
