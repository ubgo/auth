package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Plugin cookies: a plugin or a hook keeps a small value in the browser
// under a name of its own (the two_factor state cookie, say). The core
// records the cookie as an effect; the transport names it beside the core's
// cookies (authhttp: __Host-auth_<name>, under the same CookiePrefix and
// CookieDomain rules) and gives it the same fixed attributes: HttpOnly,
// Secure, Path=/, SameSite=Lax or stricter. A plugin chooses the name, the
// value and the expiry, never an attribute, so no plugin can weaken the
// rules every other cookie follows.

// CookieNamePattern is what a plugin cookie's name may look like: lower
// case, digits and underscores, starting with a letter, at most 32
// characters, so the transport can put it in a cookie name as is.
//
//ds:def id=core-cookienamepattern-4xk9wq2m owner=@khanakia stability=stable
var CookieNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// reservedCookieNames are the names of the core's own cookies, after the app
// prefix: a plugin cookie under one of them would overwrite the session.
var reservedCookieNames = []string{"session", "flow", "session_cache", "device", KnownBrowserCookie}

// reservedCookiePrefix starts the names of the multi-session account
// cookies, one per signed-in account.
const reservedCookiePrefix = "account_"

// ErrBadCookieName is the error for a plugin cookie name that does not match
// CookieNamePattern or is one of the core's own cookies.
var ErrBadCookieName = errors.New("auth: bad cookie name")

// CheckCookieName reports whether name may be a plugin cookie's name:
// CookieNamePattern, and none of the core's own cookies (session, flow,
// session_cache, device, known_browser, account_*). A transport may call it to refuse a
// name before it reads one.
func CheckCookieName(name string) error {
	if !CookieNamePattern.MatchString(name) {
		return fmt.Errorf("%w: %q must match %s", ErrBadCookieName, name, CookieNamePattern)
	}
	for _, r := range reservedCookieNames {
		if name == r {
			return fmt.Errorf("%w: %q is one of the core's cookies", ErrBadCookieName, name)
		}
	}
	if strings.HasPrefix(name, reservedCookiePrefix) {
		return fmt.Errorf("%w: %q is in the core's %s* names", ErrBadCookieName, name, reservedCookiePrefix)
	}
	return nil
}

// SetCookie records a plugin cookie for the transport to set: name (see
// CheckCookieName), value, and expiresAt, when the browser drops it; a zero
// expiresAt deletes the cookie. Like every effect it reaches the client only
// if the call succeeds. The value is readable by nobody but the server
// (HttpOnly) but is NOT protected from the client changing it: anything the
// server must trust goes through Call.SetSignedCookie.
func (e *Effects) SetCookie(name, value string, expiresAt time.Time) error {
	if err := CheckCookieName(name); err != nil {
		return err
	}
	e.add(Effect{Kind: EffectCookie, Name: name, Value: value, ExpiresAt: expiresAt})
	return nil
}

// SetCrossSiteCookie is SetCookie for a value the browser must send back on
// a cross-site POST, such as a SAML IdP's post to the assertion consumer
// service, which a SameSite=Lax cookie never rides: the transport gives it
// SameSite=None (keeping Secure and HttpOnly; where cookies are not Secure,
// as under authhttp.WeakenCookies, it stays Lax, since browsers refuse
// SameSite=None without Secure). Use it only to bind a flow to the browser
// that started it, never for a credential: a cookie sent cross-site is
// exactly what CSRF rides on. A CrossSiteForm operation reads it with
// Call.Cookie like any plugin cookie.
func (e *Effects) SetCrossSiteCookie(name, value string, expiresAt time.Time) error {
	if err := CheckCookieName(name); err != nil {
		return err
	}
	e.add(Effect{Kind: EffectCookie, Name: name, Value: value, ExpiresAt: expiresAt, CrossSite: true})
	return nil
}

// Cookie returns the value of plugin cookie name as the client sent it, and
// whether it sent one. A Go call, or a transport without cookies, has none.
func (c *Call) Cookie(name string) (string, bool) { return RequestCookie(c.ctx, name) }

// RequestCookie is Call.Cookie for code that holds only the context, such as
// a data hook.
func RequestCookie(ctx context.Context, name string) (string, bool) {
	st := stateFrom(ctx)
	if st == nil || st.req.Cookie == nil || CheckCookieName(name) != nil {
		return "", false
	}
	return st.req.Cookie(name)
}

// KeyLabelCookies is the WithSecret label of the key that signs plugin
// cookies (Call.SetSignedCookie).
//
//ds:def id=core-keylabelcookies-7nq2wd4k owner=@khanakia stability=stable
const KeyLabelCookies = "cookies"

// signedCookieSeparator splits a signed cookie's three parts: the value,
// its expiry and the MAC. base64url and decimal digits never hold it.
const signedCookieSeparator = "."

// signedCookieMACLabel starts every signed cookie's MAC input. It names the
// format (the expiry is signed), so a MAC of the earlier format, which
// covered "cookies\x00name\x00value" and no expiry, can never verify as one
// of this format, whatever the value held.
const signedCookieMACLabel = KeyLabelCookies + ".v2"

// cookieMAC signs value and its expiry (Unix seconds) under key, bound to
// the cookie's name so a value signed for one cookie never verifies as
// another's, and to the expiry so the client cannot extend it.
func cookieMAC(key []byte, name string, expires int64, value string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(signedCookieMACLabel + "\x00" + name + "\x00" + strconv.FormatInt(expires, 10) + "\x00" + value))
	return m.Sum(nil)
}

// signedCookieExpiry is the expiry a signed value carries: expiresAt in Unix
// seconds, or 0 for a zero expiresAt (a deletion), which never verifies.
func signedCookieExpiry(expiresAt time.Time) int64 {
	if expiresAt.IsZero() {
		return 0
	}
	return expiresAt.Unix()
}

// SetSignedCookie is SetCookie with the value signed: base64url of the
// value, a dot, expiresAt in Unix seconds, a dot, and an HMAC-SHA256 over
// the cookie's name, that expiry and the value under the key WithSecret
// derives for KeyLabelCookies. The client can read the value's encoding but
// not change it or its expiry, and SignedCookie refuses any value it did not
// sign and any value past its expiry, by the server's clock, even when the
// browser kept the cookie longer or the value was copied elsewhere. A zero
// expiresAt deletes the cookie, as SetCookie, and a value signed with it
// never verifies. Without WithSecret it is ErrNoSecret.
func (c *Call) SetSignedCookie(name, value string, expiresAt time.Time) error {
	if err := CheckCookieName(name); err != nil {
		return err
	}
	signed, err := c.Auth.signCookieValue(name, value, expiresAt)
	if err != nil {
		return err
	}
	return c.Effects.SetCookie(name, signed, expiresAt)
}

// signCookieValue is the signed form SetSignedCookie stores for value under
// cookie name: base64url of the value, the expiry in Unix seconds and the
// MAC, joined by signedCookieSeparator. The core's own signed cookies
// (KnownBrowserCookie) use it too, so every signed cookie has one format and
// one verifier. Without WithSecret it is ErrNoSecret.
func (a *Auth) signCookieValue(name, value string, expiresAt time.Time) (string, error) {
	key, err := a.cfg.DeriveKey(KeyLabelCookies)
	if err != nil {
		return "", err
	}
	exp := signedCookieExpiry(expiresAt)
	return base64.RawURLEncoding.EncodeToString([]byte(value)) + signedCookieSeparator + strconv.FormatInt(exp, 10) +
		signedCookieSeparator + base64.RawURLEncoding.EncodeToString(cookieMAC(key, name, exp, value)), nil
}

// SignedCookie returns the value of a cookie SetSignedCookie set, and false
// when the client sent none, one whose signature does not verify under any
// WithSecret key (the current one or one before a rotation; compared in
// constant time), or one whose signed expiry has passed by Auth.Now. A value
// signed before the expiry was part of the signature (no expiry part) is
// refused like any unsigned value.
func (c *Call) SignedCookie(name string) (string, bool) {
	raw, ok := c.Cookie(name)
	if !ok {
		return "", false
	}
	return c.Auth.verifyCookieValue(name, raw)
}

// verifyCookieValue is SignedCookie's check of raw, the value the client
// sent for cookie name: the canonical format, a MAC that verifies under one
// of the WithSecret keys (compared in constant time) and a signed expiry
// still ahead of Auth.Now.
func (a *Auth) verifyCookieValue(name, raw string) (string, bool) {
	enc, rest, ok := strings.Cut(raw, signedCookieSeparator)
	if !ok {
		return "", false
	}
	expPart, mac, ok := strings.Cut(rest, signedCookieSeparator)
	if !ok {
		return "", false
	}
	exp, err := strconv.ParseInt(expPart, 10, 64)
	if err != nil || strconv.FormatInt(exp, 10) != expPart {
		// Only the canonical decimal form SetSignedCookie writes.
		return "", false
	}
	value, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return "", false
	}
	got, err := base64.RawURLEncoding.DecodeString(mac)
	if err != nil {
		return "", false
	}
	keys, err := a.cfg.DeriveKeys(KeyLabelCookies)
	if err != nil {
		return "", false
	}
	verified := false
	for _, key := range keys {
		if hmac.Equal(got, cookieMAC(key, name, exp, string(value))) {
			verified = true
			break
		}
	}
	if !verified || exp <= a.Now().Unix() {
		return "", false
	}
	return string(value), true
}
