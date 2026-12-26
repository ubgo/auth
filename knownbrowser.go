package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Known browsers: a browser that signed in to an account holds a signed
// cookie for it, and its attempts at that account are counted apart from
// everyone else's, so a stranger who knows the address cannot spend the
// owner's per-account budget. The design, what ends a known browser and what
// an answer reveals are in docs/concepts/known-browsers.md.

// KnownBrowserCookie is the name of the core's known-browser cookie, after
// the app prefix (authhttp: __Host-auth_known_browser). It is one of the
// reserved names CheckCookieName refuses to a plugin.
//
//ds:def id=core-knownbrowsercookie-8tw4kq2n owner=@khanakia stability=stable
const KnownBrowserCookie = "known_browser"

// DefaultKnownBrowserLifetime is how long a known-browser cookie and each of
// its entries last after the sign-in that wrote them, when
// WithKnownBrowserLifetime is not given. Long, because the cookie matters
// when someone signs in again after a long session ended, and every good
// sign-in renews it; under the 400 days browsers cap a cookie at.
//
//ds:def id=core-defaultknownbrowserlifetime-3qk8wn5t owner=@khanakia stability=stable
const DefaultKnownBrowserLifetime = 180 * 24 * time.Hour

// MaxKnownBrowserAccounts is how many accounts one known-browser cookie
// remembers: a shared family computer, a person with a work and a home
// account. The oldest entry goes first when another account signs in, which
// keeps the cookie small.
//
//ds:def id=core-maxknownbrowseraccounts-6vm2pq8k owner=@khanakia stability=stable
const MaxKnownBrowserAccounts = 5

// KeyLabelKnownBrowser is the WithSecret label of the key that computes a
// known-browser entry's account and binding tags. The cookie itself is
// signed under KeyLabelCookies, like every signed cookie.
//
//ds:def id=core-keylabelknownbrowser-2nv7xq4m owner=@khanakia stability=stable
const KeyLabelKnownBrowser = "known_browser"

// KnownBrowserLookup finds the account a call's input names and the current
// fingerprint of the credential the operation checks, for
// KnownBrowserRateRules: the user id and, for a password, the stored hash.
// An empty userID (no such account, no such credential) counts the call as a
// stranger's. An error fails the call, as a rate store's error does. It is
// called only when the browser holds a verified entry for the identifier the
// input names, outside any transaction, and it must never return the
// fingerprint to a client.
//
//ds:def id=core-knownbrowserlookup-5hq9wm3t owner=@khanakia stability=stable
type KnownBrowserLookup func(ctx context.Context, c *Call) (userID, fingerprint string, err error)

// KnownBrowserRateRules returns the two ByFunc rules that replace one
// per-account (ByIdentifier) rule of operation match, each with limit and
// window: one counts every caller whose browser is not known for the account
// the input names, under the account alone, as the ByIdentifier rule did;
// the other counts a known browser under the account and that browser's id.
// Each call is counted by exactly one of them, so strangers who spend the
// shared budget do not lock the owner's own browser out, and a stolen cookie
// still has a limit, shared with every copy of it. The operation's input
// must be KindIdentified, and a good sign-in calls Call.RememberBrowser with
// the same fingerprint lookup returns. Without WithSecret, or with
// WithKnownBrowserLifetime(0), no browser is known and the first rule counts
// every call.
//
//ds:def id=core-knownbrowserraterules-7pk3wz8q owner=@khanakia stability=stable
func KnownBrowserRateRules(match EndpointID, limit int, window time.Duration, lookup KnownBrowserLookup) []RateRule {
	stranger := func(ctx context.Context, c *Call) (string, error) {
		browser, err := c.knownBrowser(ctx, lookup)
		if err != nil || browser != "" {
			return "", err
		}
		return c.known.rateID, nil
	}
	known := func(ctx context.Context, c *Call) (string, error) {
		browser, err := c.knownBrowser(ctx, lookup)
		if err != nil || browser == "" {
			return "", err
		}
		return c.known.rateID + knownBrowserKeySeparator + browser, nil
	}
	return []RateRule{
		{Match: match, Key: ByFunc, Limit: limit, Window: window, KeyFunc: stranger},
		{Match: match, Key: ByFunc, Limit: limit, Window: window, KeyFunc: known},
	}
}

// WithKnownBrowserLifetime overrides DefaultKnownBrowserLifetime, how long a
// known-browser cookie lasts after a good sign-in. 0 switches known browsers
// off: no cookie is written and none is recognised, so every attempt is
// counted under the account alone, as before the feature. New refuses a
// negative value.
//
//ds:def id=opt-withknownbrowserlifetime-9wd2mk6r owner=@khanakia stability=stable
func WithKnownBrowserLifetime(d time.Duration) Option {
	return func(s *settings) { s.knownBrowserLife, s.knownBrowserLifeSet = d, true }
}

// RememberBrowser marks the calling browser as known for userID after a good
// sign-in: it writes this account's entry first in the known-browser cookie,
// bound to the identifier the input names, the user id and fingerprint (the
// value the operation's KnownBrowserLookup returns), keeps the browser id
// and the other accounts' live entries of a cookie that verifies, and sets
// the cookie to last the known-browser lifetime from now. Like every effect
// the cookie reaches the client only when the call succeeds. Without
// WithSecret, with known browsers off, for an input that names no
// identifier, for a Go call with no request, and for a client that asked
// for its token in the response (bearer or refresh delivery, which gets no
// cookie of any kind), it does nothing.
//
//ds:def id=core-rememberbrowser-4mx8qt2w owner=@khanakia stability=stable
func (c *Call) RememberBrowser(userID, fingerprint string) error {
	a := c.Auth
	if a.knownBrowserLife <= 0 || !a.cfg.HasSecret() || c.known.rateID == "" {
		return nil
	}
	if st := stateFrom(c.ctx); st == nil || st.req.Delivery.Bearer() {
		return nil
	}
	keys, err := a.cfg.DeriveKeys(KeyLabelKnownBrowser)
	if err != nil {
		return fmt.Errorf("auth: known browser: %w", err)
	}
	now := a.now()
	jar, ok := c.knownBrowserJar()
	if !ok {
		jar = knownBrowserJar{browser: randomBytes(knownBrowserIDSize)}
	}
	entry := knownBrowserEntry{issuedAt: now.UnixMilli()}
	copy(entry.account[:], knownBrowserTag(keys[0], knownBrowserTagAccount, c.known.rateID))
	copy(entry.binding[:], knownBrowserTag(keys[0], knownBrowserTagBinding, userID, fingerprint))
	kept := []knownBrowserEntry{entry}
	for _, e := range jar.entries {
		if len(kept) == MaxKnownBrowserAccounts {
			break
		}
		if a.knownBrowserEnded(e, now) || e.names(keys, c.known.rateID) {
			continue
		}
		kept = append(kept, e)
	}
	jar.entries = kept
	expires := now.Add(a.knownBrowserLife)
	signed, err := a.signCookieValue(KnownBrowserCookie, string(jar.encode()), expires)
	if err != nil {
		return fmt.Errorf("auth: known browser: %w", err)
	}
	// The name is reserved, so it bypasses SetCookie's check on purpose:
	// only the core writes this cookie.
	c.Effects.add(Effect{Kind: EffectCookie, Name: KnownBrowserCookie, Value: signed, ExpiresAt: expires})
	return nil
}

// knownBrowserKeySeparator joins the identifier and the browser id in the
// known rule's counter key; the identifier is normalized text and the id hex,
// so neither holds it.
const knownBrowserKeySeparator = "\x00"

// knownBrowserIDSize is the bytes of the random browser id, 128 bits.
const knownBrowserIDSize = 16

// knownBrowserTagSize is the bytes of an account or binding tag kept in the
// cookie: 128 bits of HMAC-SHA256, past any forgery a guess could reach.
const knownBrowserTagSize = 16

// knownBrowserVersion is the first byte of the cookie's value, so a later
// format can be told apart and refused.
const knownBrowserVersion byte = 1

// Tag domains, so an account tag can never verify as a binding tag.
const (
	knownBrowserTagAccount = "identifier"
	knownBrowserTagBinding = "binding"
)

// knownBrowserEntrySize is one encoded entry: the two tags and the
// issued-at milliseconds.
const knownBrowserEntrySize = 2*knownBrowserTagSize + 8

// knownBrowserEntry is one account's entry in the cookie.
type knownBrowserEntry struct {
	account  [knownBrowserTagSize]byte
	binding  [knownBrowserTagSize]byte
	issuedAt int64
}

// names reports whether the entry's account tag is identifier's under one of
// keys, compared in constant time.
func (e knownBrowserEntry) names(keys [][]byte, identifier string) bool {
	found := false
	for _, k := range keys {
		if hmac.Equal(e.account[:], knownBrowserTag(k, knownBrowserTagAccount, identifier)) {
			found = true
		}
	}
	return found
}

// binds reports whether the entry's binding tag is userID's and
// fingerprint's under one of keys, compared in constant time.
func (e knownBrowserEntry) binds(keys [][]byte, userID, fingerprint string) bool {
	found := false
	for _, k := range keys {
		if hmac.Equal(e.binding[:], knownBrowserTag(k, knownBrowserTagBinding, userID, fingerprint)) {
			found = true
		}
	}
	return found
}

// knownBrowserJar is the cookie's decoded value: the browser id and the
// entries, newest first.
type knownBrowserJar struct {
	browser []byte
	entries []knownBrowserEntry
}

// encode is the jar's value before signing: the version, the browser id and
// each entry.
func (j knownBrowserJar) encode() []byte {
	out := make([]byte, 0, 1+knownBrowserIDSize+len(j.entries)*knownBrowserEntrySize)
	out = append(out, knownBrowserVersion)
	out = append(out, j.browser...)
	for _, e := range j.entries {
		out = append(out, e.account[:]...)
		out = append(out, e.binding[:]...)
		out = binary.BigEndian.AppendUint64(out, uint64(e.issuedAt))
	}
	return out
}

// errKnownBrowserFormat is a verified value whose layout is not this
// version's; it is treated as no cookie.
var errKnownBrowserFormat = errors.New("auth: known browser: unknown format")

// decodeKnownBrowserJar reverses encode.
func decodeKnownBrowserJar(b []byte) (knownBrowserJar, error) {
	if len(b) < 1+knownBrowserIDSize || b[0] != knownBrowserVersion {
		return knownBrowserJar{}, errKnownBrowserFormat
	}
	rest := b[1+knownBrowserIDSize:]
	if len(rest)%knownBrowserEntrySize != 0 || len(rest)/knownBrowserEntrySize > MaxKnownBrowserAccounts {
		return knownBrowserJar{}, errKnownBrowserFormat
	}
	j := knownBrowserJar{browser: append([]byte(nil), b[1:1+knownBrowserIDSize]...)}
	for len(rest) > 0 {
		var e knownBrowserEntry
		copy(e.account[:], rest[:knownBrowserTagSize])
		copy(e.binding[:], rest[knownBrowserTagSize:2*knownBrowserTagSize])
		e.issuedAt = int64(binary.BigEndian.Uint64(rest[2*knownBrowserTagSize : knownBrowserEntrySize]))
		j.entries = append(j.entries, e)
		rest = rest[knownBrowserEntrySize:]
	}
	return j, nil
}

// knownBrowserTag is the HMAC-SHA256 of the domain and parts under key, cut
// to knownBrowserTagSize. Parts are joined by NUL, which none of them holds
// (identifiers are normalized text, ids and hashes printable).
func knownBrowserTag(key []byte, domain string, parts ...string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(KeyLabelKnownBrowser + ".v1\x00" + domain))
	for _, p := range parts {
		m.Write([]byte{0})
		m.Write([]byte(p))
	}
	return m.Sum(nil)[:knownBrowserTagSize]
}

// knownBrowserJar reads and verifies the request's known-browser cookie.
// false for no cookie, a signature or expiry that fails, or another layout.
func (c *Call) knownBrowserJar() (knownBrowserJar, bool) {
	st := stateFrom(c.ctx)
	if st == nil || st.req.Cookie == nil {
		return knownBrowserJar{}, false
	}
	raw, ok := st.req.Cookie(KnownBrowserCookie)
	if !ok {
		return knownBrowserJar{}, false
	}
	value, ok := c.Auth.verifyCookieValue(KnownBrowserCookie, raw)
	if !ok {
		return knownBrowserJar{}, false
	}
	jar, err := decodeKnownBrowserJar([]byte(value))
	if err != nil {
		return knownBrowserJar{}, false
	}
	return jar, true
}

// knownBrowserEnded reports whether an entry is past the lifetime by now.
func (a *Auth) knownBrowserEnded(e knownBrowserEntry, now time.Time) bool {
	return !now.Before(time.UnixMilli(e.issuedAt).Add(a.knownBrowserLife))
}

// knownBrowserCall is a Call's known-browser state.
type knownBrowserCall struct {
	// rateID is the normalized identifier the input names (KindIdentified),
	// set by the pipeline before the per-account rules run; "" for an input
	// that names none. Known-browser rules count by it.
	rateID string
	// verdict is computed by the first known-browser rule and reused by the
	// second; nil until then.
	verdict *knownVerdict
}

// knownVerdict is a call's answer to "is this browser known for the account
// the input names", computed once and shared by the two rules.
type knownVerdict struct {
	browser string
	err     error
}

// knownBrowser returns the hex browser id when the call's browser is known
// for the account its input names, and "" when it is not: see
// docs/concepts/known-browsers.md for every condition. The database is read
// only when a verified entry names the identifier typed.
func (c *Call) knownBrowser(ctx context.Context, lookup KnownBrowserLookup) (string, error) {
	if c.known.verdict == nil {
		browser, err := c.resolveKnownBrowser(ctx, lookup)
		c.known.verdict = &knownVerdict{browser: browser, err: err}
	}
	return c.known.verdict.browser, c.known.verdict.err
}

func (c *Call) resolveKnownBrowser(ctx context.Context, lookup KnownBrowserLookup) (string, error) {
	a := c.Auth
	if a.knownBrowserLife <= 0 || !a.cfg.HasSecret() || c.known.rateID == "" {
		return "", nil
	}
	jar, ok := c.knownBrowserJar()
	if !ok {
		return "", nil
	}
	keys, err := a.cfg.DeriveKeys(KeyLabelKnownBrowser)
	if err != nil {
		return "", fmt.Errorf("auth: known browser: %w", err)
	}
	now := a.now()
	var candidates []knownBrowserEntry
	for _, e := range jar.entries {
		if e.names(keys, c.known.rateID) && !a.knownBrowserEnded(e, now) {
			candidates = append(candidates, e)
		}
	}
	if len(candidates) == 0 {
		return "", nil
	}
	userID, fingerprint, err := lookup(ctx, c)
	if err != nil {
		return "", fmt.Errorf("auth: known browser: %w", err)
	}
	if userID == "" {
		return "", nil
	}
	var entry *knownBrowserEntry
	for i := range candidates {
		if candidates[i].binds(keys, userID, fingerprint) {
			entry = &candidates[i]
			break
		}
	}
	if entry == nil {
		return "", nil
	}
	u, err := a.CheckedUser(ctx, userID)
	if errors.Is(err, ErrUserNotFound) || errors.Is(err, ErrUserRefused) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("auth: known browser: %w", err)
	}
	// Compared in milliseconds, the entry's precision: an entry written in
	// the same millisecond as the cutoff is the sign-in that followed it
	// (change-expired ends every session, then signs in, in one call).
	if u.SessionsValidAfter != nil && entry.issuedAt < u.SessionsValidAfter.UnixMilli() {
		return "", nil
	}
	return hex.EncodeToString(jar.browser), nil
}
