package oauth

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// CallbackOrigin registers the redirect URI on another origin than the one
// people open: the plugin sends origin + "/auth/oauth/<provider>/callback"
// to every provider, and CallbackRelay, mounted in front of the app's
// routes, answers a callback that arrives on that origin with a redirect to
// the same path and query on the app's base URL, where the flow began and
// its cookie lives.
//
// For an app whose own origin a provider refuses as a redirect URI: a local
// clone on a ".localhost" name, which Google does not accept, registers
// http://localhost:<port> instead; an app behind a gateway may need the
// same.
//
// origin is an http(s) origin with no path, query or fragment, on another
// host than auth.WithBaseURL (the relay tells the two apart by the
// request's host). An empty origin, or the base URL itself, turns the
// option off. The providers named in keep stay on the base URL: a stand-in
// the app serves itself needs no relay and accepts only the app's own
// callback. auth.New refuses an origin that is not one, the base URL's own
// host, a base URL that is not an origin, and CallbackOrigin together with
// CallbackURL.
//
//ds:def id=oauth-callbackorigin-3nq7wk5x owner=@khanakia stability=stable
func CallbackOrigin(origin string, keep ...string) Option {
	return func(p *Plugin) {
		p.callbackOrigin = strings.TrimSpace(origin)
		p.callbackKeep = append(p.callbackKeep, keep...)
	}
}

// ErrCallbackOrigin wraps every refusal of CallbackOrigin at auth.New.
var ErrCallbackOrigin = errors.New("oauth.CallbackOrigin")

// errNotOrigin refuses an address that is not scheme://host[:port].
var errNotOrigin = errors.New("must be an http(s) origin such as https://example.com, with no path, query or fragment")

// parseOrigin parses an http(s) origin with no path.
func parseOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSuffix(raw, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errNotOrigin
	}
	return u, nil
}

// Callbacks is where provider callbacks arrive and what to register at a
// provider, worked out from the app's base URL and an optional callback
// origin, with no plugin and no provider: what an app needs before any
// provider is configured, when its set-up page must already show the
// redirect address to register, a bad callback origin must already fail the
// start, and callbacks must already be relayed. It is the code CallbackOrigin,
// (*Plugin).RedirectURI and (*Plugin).CallbackRelay run on, so the two can
// never disagree. Build it with NewCallbacks (or NewCallbacksAt for a
// handler mounted elsewhere than DefaultMountPrefix); the nil value relays
// nothing and has no redirect URI.
type Callbacks struct {
	// base is the base URL without its trailing slash, as given.
	base string
	// prefix is where the app mounts the auth handler: the callback paths
	// are prefix + "/oauth/<provider>/callback".
	prefix string
	// to and origin are the parsed base URL and callback origin when the
	// relay is on; nil when it is off.
	to     *url.URL
	origin *url.URL
	keep   []string
}

// NewCallbacks checks a callback origin against the app's base URL, by
// CallbackOrigin's rules and with its refusals (each wraps
// ErrCallbackOrigin): origin must be an http(s) origin with no path, query
// or fragment on another host than baseURL, which must then be an origin
// too. An empty origin, or the base URL itself, is no relay: the redirect
// URIs are on the base URL and Relay passes everything on. The providers
// named in keep stay on the base URL.
//
// Give it the same base URL as auth.WithBaseURL and the same origin and
// keep as CallbackOrigin, and its answers are the plugin's own.
//
//ds:def id=oauth-newcallbacks-6t2wk9qm owner=@khanakia stability=stable
func NewCallbacks(baseURL, origin string, keep ...string) (*Callbacks, error) {
	return NewCallbacksAt(DefaultMountPrefix, baseURL, origin, keep...)
}

// NewCallbacksAt is NewCallbacks for an app that mounts the auth handler at
// prefix instead of DefaultMountPrefix (the value it gives authhttp.Prefix
// and MountPrefix): the redirect URIs and the paths Relay answers are
// prefix + "/oauth/<provider>/callback". prefix must start with "/" and may
// not end with one or be "/" alone; a bad prefix is refused with an error
// wrapping ErrMountPrefix. The origin's refusals are NewCallbacks'.
//
// Give it the same prefix as MountPrefix, and its answers are the plugin's
// own.
//
//ds:def id=oauth-newcallbacksat-z2fjywq6 owner=@khanakia stability=stable
func NewCallbacksAt(prefix, baseURL, origin string, keep ...string) (*Callbacks, error) {
	if err := checkMountPrefix(prefix); err != nil {
		return nil, err
	}
	origin = strings.TrimSpace(origin)
	c := &Callbacks{base: strings.TrimSuffix(baseURL, "/"), prefix: prefix, keep: keep}
	if origin == "" || strings.TrimSuffix(origin, "/") == c.base {
		return c, nil
	}
	if baseURL == "" {
		return nil, fmt.Errorf("%w: needs auth.WithBaseURL, the origin callbacks are relayed to", ErrCallbackOrigin)
	}
	b, err := parseOrigin(baseURL)
	if err != nil {
		return nil, fmt.Errorf("%w: the base URL %w", ErrCallbackOrigin, err)
	}
	o, err := parseOrigin(origin)
	if err != nil {
		return nil, fmt.Errorf("%w: the origin %w", ErrCallbackOrigin, err)
	}
	if strings.EqualFold(b.Host, o.Host) {
		return nil, fmt.Errorf("%w: the origin must use another host than the base URL", ErrCallbackOrigin)
	}
	c.base, c.to, c.origin = b.String(), b, o
	return c, nil
}

// Relays reports whether callbacks arrive on another origin than the base
// URL, so Relay has something to do.
func (c *Callbacks) Relays() bool { return c != nil && c.origin != nil }

// RedirectURI is the redirect URI of provider under the mount prefix
// (DefaultMountPrefix unless NewCallbacksAt named another), the address to
// register at that provider: the callback origin +
// "/auth/oauth/<provider>/callback" when there is one and the provider is
// not kept on the base URL, the base URL + the same path otherwise. It
// answers for any provider name, configured or not; "" for a nil Callbacks
// or one built without a base URL.
//
//ds:def id=oauth-callbacks-redirecturi-3n8xq5wt owner=@khanakia stability=stable
func (c *Callbacks) RedirectURI(provider string) string {
	if c == nil || c.base == "" {
		return ""
	}
	if c.origin != nil && !slices.Contains(c.keep, provider) {
		return c.origin.String() + callbackPath(c.prefix, provider)
	}
	return c.base + callbackPath(c.prefix, provider)
}

// Relay is the handler half: mount it in front of every route of the app. A
// GET of a provider's callback path (/auth/oauth/<provider>/callback) that
// arrives on the callback origin's host is answered with a 302 to the same
// path and query on the base URL, marked Cache-Control: no-store because a
// code works once; everything else (another path, another method, another
// host, the same path reaching the app through its base URL) goes to next
// untouched. It redirects nowhere but the base URL, so it can never send a
// browser to another site. With no callback origin, and on a nil Callbacks,
// it passes everything to next.
//
//ds:def id=oauth-callbacks-relay-9k4wm2qx owner=@khanakia stability=stable
func (c *Callbacks) Relay(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !c.relay(w, r) {
			next.ServeHTTP(w, r)
		}
	})
}

// relay answers r when it is a callback on the callback origin, and reports
// whether it did.
func (c *Callbacks) relay(w http.ResponseWriter, r *http.Request) bool {
	if !c.Relays() || r.Method != http.MethodGet || !isCallbackPath(c.prefix, r.URL.Path) || !strings.EqualFold(relayHost(r), c.origin.Host) {
		return false
	}
	to := *c.to
	to.Path = r.URL.Path
	to.RawQuery = r.URL.RawQuery
	// No caching: a code is single-use and must not be replayed from a
	// cached redirect.
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, to.String(), http.StatusFound)
	return true
}

// buildCallbackOrigin checks CallbackOrigin against the base URL
// (NewCallbacks) and, when it is on, sets the redirect URI function and the
// relay.
func (p *Plugin) buildCallbackOrigin(baseURL string) error {
	if p.callbackOrigin == "" || strings.TrimSuffix(p.callbackOrigin, "/") == strings.TrimSuffix(baseURL, "/") {
		return nil
	}
	if p.callback != nil {
		return fmt.Errorf("%w: given together with oauth.CallbackURL; the redirect URI has one source", ErrCallbackOrigin)
	}
	c, err := NewCallbacksAt(p.prefix(), baseURL, p.callbackOrigin, p.callbackKeep...)
	if err != nil {
		return err
	}
	p.relay, p.callback = c, c.RedirectURI
	return nil
}

// callbackPath is a provider's callback path under the mount prefix.
func callbackPath(prefix, provider string) string {
	if prefix == "" {
		prefix = DefaultMountPrefix
	}
	return prefix + "/" + PluginName + stepPath(provider, stepCallback)
}

// isCallbackPath reports whether path is some provider's callback path
// under the mount prefix, the only paths the relay answers.
func isCallbackPath(prefix, path string) bool {
	if prefix == "" {
		prefix = DefaultMountPrefix
	}
	rest, ok := strings.CutPrefix(path, prefix+"/")
	if !ok {
		return false
	}
	parts := strings.Split(rest, "/")
	return len(parts) == 3 && parts[0] == PluginName && parts[1] != "" && parts[2] == stepCallback
}

// relayHost is the host the browser addressed: the first X-Forwarded-Host
// when a proxy set one, else Host. Trusting the header here is harmless: it
// only decides whether to answer with a redirect to the fixed base URL.
func relayHost(r *http.Request) string {
	if fh := r.Header.Get("X-Forwarded-Host"); fh != "" {
		first, _, _ := strings.Cut(fh, ",")
		return strings.TrimSpace(first)
	}
	return r.Host
}

// CallbackRelay is the handler half of CallbackOrigin: mount it in front of
// every route of the app. A GET of a provider's callback path
// (/auth/oauth/<provider>/callback) that arrives on the CallbackOrigin host
// is answered with a 302 to the same path and query on the app's base URL,
// marked Cache-Control: no-store because a code works once; everything else
// (another path, another method, another host, the same path reaching the
// app through its base URL) goes to next untouched.
//
// The relay redirects nowhere but the base URL given to auth.WithBaseURL,
// so it can never send a browser to another site. Without CallbackOrigin,
// and before auth.New has wired the plugin, it passes everything to next.
// An app with no provider configured yet has no plugin to ask: NewCallbacks
// gives it the same relay.
//
//ds:def id=oauth-callbackrelay-8wk2nq4x owner=@khanakia stability=stable
func (p *Plugin) CallbackRelay(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Read per request: auth.New sets the relay after an app may have
		// built its handler chain.
		if !p.relay.relay(w, r) {
			next.ServeHTTP(w, r)
		}
	})
}

// RedirectURI is the redirect URI the plugin sends for provider, the address
// to register at that provider: the default (base URL +
// "/auth/oauth/<provider>/callback"), or what CallbackURL or CallbackOrigin
// make of it. It answers for any provider name, configured or not, so an app
// can show the address to register before the provider is set up; "" before
// auth.New has wired the plugin. An app with no provider at all cannot build
// the plugin (New refuses an empty list): NewCallbacks answers the same
// question without one.
//
//ds:def id=oauth-redirecturi-5kq9wn3x owner=@khanakia stability=stable
func (p *Plugin) RedirectURI(provider string) string {
	if p.core == nil || p.callback == nil {
		return ""
	}
	return p.callback(provider)
}

// MountPrefix tells the plugin where the app mounts the auth handler (the
// same value it gives authhttp.Prefix), when that is not DefaultMountPrefix:
// an app whose top-level paths belong to someone else, such as one that
// keeps every page of its own under "/-/" and mounts the handler at
// "/-/auth". The default callback URL becomes the base URL + prefix +
// "/oauth/<provider>/callback", and CallbackOrigin's redirect URIs and relay
// follow it; (*Plugin).RedirectURI answers the same. CallbackURL, when
// given, still sets the redirect URI itself.
//
// prefix must start with "/" and may not end with one or be "/" alone;
// auth.New refuses anything else with an error wrapping ErrMountPrefix.
// Without the option the prefix is DefaultMountPrefix, as before.
//
//ds:def id=oauth-mountprefix-6hdwd4v9 owner=@khanakia stability=stable
func MountPrefix(prefix string) Option {
	return func(p *Plugin) {
		p.mountPrefix = prefix
		p.mountPrefixSet = true
	}
}

// ErrMountPrefix wraps every refusal of a mount prefix (MountPrefix,
// NewCallbacksAt).
var ErrMountPrefix = errors.New("oauth.MountPrefix")

// checkMountPrefix accepts a path that starts with "/", does not end with
// one, and holds no query, fragment, space or control character.
func checkMountPrefix(prefix string) error {
	switch {
	case !strings.HasPrefix(prefix, "/") || strings.HasSuffix(prefix, "/"):
		return fmt.Errorf("%w: %q must start with \"/\" and not end with one, such as \"/auth\"", ErrMountPrefix, prefix)
	case strings.ContainsAny(prefix, "?#") || strings.IndexFunc(prefix, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0:
		return fmt.Errorf("%w: %q must be a plain path, with no query, fragment, space or control character", ErrMountPrefix, prefix)
	}
	return nil
}

// prefix is the plugin's mount prefix: MountPrefix's, else
// DefaultMountPrefix.
func (p *Plugin) prefix() string {
	if p.mountPrefixSet {
		return p.mountPrefix
	}
	return DefaultMountPrefix
}
