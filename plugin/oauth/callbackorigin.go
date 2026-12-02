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

// callbackRelay is what CallbackOrigin resolved to at auth.New: the app's
// base URL and the origin callbacks arrive on.
type callbackRelay struct {
	base     *url.URL
	callback *url.URL
}

// buildCallbackOrigin checks CallbackOrigin against the base URL and, when
// it is on, sets the redirect URI function and the relay.
func (p *Plugin) buildCallbackOrigin(baseURL string) error {
	if p.callbackOrigin == "" || strings.TrimSuffix(p.callbackOrigin, "/") == strings.TrimSuffix(baseURL, "/") {
		return nil
	}
	if p.callback != nil {
		return fmt.Errorf("%w: given together with oauth.CallbackURL; the redirect URI has one source", ErrCallbackOrigin)
	}
	if baseURL == "" {
		return fmt.Errorf("%w: needs auth.WithBaseURL, the origin callbacks are relayed to", ErrCallbackOrigin)
	}
	b, err := parseOrigin(baseURL)
	if err != nil {
		return fmt.Errorf("%w: the base URL %w", ErrCallbackOrigin, err)
	}
	c, err := parseOrigin(p.callbackOrigin)
	if err != nil {
		return fmt.Errorf("%w: the origin %w", ErrCallbackOrigin, err)
	}
	if strings.EqualFold(b.Host, c.Host) {
		return fmt.Errorf("%w: the origin must use another host than the base URL", ErrCallbackOrigin)
	}
	p.relay = &callbackRelay{base: b, callback: c}
	base, origin, keep := b.String(), c.String(), p.callbackKeep
	p.callback = func(provider string) string {
		if slices.Contains(keep, provider) {
			return base + callbackPath(provider)
		}
		return origin + callbackPath(provider)
	}
	return nil
}

// callbackPath is a provider's callback path under the default mount.
func callbackPath(provider string) string {
	return DefaultMountPrefix + "/" + PluginName + stepPath(provider, stepCallback)
}

// isCallbackPath reports whether path is some provider's callback path,
// the only paths the relay answers.
func isCallbackPath(path string) bool {
	rest, ok := strings.CutPrefix(path, DefaultMountPrefix+"/")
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
//
//ds:def id=oauth-callbackrelay-8wk2nq4x owner=@khanakia stability=stable
func (p *Plugin) CallbackRelay(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		relay := p.relay
		if relay == nil || r.Method != http.MethodGet || !isCallbackPath(r.URL.Path) || !strings.EqualFold(relayHost(r), relay.callback.Host) {
			next.ServeHTTP(w, r)
			return
		}
		to := *relay.base
		to.Path = r.URL.Path
		to.RawQuery = r.URL.RawQuery
		// No caching: a code is single-use and must not be replayed from a
		// cached redirect.
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, to.String(), http.StatusFound)
	})
}

// RedirectURI is the redirect URI the plugin sends for provider, the address
// to register at that provider: the default (base URL +
// "/auth/oauth/<provider>/callback"), or what CallbackURL or CallbackOrigin
// make of it. It answers for any provider name, configured or not, so an app
// can show the address to register before the provider is set up; "" before
// auth.New has wired the plugin.
//
//ds:def id=oauth-redirecturi-5kq9wn3x owner=@khanakia stability=stable
func (p *Plugin) RedirectURI(provider string) string {
	if p.core == nil || p.callback == nil {
		return ""
	}
	return p.callback(provider)
}
