package authhttp

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/ubgo/auth"
)

// Public is one request shape Gate lets through without a session. Behind
// Gate an app is closed by default: anything not on the list needs a
// signed-in user, so a new route is protected until someone adds it here
// and writes down why.
//
//ds:def id=authhttp-public-4wq8nk3x owner=@khanakia stability=stable
type Public struct {
	// Pattern is a net/http ServeMux pattern with its method:
	// "GET /auth/oauth/{provider}/start", "POST /auth/sign-out",
	// "GET /healthz". A pattern without a method opens every method.
	Pattern string
	// Reason says why an anonymous caller must reach it. Required: an
	// entry nobody can justify does not belong on the list.
	Reason string
}

// ErrPublicReason is Gate's refusal of a Public entry without a Reason.
var ErrPublicReason = errors.New("authhttp.Gate: a public entry has no reason")

// ErrPublicPattern is Gate's refusal of a Public entry whose Pattern
// net/http does not accept, or that conflicts with another entry.
var ErrPublicPattern = errors.New("authhttp.Gate: a public entry has a pattern net/http refuses")

// gateNoop marks a pattern as registered; it is never served.
var gateNoop = http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})

// publicMatcher answers whether a request matches one of the public
// patterns. It reuses http.ServeMux's own pattern rules (method, wildcards,
// exact paths) rather than a hand-rolled prefix check, so a path with ".."
// and a method mismatch are judged exactly as a router would judge them.
type publicMatcher struct{ mux *http.ServeMux }

func newPublicMatcher(list []Public) (m publicMatcher, err error) {
	mux := http.NewServeMux()
	for _, p := range list {
		if strings.TrimSpace(p.Reason) == "" {
			return publicMatcher{}, fmt.Errorf("%w: %q", ErrPublicReason, p.Pattern)
		}
		if err := handlePattern(mux, p.Pattern); err != nil {
			return publicMatcher{}, err
		}
	}
	return publicMatcher{mux: mux}, nil
}

// handlePattern registers pattern, turning ServeMux's panic for a pattern it
// refuses (malformed, or in conflict with one already registered) into an
// error, so a bad list fails start-up with a message instead of a stack.
func handlePattern(mux *http.ServeMux, pattern string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: %q: %v", ErrPublicPattern, pattern, r)
		}
	}()
	mux.Handle(pattern, gateNoop)
	return nil
}

// public reports whether r is on the list. A method mismatch (POST to a
// GET-only pattern) is not a match: ServeMux reports its 405 with an empty
// pattern.
func (m publicMatcher) public(r *http.Request) bool {
	_, pattern := m.mux.Handler(r)
	return pattern != ""
}

// libraryPaths are the paths of the operations Handler serves under the
// same options. The pages an option adds (Health, OpenAPI, Reference,
// ErrorPage) involve no session, so they need no place here: like any other
// route they are served to a signed-in caller, or to anyone when listed.
func libraryPaths(a *auth.Auth, cfg config) map[string]bool {
	paths := map[string]bool{}
	for _, op := range a.Operations() {
		paths[cfg.prefix+op.Route()] = true
	}
	return paths
}

// Gate is the one check in front of every route an app serves, the
// library's own routes included: deny by default, allow by a written list.
// Wrap the app's whole handler tree with the function it returns.
//
//   - A request on the public list passes untouched. The library's own
//     handlers resolve whatever session it carries.
//   - Any other request needs a signed-in user. Without one it is answered
//     as RequireUser answers: 401 auth.signed_out, or 403
//     auth.session_task_pending for a session with tasks left, in the
//     library's error shape, and nothing behind the gate runs.
//   - A signed-in request to an operation's route, as Handler serves it
//     under the same options, is decided on a copy
//     whose session is only looked at (auth.Peek: no slide of the expiry,
//     no new token, nothing recorded) and handed on as it arrived: the
//     library's handler resolves the session itself, exactly as with no
//     gate in front, and applies its effects once. Passing it through
//     Middleware as well would apply them twice, and resolving it here
//     would slide the session where no response carries the new cookie.
//   - A signed-in request to any other route (the app's own, wherever it is
//     mounted) gets what Middleware gives: the resolved request, so
//     auth.CurrentUser works in its handlers, and the writer that applies
//     session cookie refreshes.
//
// It fails with ErrPublicReason for an entry with no Reason and with
// ErrPublicPattern for a pattern net/http refuses. opts are the options the
// app's Handler gets (Prefix above all, and TrustedProxies), so the gate
// knows the library's routes and resolves the same client address. Handlers
// behind it keep their own checks as a second layer; the gate is the first.
//
//ds:def id=authhttp-gate-7nk3wq5x owner=@khanakia stability=stable
func Gate(a *auth.Auth, public []Public, opts ...Option) (func(http.Handler) http.Handler, error) {
	m, err := newPublicMatcher(public)
	if err != nil {
		return nil, err
	}
	cfg := newConfig(opts)
	library := libraryPaths(a, cfg)
	// refuse writes RequireUser's own refusal; the handler it wraps is
	// never reached.
	refuse := RequireUser(gateNoop)
	return func(next http.Handler) http.Handler {
		app := Middleware(a, opts...)(RequireUser(next))
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if m.public(r) {
				next.ServeHTTP(w, r)
				return
			}
			path := r.URL.Path
			if cfg.lenientPaths && len(path) > 1 && strings.HasSuffix(path, "/") {
				path = strings.TrimSuffix(path, "/")
			}
			if !library[path] {
				app.ServeHTTP(w, r)
				return
			}
			ctx := requestContext(a, r, cfg)
			rr := r.WithContext(ctx)
			if err := a.Peek(ctx); err != nil {
				if auth.ErrorOf(err).Code == auth.ErrInternal.Code {
					cfg.logger.Error("auth session lookup failed", "error", err)
				}
				cfg.writeError(w, r, err, auth.ErrorOf(err))
				return
			}
			if _, ok := auth.CurrentUser(rr.Context()); !ok {
				refuse.ServeHTTP(w, rr)
				return
			}
			next.ServeHTTP(w, r)
		})
	}, nil
}
