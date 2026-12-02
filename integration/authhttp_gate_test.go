package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/password"
)

// gateWorld is an app behind authhttp.Gate: the library mounted under /auth
// and the app's own handler for everything else, which records who reached
// it. Alice is signed up; her token is the session cookie of a signed-in
// request.
type gateWorld struct {
	a       *auth.Auth
	h       http.Handler
	alice   password.SignInResult
	reached string
}

// gatePublic is the public list of the tests: routes of the library, of the
// app, one with a wildcard and one that opens every method.
var gatePublic = []authhttp.Public{
	{Pattern: "POST /auth/password/sign-in", Reason: "signing in is how a signed-out person gets a session"},
	{Pattern: "POST /auth/sign-out", Reason: "sign-out must work for an expired session too"},
	{Pattern: "GET /healthz", Reason: "liveness probe"},
	{Pattern: "GET /link/{kind}/open", Reason: "a signed-out browser arrives with a single-use link"},
	{Pattern: "/public/", Reason: "static files of the sign-in page"},
}

func newGateWorld(t *testing.T, e *env, public []authhttp.Public, opts ...authhttp.Option) *gateWorld {
	t.Helper()
	return newGateWorldWith(t, e, nil, public, opts...)
}

// newGateWorldWith is newGateWorld with core options.
func newGateWorldWith(t *testing.T, e *env, core []auth.Option, public []authhttp.Public, opts ...authhttp.Option) *gateWorld {
	t.Helper()
	em, pw := e.emailPlugin(), e.passwordPlugin()
	w := &gateWorld{}
	w.a = e.newAuth(t, core, em, pw)
	w.alice = signUpVerified(t, e, w.a, pw, em)
	opts = append([]authhttp.Option{authhttp.Prefix("/auth")}, opts...)
	mux := http.NewServeMux()
	mux.Handle("/auth/", authhttp.Handler(w.a, opts...))
	app := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if u, ok := auth.CurrentUser(r.Context()); ok {
			w.reached = u.ID
		} else {
			w.reached = "anonymous"
		}
		rw.WriteHeader(http.StatusTeapot)
	})
	mux.Handle("/", app)
	// The app's own routes under the library's mount.
	mux.Handle("/auth/cloud/", app)
	gate, err := authhttp.Gate(w.a, public, opts...)
	if err != nil {
		t.Fatal(err)
	}
	w.h = gate(mux)
	return w
}

// serve sends one request through the gate, with Alice's session cookie
// when signedIn.
func (w *gateWorld) serve(method, path string, signedIn bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, testBaseURL+path, strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", testBaseURL)
	if signedIn {
		req.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: w.alice.Token.Reveal()})
	}
	rec := httptest.NewRecorder()
	w.reached = ""
	w.h.ServeHTTP(rec, req)
	return rec
}

// gateCode is the error code of a JSON error answer, "" for any other body.
func gateCode(rec *httptest.ResponseRecorder) string {
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return body.Error.Code
}

// TestGate_DenyByDefault: behind Gate a request on the public list passes
// without a session, matched by method and pattern as ServeMux matches
// (another method on a listed path is not public; a wildcard and a subtree
// work); everything else, the app's routes and the library's own, a public
// operation that is not on the list included, answers 401 auth.signed_out
// and reaches nothing; a signed-in request reaches the app with the session
// resolved and the library with the request as it arrived.
func TestGate_DenyByDefault(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newGateWorld(t, e, gatePublic)
		for _, c := range []struct{ method, path string }{
			{http.MethodGet, "/healthz"},
			{http.MethodGet, "/link/platform/open"},
			{http.MethodGet, "/link/install/open"},
			{http.MethodGet, "/public/app.css"},
			{http.MethodPost, "/public/anything"},
		} {
			if rec := w.serve(c.method, c.path, false); rec.Code != http.StatusTeapot || w.reached != "anonymous" {
				t.Errorf("%s %s signed out: %d, reached %q; want it let through", c.method, c.path, rec.Code, w.reached)
			}
		}
		// A public library route is handed to the library, which answers
		// for itself (here: wrong credentials, not "signed out").
		if rec := w.serve(http.MethodPost, "/auth/password/sign-in", false); rec.Code == http.StatusUnauthorized && gateCode(rec) == auth.ErrSignedOut.Code {
			t.Errorf("a public library route was refused by the gate: %d %s", rec.Code, rec.Body.String())
		}
		for _, c := range []struct{ method, path string }{
			{http.MethodPost, "/api/query"},
			{http.MethodGet, "/anything-new"},
			{http.MethodPost, "/healthz"},
			{http.MethodPost, "/link/platform/open"},
			{http.MethodGet, "/link/platform/open/more"},
			{http.MethodGet, "/link//open"},
			{http.MethodGet, "/auth/session"},
			{http.MethodGet, "/auth/sessions"},
			{http.MethodPost, "/auth/password/sign-up"},
			{http.MethodGet, "/auth/password/sign-in"},
			{http.MethodGet, "/auth/not-a-route"},
			{http.MethodGet, "/auth/cloud/start"},
		} {
			rec := w.serve(c.method, c.path, false)
			if rec.Code != http.StatusUnauthorized || gateCode(rec) != auth.ErrSignedOut.Code || w.reached != "" {
				t.Errorf("%s %s signed out: %d %s, reached %q; want 401 auth.signed_out and nothing reached", c.method, c.path, rec.Code, rec.Body.String(), w.reached)
			}
		}
		// Signed in: the app's routes get the resolved session, wherever
		// they are mounted, the library's mount included.
		for _, path := range []string{"/api/query", "/anything-new", "/auth/cloud/start"} {
			if rec := w.serve(http.MethodPost, path, true); rec.Code != http.StatusTeapot || w.reached != w.alice.User.ID {
				t.Errorf("POST %s signed in: %d, reached %q; want the app with the user", path, rec.Code, w.reached)
			}
		}
		// Signed in: a library route answers for itself.
		rec := w.serve(http.MethodGet, "/auth/session", true)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), w.alice.User.ID) {
			t.Errorf("GET /auth/session signed in: %d %s", rec.Code, rec.Body.String())
		}
		// A cookie that is no session is signed out, on both kinds of
		// route.
		for _, path := range []string{"/api/query", "/auth/session"} {
			req := httptest.NewRequest(http.MethodGet, testBaseURL+path, nil)
			req.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: "not-a-session"})
			rec := httptest.NewRecorder()
			w.reached = ""
			w.h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized || w.reached != "" {
				t.Errorf("GET %s with a cookie that is no session: %d, reached %q", path, rec.Code, w.reached)
			}
		}
	})
}

// TestGate_LibraryRouteEffectsAppliedOnce: a signed-in request to a library
// route whose session is due a refresh gets the refreshed session cookie
// exactly once (the gate decides on a copy and never applies effects
// itself), and so does a request to an app route (through Middleware).
func TestGate_LibraryRouteEffectsAppliedOnce(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newGateWorld(t, e, gatePublic)
		sessionCookies := func(rec *httptest.ResponseRecorder) int {
			n := 0
			for _, c := range rec.Result().Cookies() {
				if c.Name == authhttp.CookieName {
					n++
				}
			}
			return n
		}
		e.clock.Advance(auth.DefaultSessionConfig.RefreshAfter + time.Minute)
		if rec := w.serve(http.MethodGet, "/auth/session", true); rec.Code != http.StatusOK || sessionCookies(rec) != 1 {
			t.Fatalf("a library route past the refresh point: %d with %d session cookies, want 1", rec.Code, sessionCookies(rec))
		}
		e.clock.Advance(auth.DefaultSessionConfig.RefreshAfter + time.Minute)
		if rec := w.serve(http.MethodGet, "/api/query", true); rec.Code != http.StatusTeapot || sessionCookies(rec) != 1 {
			t.Fatalf("an app route past the refresh point: %d with %d session cookies, want 1", rec.Code, sessionCookies(rec))
		}
	})
}

// TestGate_RefusedLists: a public entry without a reason, or with a blank
// one, is refused naming its pattern; so is a pattern net/http refuses and
// one that conflicts with another entry; an empty list is a gate with
// nothing public.
func TestGate_RefusedLists(t *testing.T) {
	e := newFaultEnv(t)
	a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin())
	for _, reason := range []string{"", "  \t"} {
		_, err := authhttp.Gate(a, []authhttp.Public{{Pattern: "GET /healthz", Reason: "probe"}, {Pattern: "GET /x", Reason: reason}})
		if !errors.Is(err, authhttp.ErrPublicReason) || !strings.Contains(err.Error(), `"GET /x"`) {
			t.Fatalf("reason %q: %v, want ErrPublicReason naming the pattern", reason, err)
		}
	}
	for name, list := range map[string][]authhttp.Public{
		"a malformed pattern": {{Pattern: "GET /x/{", Reason: "r"}},
		"an empty pattern":    {{Pattern: "", Reason: "r"}},
		"the same twice":      {{Pattern: "GET /x", Reason: "r"}, {Pattern: "GET /x", Reason: "again"}},
	} {
		if _, err := authhttp.Gate(a, list); !errors.Is(err, authhttp.ErrPublicPattern) {
			t.Fatalf("%s: %v, want ErrPublicPattern", name, err)
		}
	}
	w := newGateWorld(t, e.env, nil)
	if rec := w.serve(http.MethodGet, "/healthz", false); rec.Code != http.StatusUnauthorized || w.reached != "" {
		t.Fatalf("an empty list: GET /healthz = %d, reached %q", rec.Code, w.reached)
	}
}

// TestGate_KnowsTheHandlerOptions: the gate tells the library's routes by
// the options the Handler got: a page an option adds (Health) is a library
// route, and with SkipTrailingSlash a route written with a trailing slash is
// too. Both need a session unless listed.
func TestGate_KnowsTheHandlerOptions(t *testing.T) {
	e := newFaultEnv(t)
	w := newGateWorld(t, e.env, []authhttp.Public{{Pattern: "GET /auth/ok", Reason: "liveness probe of the auth mount"}}, authhttp.Health(), authhttp.SkipTrailingSlash())
	if rec := w.serve(http.MethodGet, "/auth/ok", false); rec.Code != http.StatusOK {
		t.Fatalf("the listed health page signed out: %d", rec.Code)
	}
	if rec := w.serve(http.MethodGet, "/auth/session/", false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /auth/session/ signed out: %d", rec.Code)
	}
	e.clock.Advance(auth.DefaultSessionConfig.RefreshAfter + time.Minute)
	rec := w.serve(http.MethodGet, "/auth/session/", true)
	n := 0
	for _, c := range rec.Result().Cookies() {
		if c.Name == authhttp.CookieName {
			n++
		}
	}
	if rec.Code != http.StatusOK || n != 1 {
		t.Fatalf("GET /auth/session/ signed in past the refresh point: %d with %d session cookies, want 200 and 1", rec.Code, n)
	}
}

// TestGate_DatabaseFailureIsNotASignOut: when the session lookup fails for
// a reason other than "signed out", the gate answers 500 on an app route and
// on a library route alike, never 401 and never the handler behind it.
func TestGate_DatabaseFailureIsNotASignOut(t *testing.T) {
	e := newFaultEnv(t)
	w := newGateWorld(t, e.env, gatePublic)
	for _, path := range []string{"/api/query", "/auth/session"} {
		e.f.arm(1)
		rec := w.serve(http.MethodGet, path, true)
		if hit := e.f.disarm(); !hit || rec.Code != http.StatusInternalServerError || gateCode(rec) != auth.ErrInternal.Code || w.reached != "" {
			t.Fatalf("GET %s with the database failing: %d %s, database reached=%v, handler reached %q", path, rec.Code, rec.Body.String(), hit, w.reached)
		}
	}
}

// TestPeek_LooksWithoutChangingTheSession: auth.Peek resolves the request's
// session for a decision and leaves it as it was: past the refresh point the
// expiry does not slide and no effect is recorded, where Resolve slides it
// and records the session to reissue; with a session cache the peek reads
// it and writes nothing to it, so the lookup after it still slides. A
// request with no session peeks as signed out, and a context that carries
// no request is not an error.
func TestPeek_LooksWithoutChangingTheSession(t *testing.T) {
	for _, cached := range []bool{false, true} {
		eachEngine(t, func(t *testing.T, e *env) { peekLooksOnly(t, e, cached) })
	}
}

func peekLooksOnly(t *testing.T, e *env, cached bool) {
	{
		em, pw := e.emailPlugin(), e.passwordPlugin()
		var core []auth.Option
		if cached {
			core = append(core, auth.WithSessionCache(auth.NewMemorySessionCache(16), time.Minute))
		}
		a := e.newAuth(t, core, em, pw)
		up := signUpVerified(t, e, a, pw, em)
		expiry := func() time.Time {
			s, _, _, err := a.ResolveSession(context.Background(), up.Token)
			if err != nil {
				t.Fatal(err)
			}
			return s.ExpiresAt
		}
		before := expiry()
		e.clock.Advance(auth.DefaultSessionConfig.RefreshAfter + time.Minute)

		ctx := request(a, up.Token)
		if err := a.Peek(ctx); err != nil {
			t.Fatal(err)
		}
		if u, ok := auth.CurrentUser(ctx); !ok || u.ID != up.User.ID {
			t.Fatalf("Peek did not resolve the user: %+v %v", u, ok)
		}
		if n := len(auth.RequestEffects(ctx)); n != 0 {
			t.Fatalf("Peek recorded %d effects", n)
		}

		// The next lookup is the first to slide: Resolve records the
		// session to reissue, with a later expiry than before the peek.
		ctx = request(a, up.Token)
		if err := a.Resolve(ctx); err != nil {
			t.Fatal(err)
		}
		efs := auth.RequestEffects(ctx)
		if len(efs) != 1 || efs[0].Kind != auth.EffectIssueSession || !efs[0].ExpiresAt.After(before) {
			t.Fatalf("Resolve after a Peek: effects %+v, want the slide the Peek left alone (expiry before: %v)", efs, before)
		}
		if got := expiry(); !got.After(before) {
			t.Fatalf("expiry after Resolve = %v, want later than %v", got, before)
		}

		if err := a.Peek(anon(a)); err != nil {
			t.Fatalf("Peek signed out: %v", err)
		}
		if err := a.Peek(context.Background()); err != nil {
			t.Fatalf("Peek with no request: %v", err)
		}
	}
}

// TestGate_LibraryRouteUnderTokenRotation: with WithTokenRotation the gate's
// own look at a library route never rotates the token (the response of a
// decision carries no cookie, so a rotation there would strand the client
// on the replaced token). A sign-out past the refresh point, written with
// and without a trailing slash under SkipTrailingSlash, ends with the
// session cookie cleared and no other session cookie after it; a read past
// the refresh point hands the client the rotated token exactly once.
func TestGate_LibraryRouteUnderTokenRotation(t *testing.T) {
	for _, path := range []string{"/auth/sign-out", "/auth/sign-out/"} {
		eachEngine(t, func(t *testing.T, e *env) {
			w := newGateWorldWith(t, e, []auth.Option{auth.WithTokenRotation(auth.TokenRotation{})}, []authhttp.Public{{Pattern: "GET /healthz", Reason: "liveness probe"}}, authhttp.SkipTrailingSlash())
			e.clock.Advance(auth.DefaultSessionConfig.RefreshAfter + time.Minute)
			rec := w.serve(http.MethodGet, "/auth/session", true)
			var issued []string
			for _, c := range rec.Result().Cookies() {
				if c.Name == authhttp.CookieName {
					issued = append(issued, c.Value)
				}
			}
			if rec.Code != http.StatusOK || len(issued) != 1 || issued[0] == "" || issued[0] == w.alice.Token.Reveal() {
				t.Fatalf("a read past the refresh point: %d, session cookies %d; want the rotated token once", rec.Code, len(issued))
			}
			w.alice.Token = auth.Token(issued[0])

			e.clock.Advance(auth.DefaultSessionConfig.RefreshAfter + time.Minute)
			rec = w.serve(http.MethodPost, path, true)
			if rec.Code != http.StatusOK {
				t.Fatalf("POST %s: %d %s", path, rec.Code, rec.Body.String())
			}
			last := ""
			seen := false
			for _, c := range rec.Result().Cookies() {
				if c.Name == authhttp.CookieName {
					last, seen = c.Value, true
				}
			}
			if !seen || last != "" {
				t.Fatalf("POST %s past the refresh point: the last session cookie is not the cleared one (seen=%v)", path, seen)
			}
			if rec := w.serve(http.MethodGet, "/api/query", true); rec.Code != http.StatusUnauthorized {
				t.Fatalf("after sign-out the app answers %d", rec.Code)
			}
		})
	}
}
