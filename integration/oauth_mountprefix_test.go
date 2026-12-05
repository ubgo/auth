package integration

import (
	"context"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/oauth/oauthdev"
)

// TestOAuthMountPrefix_RedirectURIsAndRelay: an app that mounts the auth
// handler at "/-/auth" says so with oauth.MountPrefix; the default redirect
// URI, CallbackOrigin's redirect URIs and its relay all use that prefix, and
// oauth.NewCallbacksAt with the same prefix answers the same. A callback on
// the default "/auth" path is no callback any more and passes on.
// CallbackURL still sets the redirect URI itself.
func TestOAuthMountPrefix_RedirectURIsAndRelay(t *testing.T) {
	const prefix = "/-/auth"
	build := func(opts ...oauth.Option) *oauth.Plugin {
		t.Helper()
		op := oauth.New(append([]oauth.Option{oauth.WithProviders(&recordingProvider{name: "alpha"})}, opts...)...)
		a, err := auth.New(auth.WithBaseURL(testBaseURL), auth.WithPlugins(op))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = a.Close() })
		return op
	}

	// No callback origin: the redirect URI is on the base URL, under the
	// prefix.
	if got := build(oauth.MountPrefix(prefix)).RedirectURI("google"); got != testBaseURL+"/-/auth/oauth/google/callback" {
		t.Fatalf("redirect URI under MountPrefix = %q", got)
	}
	if got := build().RedirectURI("google"); got != testBaseURL+"/auth/oauth/google/callback" {
		t.Fatalf("default redirect URI = %q", got)
	}
	custom := func(p string) string { return "https://login.example.com/cb/" + p }
	if got := build(oauth.MountPrefix(prefix), oauth.CallbackURL(custom)).RedirectURI("google"); got != custom("google") {
		t.Fatalf("CallbackURL beside MountPrefix = %q", got)
	}

	// A callback origin: the plugin and NewCallbacksAt agree.
	const origin = "http://localhost:2350"
	cb, err := oauth.NewCallbacksAt(prefix, testBaseURL, origin, "dev")
	if err != nil || !cb.Relays() {
		t.Fatalf("NewCallbacksAt: %v", err)
	}
	op := build(oauth.MountPrefix(prefix), oauth.CallbackOrigin(origin, "dev"))
	for name, want := range map[string]string{
		"google": origin + "/-/auth/oauth/google/callback", "dev": testBaseURL + "/-/auth/oauth/dev/callback",
	} {
		if got := cb.RedirectURI(name); got != want || op.RedirectURI(name) != want {
			t.Fatalf("%s: Callbacks %q, the plugin %q, want %q", name, got, op.RedirectURI(name), want)
		}
	}
	passed := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { passed = true })
	get := func(h http.Handler, target string) *httptest.ResponseRecorder {
		passed = false
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Host = "localhost:2350"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for who, h := range map[string]http.Handler{"Callbacks": cb.Relay(next), "the plugin": op.CallbackRelay(next)} {
		rec := get(h, "/-/auth/oauth/google/callback?code=c1&state=s1")
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != testBaseURL+"/-/auth/oauth/google/callback?code=c1&state=s1" || passed {
			t.Fatalf("%s: relay at the prefix = %d %q", who, rec.Code, rec.Header().Get("Location"))
		}
		if rec := get(h, "/auth/oauth/google/callback?code=c1"); !passed || rec.Code == http.StatusFound {
			t.Fatalf("%s: the default path was relayed under another prefix", who)
		}
	}
	// NewCallbacks is NewCallbacksAt at the default prefix.
	def, err := oauth.NewCallbacks(testBaseURL, origin)
	if err != nil || def.RedirectURI("google") != origin+"/auth/oauth/google/callback" {
		t.Fatalf("NewCallbacks: %v %q", err, def.RedirectURI("google"))
	}
}

// TestOAuthMountPrefix_Refusals: a prefix that does not start with "/", ends
// with one, is "/" alone, or carries a query, fragment or space is refused
// by auth.New and by NewCallbacksAt, wrapping ErrMountPrefix.
func TestOAuthMountPrefix_Refusals(t *testing.T) {
	for _, bad := range []string{"", "/", "auth", "/-/auth/", "/auth?x=1", "/auth#x", "/my auth"} {
		op := oauth.New(oauth.WithProviders(&recordingProvider{name: "alpha"}), oauth.MountPrefix(bad))
		if a, err := auth.New(auth.WithBaseURL(testBaseURL), auth.WithPlugins(op)); !errors.Is(err, oauth.ErrMountPrefix) {
			if a != nil {
				_ = a.Close()
			}
			t.Errorf("auth.New with MountPrefix(%q): %v, want ErrMountPrefix", bad, err)
		}
		if cb, err := oauth.NewCallbacksAt(bad, testBaseURL, ""); !errors.Is(err, oauth.ErrMountPrefix) || cb != nil {
			t.Errorf("NewCallbacksAt(%q): %v %v, want ErrMountPrefix", bad, cb, err)
		}
	}
}

// TestOAuthDev_SignsInAtAnotherMount: the whole development sign-in with the
// auth handler at "/-/auth" (authhttp.Prefix and oauth.MountPrefix) and the
// stand-in's pages at "/-/dev/oauth" (oauthdev.Mount and AuthPrefix),
// behind a gate: start, consent, approve, callback, and the persona is a
// user with a verified address.
func TestOAuthDev_SignsInAtAnotherMount(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		var h http.Handler
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
		t.Cleanup(srv.Close)
		back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
		t.Cleanup(back.Close)

		dev, err := oauthdev.New(srv.URL, oauthdev.Development(true), oauthdev.BackendURL(back.URL),
			oauthdev.Mount("/-/dev/oauth"), oauthdev.AuthPrefix(dashPrefix))
		if err != nil {
			t.Fatal(err)
		}
		op := oauth.New(oauth.WithProviders(dev.Provider()), oauth.MountPrefix(dashPrefix))
		a, err := auth.New(e.withDB(), auth.WithBaseURL(srv.URL), auth.WithClock(e.clock.Now), auth.WithRateStore(auth.NewMemoryRateStore(e.clock.Now)), auth.WithPlugins(e.emailPlugin(), op))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = a.Close() })
		if _, err := a.Migrate(context.Background()); err != nil {
			t.Fatal(err)
		}
		if op.RedirectURI(oauthdev.ProviderID) != dev.RedirectURI() {
			t.Fatalf("the plugin sends %q, the stand-in accepts %q", op.RedirectURI(oauthdev.ProviderID), dev.RedirectURI())
		}
		if h, err = handlerUnderDash(a, dev); err != nil {
			t.Fatal(err)
		}

		jar, _ := cookiejar.New(nil)
		client := *srv.Client()
		client.Jar = jar
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		hop := func(target string, want int) *http.Response {
			res, err := client.Get(target)
			if err != nil {
				t.Fatal(err)
			}
			body := readAll(t, res)
			if res.StatusCode != want {
				t.Fatalf("GET %s = %d %s, want %d", target, res.StatusCode, body, want)
			}
			return res
		}
		consent := hop(srv.URL+dashPrefix+"/oauth/dev/start", http.StatusFound).Header.Get("Location")
		if !strings.HasPrefix(consent, srv.URL+"/-/dev/oauth/authorize?") {
			t.Fatalf("the start sent the browser to %s", consent)
		}
		hop(consent, http.StatusOK)
		u, _ := url.Parse(consent)
		if got := u.Query().Get("redirect_uri"); got != srv.URL+"/-/auth/oauth/dev/callback" {
			t.Fatalf("redirect_uri = %s", got)
		}
		approve := url.Values{"persona": {"alice"}, "state": u.Query()["state"], "redirect_uri": u.Query()["redirect_uri"]}
		callback := hop(srv.URL+"/-/dev/oauth/approve?"+approve.Encode(), http.StatusFound).Header.Get("Location")
		if !strings.HasPrefix(callback, srv.URL+"/-/auth/oauth/dev/callback?") {
			t.Fatalf("the stand-in sent the browser back to %s", callback)
		}
		hop(callback, http.StatusFound)
		idn, err := a.FindIdentity(context.Background(), email.KindEmail, "alice@example.com", false)
		if err != nil || idn.VerifiedAt == nil {
			t.Fatalf("alice: %+v %v", idn, err)
		}
	})
}

// dashPrefix is where handlerUnderDash mounts the auth handler: an app that
// keeps every page of its own under "/-/", because its top-level paths
// belong to its users.
const dashPrefix = "/-/auth"

// handlerUnderDash mounts the auth handler at dashPrefix and the
// development stand-in at its own path, behind one gate. The prefix is given
// to authhttp.Prefix here, to oauth.MountPrefix and oauthdev.AuthPrefix where
// the plugin and the stand-in are built, so all four agree.
//
//ds:def id=testoauth-handlerunderdash-5bwn53gy owner=@khanakia stability=stable
func handlerUnderDash(a *auth.Auth, dev *oauthdev.Issuer) (http.Handler, error) {
	opts := []authhttp.Option{authhttp.Prefix(dashPrefix)}
	mux := http.NewServeMux()
	mux.Handle(dashPrefix+"/", authhttp.Handler(a, opts...))
	mux.Handle(dev.Path()+"/", dev)
	gate, err := authhttp.Gate(a, append(dev.Public(),
		authhttp.Public{Pattern: "GET " + dashPrefix + "/oauth/{provider}/start", Reason: "sign-in start"},
		authhttp.Public{Pattern: "GET " + dashPrefix + "/oauth/{provider}/callback", Reason: "the provider's redirect back"},
	), opts...)
	if err != nil {
		return nil, err
	}
	return gate(mux), nil
}
