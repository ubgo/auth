package integration

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/oauth"
)

// switchSource is a ProviderSource an administrator changes while the app
// runs: a provider per name, set and removed at any time.
type switchSource struct {
	mu    sync.Mutex
	set   map[string]oauth.Provider
	err   error
	asked int
}

func (s *switchSource) Provider(_ context.Context, name string) (oauth.Provider, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked++
	if s.err != nil {
		return nil, false, s.err
	}
	p, ok := s.set[name]
	return p, ok, nil
}

func (s *switchSource) put(name string, p oauth.Provider) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p == nil {
		delete(s.set, name)
		return
	}
	s.set[name] = p
}

// providersList reads GET /auth/oauth/providers.
func providersList(t *testing.T, a *auth.Auth) string {
	t.Helper()
	rec := httptest.NewRecorder()
	authhttp.Handler(a, authhttp.Prefix("/auth")).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, testBaseURL+"/auth/oauth/providers", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /auth/oauth/providers = %d %s", rec.Code, rec.Body.String())
	}
	return strings.TrimSpace(rec.Body.String())
}

// TestOAuthProviderSource_AppearsAndGoesWithoutRestart: a name declared with
// WithProviderSource is a way in from the start (the plugin alone passes
// auth.New), but lists nothing and answers its start and callback with
// ErrProviderNotSetUp until its source has a provider; once the source
// has one, it is listed, its sign-in method appears and a whole sign-in
// runs through it; switched off again, it is gone at once, from the list,
// the methods and the routes, with no new plugin or Auth. A static provider
// is listed first and never asked of the source.
func TestOAuthProviderSource_AppearsAndGoesWithoutRestart(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		src := &switchSource{set: map[string]oauth.Provider{}}
		op := oauth.New(oauth.WithProviderSource(src, "corp", "google"))
		a := e.newAuth(t, nil, e.emailPlugin(), op)

		if got := providersList(t, a); got != `{"providers":[]}` {
			t.Fatalf("nothing set up: %s", got)
		}
		if len(op.SignInMethods()) != 0 {
			t.Fatalf("sign-in methods before any provider: %+v", op.SignInMethods())
		}
		b := &tokensBrowser{a: a}
		if err := b.start("corp", oauth.StartRequest{}); !errors.Is(err, oauth.ErrProviderNotSetUp) {
			t.Fatalf("start before set up: %v", err)
		}
		if _, err := b.callback("corp", oauth.CallbackRequest{Code: "c", State: "s"}); !errors.Is(err, oauth.ErrProviderNotSetUp) {
			t.Fatalf("callback before set up: %v", err)
		}

		corp := &recordingProvider{name: "corp", profile: oauth.Profile{Subject: "c-1", Email: "ann@example.com", EmailVerified: true}}
		src.put("corp", corp)
		if got := providersList(t, a); got != `{"providers":[{"id":"corp","name":"corp"}]}` {
			t.Fatalf("after set up: %s", got)
		}
		if m := op.SignInMethods(); len(m) != 1 || m[0].ID != "oauth.corp" {
			t.Fatalf("sign-in methods after set up: %+v", m)
		}
		_, res := tokensSignIn(t, a, "corp")
		if !res.Created || corp.atStart != testBaseURL+"/auth/oauth/corp/callback" || corp.atExchange != corp.atStart {
			t.Fatalf("sign-in through the source: %+v, redirect %q / %q", res, corp.atStart, corp.atExchange)
		}

		// Switched off between the start and the callback: the flow ends
		// with ErrProviderNotSetUp, and the provider is gone everywhere.
		b = &tokensBrowser{a: a}
		tokensMust(t, b.start("corp", oauth.StartRequest{}))
		src.put("corp", nil)
		if _, err := b.finish("corp"); !errors.Is(err, oauth.ErrProviderNotSetUp) {
			t.Fatalf("callback after switched off: %v", err)
		}
		if got := providersList(t, a); got != `{"providers":[]}` || len(op.SignInMethods()) != 0 {
			t.Fatalf("after switched off: %s %+v", got, op.SignInMethods())
		}
	})
}

// TestOAuthProviderSource_GuardsWhatTheSourceGives: a source error, a
// provider under another name and one that fails ValidateProvider are each
// treated as no provider; a static provider is listed before the source's.
func TestOAuthProviderSource_GuardsWhatTheSourceGives(t *testing.T) {
	src := &switchSource{set: map[string]oauth.Provider{}}
	static := &recordingProvider{name: "alpha"}
	op := oauth.New(oauth.WithProviders(static), oauth.WithProviderSource(src, "corp"))
	a, err := auth.New(auth.WithBaseURL(testBaseURL), auth.WithPlugins(op))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })

	src.put("corp", &recordingProvider{name: "other"})
	if got := providersList(t, a); got != `{"providers":[{"id":"alpha","name":"alpha"}]}` {
		t.Fatalf("a provider of another name: %s", got)
	}
	src.put("corp", &oauth.OAuth2{ID: "corp"}) // no endpoints, no client
	if got := providersList(t, a); got != `{"providers":[{"id":"alpha","name":"alpha"}]}` {
		t.Fatalf("a provider that fails its checks: %s", got)
	}
	src.put("corp", &recordingProvider{name: "corp"})
	src.err = errors.New("settings store down")
	if got := providersList(t, a); got != `{"providers":[{"id":"alpha","name":"alpha"}]}` {
		t.Fatalf("a source error: %s", got)
	}
	src.err = nil
	if got := providersList(t, a); got != `{"providers":[{"id":"alpha","name":"alpha"},{"id":"corp","name":"corp"}]}` {
		t.Fatalf("both: %s", got)
	}
}

// TestOAuthProviderSource_Refusals: auth.New refuses a source name used
// twice, one also given to WithProviders, one that is not route-safe, a
// source with no names and a nil source; a plugin with only a source is a
// way in (no ErrNoProviders).
func TestOAuthProviderSource_Refusals(t *testing.T) {
	src := &switchSource{set: map[string]oauth.Provider{}}
	for name, opts := range map[string][]oauth.Option{
		"twice":          {oauth.WithProviderSource(src, "corp", "corp")},
		"two sources":    {oauth.WithProviderSource(src, "corp"), oauth.WithProviderSource(src, "corp")},
		"also static":    {oauth.WithProviders(&recordingProvider{name: "corp"}), oauth.WithProviderSource(src, "corp")},
		"not route-safe": {oauth.WithProviderSource(src, "Corp SSO")},
		"no names":       {oauth.WithProviderSource(src)},
	} {
		_, err := auth.New(auth.WithBaseURL(testBaseURL), auth.WithPlugins(oauth.New(opts...)))
		if !errors.Is(err, oauth.ErrProviderSource) {
			t.Fatalf("%s: %v, want ErrProviderSource", name, err)
		}
	}
	if _, err := auth.New(auth.WithBaseURL(testBaseURL), auth.WithPlugins(oauth.New(oauth.WithProviderSource(nil, "corp")))); !errors.Is(err, auth.ErrNilOption) {
		t.Fatalf("nil source: %v", err)
	}
	a, err := auth.New(auth.WithBaseURL(testBaseURL), auth.WithPlugins(oauth.New(oauth.WithProviderSource(src, "corp"))))
	if err != nil {
		t.Fatalf("a source alone: %v", err)
	}
	_ = a.Close()
}
