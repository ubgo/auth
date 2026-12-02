package integration

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/oauth/oauthdev"
)

// settingsSecret is a client secret no refusal may repeat.
const settingsSecret = "s3cr3t-value-never-in-an-error"

// TestOAuthFromSettings_BuildsProvidersInOrder: settings become providers in
// the order given: Google under its fixed name with Google's mark, an
// OpenID Connect issuer under "sso" and "Single sign-on" unless the settings
// name an id and a title, with the generic mark and the issuer's trailing
// slash dropped. No settings is no provider and no error.
func TestOAuthFromSettings_BuildsProvidersInOrder(t *testing.T) {
	provs, err := oauth.FromSettings(
		oauth.Settings{Kind: oauth.KindOIDC, Issuer: "https://id.example.com/", ClientID: "c", ClientSecret: settingsSecret},
		oauth.Settings{Kind: oauth.KindGoogle, ClientID: "g", ClientSecret: settingsSecret, ID: "ignored", Title: "ignored"},
		oauth.Settings{Kind: oauth.KindOIDC, ID: "corp", Title: "Acme SSO", Issuer: "http://127.0.0.1:9/realm", ClientID: "c2", ClientSecret: settingsSecret},
	)
	if err != nil {
		t.Fatal(err)
	}
	type row struct{ name, label, icon string }
	var got []row
	for _, p := range provs {
		d, ok := p.(oauth.Describer)
		l, ok2 := p.(oauth.Labeler)
		if !ok || !ok2 || d.Describe().Development {
			t.Fatalf("%s: not described, not labelled, or marked development", p.Name())
		}
		got = append(got, row{p.Name(), l.Label(), d.Describe().Icon})
	}
	want := []row{{"sso", "Single sign-on", "sso"}, {"google", "Google", "google"}, {"corp", "Acme SSO", "sso"}}
	if len(got) != len(want) {
		t.Fatalf("providers = %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("provider %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if o := provs[0].(*oauth.OIDCProvider); o.Issuer != "https://id.example.com" || o.ClientID != "c" || o.ClientSecret != settingsSecret {
		t.Fatalf("OIDC provider = %+v", o)
	}
	if g := provs[1].(*oauth.OAuth2); g.ClientID != "g" || g.ClientSecret != settingsSecret || g.AuthURL != oauth.GoogleAuthURL {
		t.Fatalf("Google provider = %+v", g)
	}
	if oauth.DefaultOIDCID != "sso" || oauth.IconGoogle != "google" || oauth.IconSSO != "sso" {
		t.Fatal("the default id and the icon keys are stored and shown; they must not change")
	}
	for s, want := range map[oauth.Settings]string{
		{Kind: oauth.KindGoogle, ID: "x"}: "google",
		{Kind: oauth.KindOIDC}:            "sso",
		{Kind: oauth.KindOIDC, ID: "x"}:   "x",
		{Kind: "saml"}:                    "",
	} {
		if got := s.RouteID(); got != want {
			t.Fatalf("RouteID of %+v = %q, want %q", s, got, want)
		}
	}
	if provs, err := oauth.FromSettings(); err != nil || len(provs) != 0 {
		t.Fatalf("no settings: %v %v", provs, err)
	}
	// The built list is what the plugin takes.
	a, err := auth.New(auth.WithBaseURL(testBaseURL), auth.WithPlugins(oauth.New(oauth.WithProviders(provs...))))
	if err != nil {
		t.Fatal(err)
	}
	_ = a.Close()
}

// TestOAuthFromSettings_Refusals: every setting that cannot work is refused
// with an error that wraps ErrSettings, says what is missing, and never
// repeats a value.
func TestOAuthFromSettings_Refusals(t *testing.T) {
	oidc := oauth.Settings{Kind: oauth.KindOIDC, Issuer: "https://id.example.com", ClientID: "c", ClientSecret: settingsSecret}
	with := func(f func(*oauth.Settings)) oauth.Settings { s := oidc; f(&s); return s }
	for name, c := range map[string]struct {
		list []oauth.Settings
		says string
	}{
		"Google without a client id":  {[]oauth.Settings{{Kind: oauth.KindGoogle, ClientSecret: settingsSecret}}, "Google needs both"},
		"Google without a secret":     {[]oauth.Settings{{Kind: oauth.KindGoogle, ClientID: "g"}}, "Google needs both"},
		"OIDC without an issuer":      {[]oauth.Settings{with(func(s *oauth.Settings) { s.Issuer = "" })}, "OIDC needs an issuer"},
		"OIDC without a client id":    {[]oauth.Settings{with(func(s *oauth.Settings) { s.ClientID = "" })}, "OIDC needs an issuer"},
		"OIDC without a secret":       {[]oauth.Settings{with(func(s *oauth.Settings) { s.ClientSecret = "" })}, "OIDC needs an issuer"},
		"an issuer that is no URL":    {[]oauth.Settings{with(func(s *oauth.Settings) { s.Issuer = "id.example.com" })}, "http(s) URL"},
		"an issuer with no host":      {[]oauth.Settings{with(func(s *oauth.Settings) { s.Issuer = "https://" })}, "http(s) URL"},
		"an issuer of another scheme": {[]oauth.Settings{with(func(s *oauth.Settings) { s.Issuer = "ftp://id.example.com" })}, "http(s) URL"},
		"the id of Google":            {[]oauth.Settings{with(func(s *oauth.Settings) { s.ID = "google" })}, `"google" is taken`},
		"the id of the stand-in":      {[]oauth.Settings{with(func(s *oauth.Settings) { s.ID = oauthdev.ProviderID })}, `"dev" is taken`},
		"an id that is no route name": {[]oauth.Settings{with(func(s *oauth.Settings) { s.ID = "Bad Name" })}, "must match"},
		"an id used twice":            {[]oauth.Settings{oidc, oidc}, `"sso" is used twice`},
		"Google twice":                {[]oauth.Settings{{Kind: oauth.KindGoogle, ClientID: "g", ClientSecret: settingsSecret}, {Kind: oauth.KindGoogle, ClientID: "g2", ClientSecret: settingsSecret}}, `"google" is used twice`},
		"an unknown kind":             {[]oauth.Settings{{Kind: "saml", ClientID: "c", ClientSecret: settingsSecret}}, `unknown provider kind "saml"`},
		"no kind":                     {[]oauth.Settings{{ClientID: "c", ClientSecret: settingsSecret}}, "unknown provider kind"},
	} {
		provs, err := oauth.FromSettings(c.list...)
		if !errors.Is(err, oauth.ErrSettings) || provs != nil || !strings.Contains(err.Error(), "oauth.FromSettings") || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v %v, want ErrSettings saying %q", name, provs, err, c.says)
			continue
		}
		if strings.Contains(err.Error(), settingsSecret) {
			t.Errorf("%s: the refusal repeats the client secret: %v", name, err)
		}
	}
}

// TestOAuthProviders_IconAndDevelopment: the providers list (the Go call and
// GET /auth/oauth/providers) carries each provider's icon key and its
// development mark, in button order; a provider that sets neither is listed
// exactly as before, with neither field in the JSON.
func TestOAuthProviders_IconAndDevelopment(t *testing.T) {
	e := newFaultEnv(t)
	provs, err := oauth.FromSettings(
		oauth.Settings{Kind: oauth.KindGoogle, ClientID: "g", ClientSecret: settingsSecret},
		oauth.Settings{Kind: oauth.KindOIDC, Title: "Acme SSO", Issuer: "https://id.example.com", ClientID: "c", ClientSecret: settingsSecret},
	)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := oauthdev.New(testBaseURL, oauthdev.Development(true))
	if err != nil {
		t.Fatal(err)
	}
	plain := &tokensProvider{name: "alpha"}
	own := oauth.GitHub("id", "secret")
	own.Icon = "octocat"
	op := oauth.New(oauth.WithProviders(append(provs, plain, own, dev.Provider())...))
	a := e.newAuth(t, nil, e.emailPlugin(), op)
	want := []oauth.ProviderInfo{
		{ID: "google", Name: "Google", Icon: oauth.IconGoogle},
		{ID: "sso", Name: "Acme SSO", Icon: oauth.IconSSO},
		{ID: "alpha", Name: "alpha"},
		{ID: "github", Name: "GitHub", Icon: "octocat"},
		{ID: oauthdev.ProviderID, Name: oauthdev.DisplayName, Icon: oauth.IconSSO, Development: true},
	}
	got := op.Providers()
	if len(got) != len(want) {
		t.Fatalf("providers = %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("provider %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	rec := httptest.NewRecorder()
	authhttp.Handler(a, authhttp.Prefix("/auth")).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, testBaseURL+"/auth/oauth/providers", nil))
	const body = `{"providers":[{"id":"google","name":"Google","icon":"google"},{"id":"sso","name":"Acme SSO","icon":"sso"},{"id":"alpha","name":"alpha"},{"id":"github","name":"GitHub","icon":"octocat"},{"id":"dev","name":"Dev sign-in","icon":"sso","development":true}]}`
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != body {
		t.Fatalf("GET /auth/oauth/providers = %d %s", rec.Code, rec.Body.String())
	}
}

// recordingProvider keeps the redirect URI the plugin sends at each step.
type recordingProvider struct {
	name                string
	atStart, atExchange string
	profile             oauth.Profile
}

func (p *recordingProvider) Name() string { return p.name }
func (p *recordingProvider) AuthCodeURL(state, _, redirectURI string) string {
	p.atStart = redirectURI
	return "https://" + p.name + ".test/authorize?state=" + url.QueryEscape(state) + "&redirect_uri=" + url.QueryEscape(redirectURI)
}
func (p *recordingProvider) Exchange(_ context.Context, _ *http.Client, _, _, redirectURI string) (oauth.Profile, error) {
	p.atExchange = redirectURI
	return p.profile, nil
}

// TestOAuthRedirectURI: RedirectURI is the address the plugin sends for a
// provider, whatever sets it (the default, CallbackURL, CallbackOrigin with
// a provider kept on the base URL), for any provider name, and "" before
// auth.New wired the plugin.
func TestOAuthRedirectURI(t *testing.T) {
	alpha := &recordingProvider{name: "alpha"}
	build := func(opts ...oauth.Option) *oauth.Plugin {
		op := oauth.New(append([]oauth.Option{oauth.WithProviders(alpha)}, opts...)...)
		if got := op.RedirectURI("alpha"); got != "" {
			t.Fatalf("before auth.New: %q", got)
		}
		a, err := auth.New(auth.WithBaseURL(testBaseURL+"/"), auth.WithPlugins(op))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = a.Close() })
		return op
	}
	op := build()
	if got := op.RedirectURI("alpha"); got != testBaseURL+"/auth/oauth/alpha/callback" {
		t.Fatalf("default: %q", got)
	}
	if got := op.RedirectURI("google"); got != testBaseURL+"/auth/oauth/google/callback" {
		t.Fatalf("a provider not set up yet: %q", got)
	}
	op = build(oauth.CallbackURL(func(p string) string { return "https://cb.example.net/x/" + p }))
	if got := op.RedirectURI("alpha"); got != "https://cb.example.net/x/alpha" {
		t.Fatalf("CallbackURL: %q", got)
	}
	op = build(oauth.CallbackOrigin("http://localhost:2350/", "dev"))
	for name, want := range map[string]string{
		"alpha": "http://localhost:2350/auth/oauth/alpha/callback",
		"corp":  "http://localhost:2350/auth/oauth/corp/callback",
		"dev":   testBaseURL + "/auth/oauth/dev/callback",
	} {
		if got := op.RedirectURI(name); got != want {
			t.Fatalf("CallbackOrigin, %s: %q, want %q", name, got, want)
		}
	}
}

// TestOAuthCallbackOrigin_RelayAndFlow: with CallbackOrigin the provider is
// sent the redirect URI on the other origin at the start and at the code
// exchange; a callback arriving on that origin is answered with a
// never-cached 302 to the same path and query on the base URL, where the
// flow completes; the same path reaching the app through the base URL, any
// other path, method or host goes through untouched.
func TestOAuthCallbackOrigin_RelayAndFlow(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		alpha := &recordingProvider{name: "alpha", profile: oauth.Profile{Subject: "a-1", Email: "ann@example.com", EmailVerified: true}}
		op := oauth.New(oauth.WithProviders(alpha), oauth.CallbackOrigin("http://localhost:2350"))
		a := e.newAuth(t, nil, e.emailPlugin(), op)
		const registered = "http://localhost:2350/auth/oauth/alpha/callback"

		passed := false
		h := op.CallbackRelay(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { passed = true }))
		do := func(method, target, host, fwdHost string) *httptest.ResponseRecorder {
			passed = false
			req := httptest.NewRequest(method, target, nil)
			req.Host = host
			if fwdHost != "" {
				req.Header.Set("X-Forwarded-Host", fwdHost)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec
		}
		rec := do(http.MethodGet, "/auth/oauth/alpha/callback?code=c1&state=s1", "localhost:2350", "")
		if rec.Code != http.StatusFound || rec.Header().Get("Location") != testBaseURL+"/auth/oauth/alpha/callback?code=c1&state=s1" || rec.Header().Get("Cache-Control") != "no-store" || passed {
			t.Fatalf("relay: %d %q cache=%q passed=%v", rec.Code, rec.Header().Get("Location"), rec.Header().Get("Cache-Control"), passed)
		}
		if rec := do(http.MethodGet, "/auth/oauth/alpha/callback?code=c1", "proxy.internal", "LOCALHOST:2350, proxy.internal"); rec.Code != http.StatusFound {
			t.Fatalf("the first forwarded host, in any case, names the origin: %d", rec.Code)
		}
		for name, c := range map[string][3]string{
			"through the base URL":   {"/auth/oauth/alpha/callback?code=c1", "localhost:2350", "app.example.com"},
			"another host":           {"/auth/oauth/alpha/callback?code=c1", "127.0.0.1:2350", ""},
			"the base URL's host":    {"/auth/oauth/alpha/callback?code=c1", "app.example.com", ""},
			"start path":             {"/auth/oauth/alpha/start", "localhost:2350", ""},
			"deeper path":            {"/auth/oauth/alpha/callback/x", "localhost:2350", ""},
			"another plugin's path":  {"/auth/email/alpha/callback", "localhost:2350", ""},
			"outside the mount":      {"/x/auth/oauth/alpha/callback", "localhost:2350", ""},
			"api path":               {"/api/query", "localhost:2350", ""},
			"empty provider segment": {"/auth/oauth//callback", "localhost:2350", ""},
		} {
			if rec := do(http.MethodGet, c[0], c[1], c[2]); !passed || rec.Code == http.StatusFound {
				t.Fatalf("%s: relayed (%d)", name, rec.Code)
			}
		}
		if do(http.MethodPost, "/auth/oauth/alpha/callback", "localhost:2350", ""); !passed {
			t.Fatal("POST must pass through")
		}

		// The flow: started on the base URL, the provider is given the
		// registered address at both steps, and the callback completes on
		// the base URL after the relay.
		b := &tokensBrowser{a: a}
		tokensMust(t, b.start("alpha", oauth.StartRequest{}))
		if alpha.atStart != registered || op.RedirectURI("alpha") != registered {
			t.Fatalf("redirect URI at the start = %q", alpha.atStart)
		}
		res, err := b.finish("alpha")
		if err != nil || !res.Created || alpha.atExchange != registered {
			t.Fatalf("callback: %+v %v, redirect URI at the exchange = %q", res, err, alpha.atExchange)
		}
	})
}

// TestOAuthCallbackOrigin_OffAndRefusals: an empty origin and the base URL
// itself turn the option off (the default redirect URI, a relay that passes
// everything, and so does the relay of a plugin never wired); auth.New
// refuses, naming the option, an origin that is not one, the base URL's own
// host, a base URL that is not an origin, no base URL, and CallbackURL beside
// it.
func TestOAuthCallbackOrigin_OffAndRefusals(t *testing.T) {
	alpha := &recordingProvider{name: "alpha"}
	build := func(base string, opts ...oauth.Option) (*oauth.Plugin, error) {
		op := oauth.New(append([]oauth.Option{oauth.WithProviders(alpha)}, opts...)...)
		core := []auth.Option{auth.WithPlugins(op)}
		if base != "" {
			core = append(core, auth.WithBaseURL(base))
		}
		a, err := auth.New(core...)
		if err == nil {
			t.Cleanup(func() { _ = a.Close() })
		}
		return op, err
	}
	relays := func(op *oauth.Plugin) bool {
		passed := false
		req := httptest.NewRequest(http.MethodGet, "/auth/oauth/alpha/callback?code=c", nil)
		req.Host = "localhost:2350"
		op.CallbackRelay(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { passed = true })).ServeHTTP(httptest.NewRecorder(), req)
		return !passed
	}
	for _, origin := range []string{"", "  ", testBaseURL, testBaseURL + "/"} {
		op, err := build(testBaseURL, oauth.CallbackOrigin(origin))
		if err != nil || op.RedirectURI("alpha") != testBaseURL+"/auth/oauth/alpha/callback" || relays(op) {
			t.Fatalf("origin %q: %v, redirect URI %q, relays=%v; want the option off", origin, err, op.RedirectURI("alpha"), relays(op))
		}
	}
	if relays(oauth.New(oauth.WithProviders(alpha), oauth.CallbackOrigin("http://localhost:2350"))) {
		t.Fatal("a plugin auth.New never wired must pass everything")
	}
	for name, c := range map[string]struct {
		base string
		opts []oauth.Option
	}{
		"another scheme on the same host": {testBaseURL, []oauth.Option{oauth.CallbackOrigin("http://app.example.com")}},
		"no scheme":                       {testBaseURL, []oauth.Option{oauth.CallbackOrigin("localhost:2350")}},
		"a path":                          {testBaseURL, []oauth.Option{oauth.CallbackOrigin("http://localhost:2350/x")}},
		"a query":                         {testBaseURL, []oauth.Option{oauth.CallbackOrigin("http://localhost:2350?x=1")}},
		"not http":                        {testBaseURL, []oauth.Option{oauth.CallbackOrigin("ftp://localhost")}},
		"a base URL with a path":          {testBaseURL + "/app", []oauth.Option{oauth.CallbackOrigin("http://localhost:2350")}},
		"no base URL":                     {"", []oauth.Option{oauth.CallbackOrigin("http://localhost:2350"), oauth.PostLogoutURL(func(string) string { return "/" })}},
		"CallbackURL beside it":           {testBaseURL, []oauth.Option{oauth.CallbackOrigin("http://localhost:2350"), oauth.CallbackURL(func(string) string { return "https://x.example/cb" })}},
	} {
		if _, err := build(c.base, c.opts...); !errors.Is(err, oauth.ErrCallbackOrigin) || !strings.Contains(err.Error(), "oauth.CallbackOrigin") {
			t.Errorf("%s: %v, want ErrCallbackOrigin naming the option", name, err)
		}
	}
}
