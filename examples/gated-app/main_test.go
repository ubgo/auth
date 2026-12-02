package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/oauth/oauthdev"
)

const (
	testClientID     = "client-id"
	testClientSecret = "client-secret"
	testCode         = "the-code"
	testAccessToken  = "the-access-token"
	// testCallbackOrigin is the other origin the redirect URI is registered
	// on in the relay test.
	testCallbackOrigin = "http://localhost:2350"
)

// TestGatedApp_ClosedByDefault: signed out, every route answers 401
// auth.signed_out except the listed ones: the app's own routes, the
// library's routes, and a path nobody has written yet. The sign-in page's
// data names the stand-in as a development provider and carries the refusal
// sentence.
func TestGatedApp_ClosedByDefault(t *testing.T) {
	app := newTestApp(t, func(c *config) { c.Development = true; c.Allow.Contact = "it@example.com" })
	b := app.browser(t)
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, routeMe},
		{http.MethodPost, routeMe},
		{http.MethodGet, "/a-route-added-tomorrow"},
		{http.MethodGet, authPrefix + "/session"},
		{http.MethodGet, authPrefix + "/oauth/accounts"},
		{http.MethodPost, routeHealth},
	} {
		res, body := b.do(t, c.method, c.path)
		var e errorAnswer
		_ = json.Unmarshal([]byte(body), &e)
		if res.StatusCode != http.StatusUnauthorized || e.Error.Code != auth.ErrSignedOut.Code {
			t.Errorf("%s %s signed out = %d %s, want 401 auth.signed_out", c.method, c.path, res.StatusCode, body)
		}
	}
	for _, path := range []string{routeHealth, signInPage, routeSignIn} {
		if res, body := b.do(t, http.MethodGet, path); res.StatusCode != http.StatusOK {
			t.Errorf("GET %s signed out = %d %s, want 200", path, res.StatusCode, body)
		}
	}
	_, body := b.do(t, http.MethodGet, routeSignIn)
	var page signInInfoResponse
	if err := json.Unmarshal([]byte(body), &page); err != nil {
		t.Fatal(err)
	}
	want := oauth.ProviderInfo{ID: oauthdev.ProviderID, Name: oauthdev.DisplayName, Icon: oauth.IconSSO, Development: true}
	if len(page.Providers) != 1 || page.Providers[0] != want {
		t.Fatalf("providers = %+v", page.Providers)
	}
	if msg := page.Refusals[oauth.CodeEmailNotAllowed]; !strings.Contains(msg, "Ask it@example.com") {
		t.Fatalf("refusal sentence = %q", msg)
	}
}

// TestGatedApp_StandInSignsIn walks the stand-in in development: the start
// sends the browser to the consent page on the app itself, which lists the
// personas; a click comes back through the library's callback with a
// session, and the app's route sees the person. The same persona is the same
// user the next time. The stand-in sends a browser nowhere but the app's own
// callback.
func TestGatedApp_StandInSignsIn(t *testing.T) {
	app := newTestApp(t, func(c *config) { c.Development = true })
	b := app.browser(t)

	consent := b.redirect(t, authPrefix+"/oauth/"+oauthdev.ProviderID+"/start")
	if !strings.HasPrefix(consent, app.base+oauthdev.PathPrefix+"/authorize?") {
		t.Fatalf("the start sent the browser to %s", consent)
	}
	res, picker := b.do(t, http.MethodGet, consent)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("consent page = %d %s", res.StatusCode, picker)
	}
	for _, key := range []string{"alice", "bob", "carol", "erin"} {
		if !strings.Contains(picker, `data-persona="`+key+`"`) {
			t.Errorf("the consent page does not offer %s", key)
		}
	}
	first := b.signInAs(t, consent, "alice")
	if first.Name != "Alice Example" {
		t.Fatalf("me = %+v", first)
	}
	again := app.browser(t)
	if second := again.signInAs(t, again.redirect(t, authPrefix+"/oauth/"+oauthdev.ProviderID+"/start"), "alice"); second.ID != first.ID {
		t.Fatalf("alice signed in again as another user: %s, then %s", first.ID, second.ID)
	}

	// The stand-in refuses a redirect anywhere but the app's own callback,
	// and a persona it does not have.
	u, _ := url.Parse(consent)
	q := u.Query()
	evil := url.Values{"client_id": q["client_id"], "state": q["state"], "redirect_uri": {"https://evil.example/cb"}}
	if res, _ := b.do(t, http.MethodGet, oauthdev.PathPrefix+"/authorize?"+evil.Encode()); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("authorize with another site's redirect = %d", res.StatusCode)
	}
	nobody := url.Values{"persona": {"mallory"}, "state": q["state"], "redirect_uri": q["redirect_uri"]}
	if res, _ := b.do(t, http.MethodGet, oauthdev.PathPrefix+"/approve?"+nobody.Encode()); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("approve of an unknown persona = %d", res.StatusCode)
	}
}

// TestGatedApp_StandInOnlyInDevelopment: outside development the stand-in
// does not exist (no button, its pages behind the gate and not mounted), and
// asking for it is a start-up error.
func TestGatedApp_StandInOnlyInDevelopment(t *testing.T) {
	idp := newFakeIssuer(t)
	app := newTestApp(t, func(c *config) {
		c.Providers = []oauth.Settings{idp.settings()}
		c.Allow.Domains = []string{"example.com"}
	})
	b := app.browser(t)
	for _, p := range app.oauth.Providers() {
		if p.Development || p.ID == oauthdev.ProviderID {
			t.Fatalf("a stand-in outside development: %+v", p)
		}
	}
	if res, _ := b.do(t, http.MethodGet, oauthdev.PathPrefix+"/authorize"); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the stand-in's page outside development = %d, want the gate's 401", res.StatusCode)
	}
	if res, _ := b.do(t, http.MethodGet, authPrefix+"/oauth/"+oauthdev.ProviderID+"/start"); res.StatusCode != http.StatusNotFound {
		t.Fatalf("the stand-in's start outside development = %d, want 404", res.StatusCode)
	}
	if _, err := oauthdev.New(app.base, oauthdev.Development(false)); !errors.Is(err, oauthdev.ErrNotDevelopment) {
		t.Fatalf("building the stand-in outside development: %v", err)
	}
}

// TestGatedApp_AllowListAndCallbackRelay: outside development, with an
// OpenID Connect provider from settings, a list of who may sign in and the
// redirect URI registered on another origin. The provider is sent that
// redirect URI; the callback arriving there is relayed to the app's own
// origin; a person the list does not name lands on the sign-in page with
// oauth.email_not_allowed and no session; a person it names is signed in.
func TestGatedApp_AllowListAndCallbackRelay(t *testing.T) {
	idp := newFakeIssuer(t)
	app := newTestApp(t, func(c *config) {
		c.Providers = []oauth.Settings{idp.settings()}
		c.Allow.Domains = []string{"example.com"}
		c.CallbackOrigin = testCallbackOrigin
	})
	registered := testCallbackOrigin + authPrefix + "/oauth/" + oauth.DefaultOIDCID + "/callback"
	if got := app.oauth.RedirectURI(oauth.DefaultOIDCID); got != registered {
		t.Fatalf("redirect URI to register = %q", got)
	}

	idp.setProfile(userInfo{Sub: "m-1", Email: "mallory@example.net", EmailVerified: true, Name: "Mallory"})
	b := app.browser(t)
	if loc := b.throughRelay(t, registered); loc != signInPage+"?error="+oauth.CodeEmailNotAllowed {
		t.Fatalf("a person the list does not name landed on %q", loc)
	}
	if b.hasCookie(authhttp.CookieName) {
		t.Fatal("a refused sign-in set a session cookie")
	}
	if res, _ := b.do(t, http.MethodGet, routeMe); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("after a refused sign-in %s = %d", routeMe, res.StatusCode)
	}

	idp.setProfile(userInfo{Sub: "a-1", Email: "alice@example.com", EmailVerified: true, Name: "Alice"})
	if loc := b.throughRelay(t, registered); loc != "/" {
		t.Fatalf("a person the list names landed on %q", loc)
	}
	res, body := b.do(t, http.MethodGet, routeMe)
	var who meResponse
	if err := json.Unmarshal([]byte(body), &who); err != nil || res.StatusCode != http.StatusOK || who.Name != "Alice" {
		t.Fatalf("%s = %d %s", routeMe, res.StatusCode, body)
	}
}

// TestGatedApp_RefusedAtStart: the mistakes that would open or break the app
// stop it at start-up: a provider with nobody named outside development, a
// half-set provider, and no provider at all outside development. The same
// empty list starts in development.
func TestGatedApp_RefusedAtStart(t *testing.T) {
	env := func(vars map[string]string) func(string) string { return func(k string) string { return vars[k] } }
	google := map[string]string{envGoogleID: testClientID, envGoogleSecret: testClientSecret}
	if _, err := newApp(openTestDB(t), baseURL, configFromEnv(env(google))); !errors.Is(err, oauth.ErrAllowNobody) {
		t.Fatalf("a provider and nobody named: %v", err)
	}
	if _, err := newApp(openTestDB(t), baseURL, configFromEnv(env(map[string]string{envOIDCID: testClientID, envAllowAnyone: "true"}))); !errors.Is(err, oauth.ErrSettings) {
		t.Fatalf("a half-set OIDC provider: %v", err)
	}
	if _, err := newApp(openTestDB(t), baseURL, configFromEnv(env(nil))); !errors.Is(err, auth.ErrNoSignInMethod) {
		t.Fatalf("no provider outside development: %v", err)
	}
	for name, vars := range map[string]map[string]string{
		"a domain":    {envGoogleID: testClientID, envGoogleSecret: testClientSecret, envAllowedDomains: " Example.com ,"},
		"anyone":      {envGoogleID: testClientID, envGoogleSecret: testClientSecret, envAllowAnyone: "true"},
		"development": {envGoogleID: testClientID, envGoogleSecret: testClientSecret, envEnv: envDevelopment},
	} {
		a, err := newApp(openTestDB(t), baseURL, configFromEnv(env(vars)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_ = a.auth.Close()
	}
}

// testApp is the app on two test servers: an HTTPS one a browser talks to
// (its URL is the app's base URL) and a plain one the server reaches itself
// on, as BACKEND_URL names it.
type testApp struct {
	*app
	base string
	tls  *httptest.Server
}

// newTestApp builds the app with a fresh database and the configuration set
// changes, migrated and served.
func newTestApp(t *testing.T, set func(*config)) *testApp {
	t.Helper()
	var h http.Handler
	late := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) })
	front := httptest.NewTLSServer(late)
	t.Cleanup(front.Close)
	back := httptest.NewServer(late)
	t.Cleanup(back.Close)

	cfg := config{BackendURL: back.URL}
	set(&cfg)
	a, err := newApp(openTestDB(t), front.URL, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.auth.Close() })
	if _, err := a.auth.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h, err = a.handler(); err != nil {
		t.Fatal(err)
	}
	return &testApp{app: a, base: front.URL, tls: front}
}

// openTestDB opens a fresh SQLite file for one test.
func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", sqliteDSN(filepath.Join(t.TempDir(), dbFile)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// browser is a client with a cookie jar that does not follow redirects, so
// each step of a sign-in is checked.
type browser struct {
	app    *testApp
	client *http.Client
}

func (app *testApp) browser(t *testing.T) *browser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := *app.tls.Client()
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &browser{app: app, client: &client}
}

// errorAnswer is the JSON shape of every error the library answers.
type errorAnswer struct {
	Error auth.ErrorInfo `json:"error"`
}

// do sends one request to the app (a path, or a URL on the app) and returns
// the response and its body.
func (b *browser) do(t *testing.T, method, target string) (*http.Response, string) {
	t.Helper()
	return b.send(t, method, target, "")
}

// send is do with the Host header of another origin when host is set: the
// request still reaches the app, as it would through a second listener or a
// gateway.
func (b *browser) send(t *testing.T, method, target, host string) (*http.Response, string) {
	t.Helper()
	if strings.HasPrefix(target, "/") {
		target = b.app.base + target
	}
	req, err := http.NewRequest(method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", b.app.base)
	if host != "" {
		req.Host = host
	}
	res, err := b.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, string(body)
}

// redirect GETs target and returns where it redirects to.
func (b *browser) redirect(t *testing.T, target string) string {
	t.Helper()
	res, body := b.do(t, http.MethodGet, target)
	if res.StatusCode != http.StatusFound {
		t.Fatalf("GET %s = %d %s, want a redirect", target, res.StatusCode, body)
	}
	return res.Header.Get("Location")
}

// signInAs clicks persona on the stand-in's consent page, follows the
// callback and returns who the app's route sees.
func (b *browser) signInAs(t *testing.T, consent, persona string) meResponse {
	t.Helper()
	u, err := url.Parse(consent)
	if err != nil {
		t.Fatal(err)
	}
	approve := url.Values{"persona": {persona}, "state": u.Query()["state"], "redirect_uri": u.Query()["redirect_uri"]}
	callback := b.redirect(t, oauthdev.PathPrefix+"/approve?"+approve.Encode())
	if !strings.HasPrefix(callback, b.app.base+authPrefix+"/oauth/"+oauthdev.ProviderID+"/callback?") {
		t.Fatalf("the stand-in sent the browser to %s", callback)
	}
	if loc := b.redirect(t, callback); loc != "/" {
		t.Fatalf("the callback redirected to %q", loc)
	}
	res, body := b.do(t, http.MethodGet, routeMe)
	var who meResponse
	if err := json.Unmarshal([]byte(body), &who); err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("%s after sign-in = %d %s", routeMe, res.StatusCode, body)
	}
	return who
}

// throughRelay runs one sign-in with the provider configured from settings
// whose redirect URI is registered on another origin: start, the provider's
// consent, the callback arriving on that origin, the relay to the app's own
// origin, and the callback there. It returns where the callback lands.
func (b *browser) throughRelay(t *testing.T, registered string) string {
	t.Helper()
	consent := b.redirect(t, authPrefix+"/oauth/"+oauth.DefaultOIDCID+"/start")
	if u, err := url.Parse(consent); err != nil || u.Query().Get("redirect_uri") != registered {
		t.Fatalf("the provider was sent the redirect URI %q, want %q", u.Query().Get("redirect_uri"), registered)
	}
	back := b.app.idpRedirect(t, consent)
	if !strings.HasPrefix(back, registered+"?") {
		t.Fatalf("the provider sent the browser to %s", back)
	}
	cb, _ := url.Parse(back)
	// The browser arrives on the callback origin: same app, another Host.
	relayed, body := b.send(t, http.MethodGet, cb.RequestURI(), cb.Host)
	if relayed.StatusCode != http.StatusFound || relayed.Header.Get("Location") != b.app.base+cb.RequestURI() {
		t.Fatalf("the relay answered %d %q %s", relayed.StatusCode, relayed.Header.Get("Location"), body)
	}
	return b.redirect(t, relayed.Header.Get("Location"))
}

// idpRedirect asks the provider's consent URL without following its answer
// and returns where it sends the browser.
func (app *testApp) idpRedirect(t *testing.T, consent string) string {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Get(consent)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("the provider answered %d", res.StatusCode)
	}
	return res.Header.Get("Location")
}

// hasCookie reports whether the browser holds a non-empty cookie of the app
// named name.
func (b *browser) hasCookie(name string) bool {
	u, _ := url.Parse(b.app.base)
	for _, c := range b.client.Jar.Cookies(u) {
		if c.Name == name && c.Value != "" {
			return true
		}
	}
	return false
}

// userInfo is the fake issuer's userinfo answer.
type userInfo struct {
	Sub           string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Name          string `json:"name"`
}

// discovery is the fake issuer's discovery document.
type discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

// tokenAnswer is the fake issuer's token endpoint answer.
type tokenAnswer struct {
	AccessToken string `json:"access_token"`
	Error       string `json:"error,omitempty"`
}

// fakeIssuer is an OpenID Connect issuer on httptest: discovery, an
// authorize endpoint that consents at once, a token endpoint that checks the
// client secret and the code, and userinfo answering with the profile set.
type fakeIssuer struct {
	srv *httptest.Server

	mu      sync.Mutex
	profile userInfo
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	f := &fakeIssuer{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, discovery{Issuer: f.srv.URL, AuthorizationEndpoint: f.srv.URL + "/authorize", TokenEndpoint: f.srv.URL + "/token", UserinfoEndpoint: f.srv.URL + "/userinfo"})
	})
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		back := q.Get("redirect_uri") + "?code=" + testCode + "&state=" + url.QueryEscape(q.Get("state"))
		http.Redirect(w, r, back, http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Form.Get("client_secret") != testClientSecret || r.Form.Get("code") != testCode {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, tokenAnswer{Error: "invalid_grant"})
			return
		}
		writeJSON(w, tokenAnswer{AccessToken: testAccessToken})
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testAccessToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.mu.Lock()
		p := f.profile
		f.mu.Unlock()
		writeJSON(w, p)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// settings is the provider as the app's configuration would describe it.
func (f *fakeIssuer) settings() oauth.Settings {
	return oauth.Settings{Kind: oauth.KindOIDC, Title: "Acme SSO", Issuer: f.srv.URL + "/", ClientID: testClientID, ClientSecret: testClientSecret}
}

// setProfile sets who the issuer says signed in.
func (f *fakeIssuer) setProfile(p userInfo) {
	f.mu.Lock()
	f.profile = p
	f.mu.Unlock()
}

// writeJSON answers v as JSON for the fake issuer.
func writeJSON[T any](w http.ResponseWriter, v T) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
