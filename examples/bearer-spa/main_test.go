package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/authtest"
)

// testApp is the example served on a test server, with a clock the test
// moves and a browser that keeps cookies, so a session cookie, if one were
// ever set, would show.
type testApp struct {
	srv    *httptest.Server
	client *http.Client
	jar    *secureJar
	mu     sync.Mutex
	now    time.Time
}

func newTestApp(t *testing.T) *testApp {
	t.Helper()
	db := authtest.OpenGuardedDB(t, "sqlite", sqliteDSN(filepath.Join(t.TempDir(), dbFile)))
	app := &testApp{now: time.Now()}
	var h http.Handler
	app.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	t.Cleanup(app.srv.Close)
	a, dev, err := newAuth(db, app.srv.URL, auth.WithClock(app.clock))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	if _, err := a.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	h = newHandler(a, dev)
	jar, _ := cookiejar.New(nil)
	app.jar = &secureJar{jar}
	app.client = &http.Client{Jar: app.jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return app
}

func (p *testApp) clock() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.now
}

func (p *testApp) advance(d time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.now = p.now.Add(d)
}

// do sends one request as the page's script does and fails on any session
// cookie in the answer.
func (p *testApp) do(t *testing.T, method, path, bearer string, body any, want int) (*http.Response, string) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	}
	req, _ := http.NewRequest(method, p.srv.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(authhttp.TokenModeHeader, authhttp.TokenModeRefresh)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := p.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != want {
		t.Fatalf("%s %s = %d %s, want %d", method, path, res.StatusCode, b, want)
	}
	for _, c := range res.Cookies() {
		if c.Name == authhttp.CookieName {
			t.Fatalf("%s %s set the session cookie", method, path)
		}
	}
	return res, string(b)
}

// signIn walks the browser part: start with a challenge, the stand-in's
// consent page, approve as alice, the callback; it returns the fragment's
// code and the verifier.
func (p *testApp) signIn(t *testing.T) (code, verifier string) {
	t.Helper()
	verifier = strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"delivery": {"handoff"}, "challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "returnTo": {"/"}}
	res, _ := p.do(t, http.MethodGet, authPrefix+"/oauth/dev/start?"+q.Encode(), "", nil, http.StatusFound)
	consent, _ := url.Parse(res.Header.Get("Location"))
	p.do(t, http.MethodGet, consent.RequestURI(), "", nil, http.StatusOK)
	approve := url.Values{"persona": {"alice"}, "state": consent.Query()["state"], "redirect_uri": consent.Query()["redirect_uri"]}
	res, _ = p.do(t, http.MethodGet, "/dev/oauth/approve?"+approve.Encode(), "", nil, http.StatusFound)
	callback, _ := url.Parse(res.Header.Get("Location"))
	res, _ = p.do(t, http.MethodGet, callback.RequestURI(), "", nil, http.StatusFound)
	landing, _ := url.Parse(res.Header.Get("Location"))
	frag, _ := url.ParseQuery(landing.Fragment)
	if landing.Path != "/" || frag.Get(auth.RedirectHandoffParam) == "" {
		t.Fatalf("the callback landed on %q", res.Header.Get("Location"))
	}
	return frag.Get(auth.RedirectHandoffParam), verifier
}

// pairOf reads the pair from an answer.
func pairOf(t *testing.T, res *http.Response) (access, refresh string) {
	t.Helper()
	access, refresh = res.Header.Get(authhttp.SetTokenHeader), res.Header.Get(authhttp.SetRefreshTokenHeader)
	if !auth.IsAccessToken(auth.Token(access)) || !auth.IsRefreshToken(auth.Token(refresh)) {
		t.Fatalf("not a pair: %v", res.Header)
	}
	return access, refresh
}

// TestSignInRedeemRefreshSignOut is the page's whole story: no cookie at any
// step, the code redeemed once, /me with the access token, a refresh, the
// access token's expiry, and sign-out.
func TestSignInRedeemRefreshSignOut(t *testing.T) {
	app := newTestApp(t)
	if _, body := app.do(t, http.MethodGet, "/", "", nil, http.StatusOK); !strings.Contains(body, "/page.js") {
		t.Fatal("the page does not load its script")
	}
	code, verifier := app.signIn(t)
	res, body := app.do(t, http.MethodPost, authPrefix+"/redeem", "", map[string]string{"code": code, "verifier": verifier}, http.StatusOK)
	access, refresh := pairOf(t, res)
	if !strings.Contains(body, `"secondFactorRequired":false`) {
		t.Fatalf("redeem answered %s", body)
	}
	app.do(t, http.MethodPost, authPrefix+"/redeem", "", map[string]string{"code": code, "verifier": verifier}, http.StatusBadRequest)
	if _, body := app.do(t, http.MethodGet, "/me", access, nil, http.StatusOK); !strings.Contains(body, `"name":"Alice`) {
		t.Fatalf("/me = %s", body)
	}

	app.advance(accessTTL + time.Second)
	app.do(t, http.MethodGet, "/me", access, nil, http.StatusUnauthorized)
	res, _ = app.do(t, http.MethodPost, authPrefix+"/token/refresh", "", map[string]string{"refreshToken": refresh}, http.StatusOK)
	access, refresh = pairOf(t, res)
	app.do(t, http.MethodGet, "/me", access, nil, http.StatusOK)

	app.do(t, http.MethodPost, authPrefix+"/token/revoke", "", map[string]string{"refreshToken": refresh}, http.StatusOK)
	app.do(t, http.MethodGet, "/me", access, nil, http.StatusUnauthorized)
	if cs := app.jar.Cookies(mustURL(t, app.srv.URL)); len(cs) > 1 {
		t.Fatalf("the browser holds cookies %v; only the flow cookie may be set", cs)
	}
}

// TestCodeWithoutTheVerifier: a code read out of a URL by someone else (a
// log, a browser extension) is useless without the verifier only the page
// that started the flow holds.
func TestCodeWithoutTheVerifier(t *testing.T) {
	app := newTestApp(t)
	code, verifier := app.signIn(t)
	app.do(t, http.MethodPost, authPrefix+"/redeem", "", map[string]string{"code": code}, http.StatusBadRequest)
	app.do(t, http.MethodPost, authPrefix+"/redeem", "", map[string]string{"code": code, "verifier": strings.Repeat("w", 43)}, http.StatusBadRequest)
	app.do(t, http.MethodPost, authPrefix+"/redeem", "", map[string]string{"code": code, "verifier": verifier}, http.StatusOK)
}

// secureJar keeps the library's Secure, __Host- cookies on the test
// server's plain http address, as a browser does on localhost; Go's jar
// sends a Secure cookie only over https.
type secureJar struct{ http.CookieJar }

func asHTTPS(u *url.URL) *url.URL { c := *u; c.Scheme = "https"; return &c }

func (j *secureJar) SetCookies(u *url.URL, cs []*http.Cookie) { j.CookieJar.SetCookies(asHTTPS(u), cs) }
func (j *secureJar) Cookies(u *url.URL) []*http.Cookie        { return j.CookieJar.Cookies(asHTTPS(u)) }

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
