package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

// newTestServer runs the app on a test server with its own database.
func newTestServer(t *testing.T) (*httptest.Server, *app) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: filepath.Join(t.TempDir(), "app.db")}).EscapedPath()+"?"+sqlitePragmas)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var h http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	a, err := newApp(db, srv.URL, true)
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
	return srv, a
}

// loopbackJar keeps the library's cookies for the plain-http test server.
// They are always __Host- and Secure, and a browser sends a Secure cookie
// to http://127.0.0.1 because it treats loopback as a secure context;
// net/http/cookiejar does so only from Go 1.26, so on the Go 1.25 this
// module supports the jar would drop the flow cookie and the callback would
// fail as oauth.state_invalid. The jar files every loopback cookie under
// the https form of the URL, which is what a browser does.
type loopbackJar struct{ http.CookieJar }

// SetCookies keeps the cookies as set over https.
func (j loopbackJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.CookieJar.SetCookies(asHTTPS(u), cookies)
}

// Cookies returns the cookies a browser would send to u.
func (j loopbackJar) Cookies(u *url.URL) []*http.Cookie {
	return j.CookieJar.Cookies(asHTTPS(u))
}

// asHTTPS is u with the https scheme.
func asHTTPS(u *url.URL) *url.URL {
	c := *u
	c.Scheme = "https"
	return &c
}

// TestDashMount_SignsInUnderTheAppPrefix: the stand-in sign-in runs with
// the auth handler at /-/auth and the stand-in at /-/dev/oauth; the
// redirect URIs are under /-/auth; /-/api/me needs the session and then
// answers the person; /auth/... and /acme/... are workspace paths, never
// the library's.
func TestDashMount_SignsInUnderTheAppPrefix(t *testing.T) {
	srv, a := newTestServer(t)
	if got := a.oauth.RedirectURI("google"); got != srv.URL+"/-/auth/oauth/google/callback" {
		t.Fatalf("redirect URI = %s", got)
	}
	inner, _ := cookiejar.New(nil)
	client := &http.Client{Jar: loopbackJar{inner}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(target string, want int) (*http.Response, string) {
		t.Helper()
		res, err := client.Get(target)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("GET %s = %d %s, want %d", target, res.StatusCode, body, want)
		}
		return res, string(body)
	}
	get(srv.URL+routeMe, http.StatusUnauthorized)
	for _, path := range []string{"/auth/oauth/dev/start", "/acme", "/acme/crm/t/issues"} {
		if _, body := get(srv.URL+path, http.StatusOK); !strings.HasPrefix(body, "workspace ") {
			t.Fatalf("%s = %q, want a workspace page", path, body)
		}
	}

	res, _ := get(srv.URL+authPrefix+"/oauth/dev/start", http.StatusFound)
	consent := res.Header.Get("Location")
	if !strings.HasPrefix(consent, srv.URL+devPath+"/authorize?") {
		t.Fatalf("the start sent the browser to %s", consent)
	}
	get(consent, http.StatusOK)
	u, _ := url.Parse(consent)
	approve := url.Values{"persona": {"alice"}, "state": u.Query()["state"], "redirect_uri": u.Query()["redirect_uri"]}
	res, _ = get(srv.URL+devPath+"/approve?"+approve.Encode(), http.StatusFound)
	callback := res.Header.Get("Location")
	if !strings.HasPrefix(callback, srv.URL+authPrefix+"/oauth/dev/callback?") {
		t.Fatalf("the stand-in sent the browser back to %s", callback)
	}
	get(callback, http.StatusFound)
	_, body := get(srv.URL+routeMe, http.StatusOK)
	var who struct{ Name string }
	if err := json.Unmarshal([]byte(body), &who); err != nil || who.Name != "Alice Example" {
		t.Fatalf("me = %s", body)
	}
}

// TestDashMount_OnlyInDevelopment: the example signs in through the
// stand-in only, so outside development it does not start.
func TestDashMount_OnlyInDevelopment(t *testing.T) {
	if _, err := newApp(nil, baseURL, false); err == nil || !strings.Contains(err.Error(), "APP_ENV=dev") {
		t.Fatalf("outside development: %v", err)
	}
}
