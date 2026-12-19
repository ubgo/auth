package integration

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/sessiondata"
)

// Session cookies off for good (auth.WithTokenDelivery). The tests play what
// a deployment that switched cookies off must still refuse: a session
// cookie set by anyone (another app on the site, a leftover from before the
// switch, an attacker's planted one) signing a request in, at an operation,
// behind Middleware or at the Gate; and the library setting a session
// cookie on any answer, including a redirect sign-in and a sign-out.

// cookielessWorld is a deployment under WithTokenDelivery(d) with the link
// plugin, session data, refresh tokens, a gated app route and alice signed
// up; srv serves /auth/, /app/me behind Middleware and /app/private behind
// the Gate.
func cookielessWorld(t *testing.T, e *env, d auth.TokenDelivery) (*auth.Auth, *httptest.Server, string) {
	t.Helper()
	em, pw, sd := e.emailPlugin(), e.passwordPlugin(), sessiondata.New()
	a := e.newAuth(t, []auth.Option{auth.WithSecret(refreshSecret), auth.WithRefreshTokens(auth.RefreshTokens{}), auth.WithTokenDelivery(d)},
		em, pw, sd, newLinkPlugin(sd))
	up := signUpVerified(t, e, a, pw, em)
	mux := http.NewServeMux()
	mux.Handle("/auth/", authhttp.Handler(a, authhttp.Prefix("/auth")))
	me := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(authhttp.MustUser(r)) })
	mux.Handle("/app/me", authhttp.Middleware(a)(authhttp.RequireUser(me)))
	gate, err := authhttp.Gate(a, []authhttp.Public{{Pattern: "/auth/", Reason: "the library's own routes"}, {Pattern: "/app/me", Reason: "behind Middleware"}}, authhttp.Prefix("/auth"))
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle("/app/private", gate(me))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return a, srv, up.User.ID
}

// rawCall sends one request with the given headers and session cookie
// (empty: none), redirects not followed, and fails when the answer sets
// the session cookie.
func rawCall(t *testing.T, srv *httptest.Server, method, path string, header map[string]string, cookie auth.Token, body any) (*http.Response, string) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	}
	req, _ := http.NewRequest(method, srv.URL+path, rd)
	req.Header.Set("Origin", testBaseURL)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: cookie.Reveal()})
	}
	res, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	out := readAll(t, res)
	for _, c := range res.Cookies() {
		if c.Name == authhttp.CookieName || strings.HasPrefix(c.Name, "__Host-auth_session") || strings.HasPrefix(c.Name, "__Host-auth_account") {
			t.Fatalf("%s %s set the session cookie %s", method, path, c.Name)
		}
	}
	return res, out
}

// TestTokenDelivery_NoModeGetsTheConfiguredDelivery: a sign-in that names
// no token mode answers the deployment's delivery (one token, or a pair)
// and sets no cookie; sign-out clears through the headers.
func TestTokenDelivery_NoModeGetsTheConfiguredDelivery(t *testing.T) {
	for _, d := range []auth.TokenDelivery{auth.DeliveryBearer, auth.DeliveryRefresh} {
		t.Run(string(d), func(t *testing.T) {
			eachEngine(t, func(t *testing.T, e *env) {
				_, srv, _ := cookielessWorld(t, e, d)
				res, body := rawCall(t, srv, http.MethodPost, "/auth/password/sign-in", nil, "", map[string]string{"identifier": aliceRaw, "password": secret})
				tok := auth.Token(res.Header.Get(authhttp.SetTokenHeader))
				if res.StatusCode != http.StatusOK || tok == "" {
					t.Fatalf("%s: sign-in %d %s", d, res.StatusCode, body)
				}
				if got := res.Header.Get(authhttp.SetRefreshTokenHeader) != ""; got != (d == auth.DeliveryRefresh) || auth.IsAccessToken(tok) != (d == auth.DeliveryRefresh) {
					t.Fatalf("%s: refresh header %t, access token %t", d, got, auth.IsAccessToken(tok))
				}
				bearer := map[string]string{"Authorization": "Bearer " + tok.Reveal()}
				if res, body := rawCall(t, srv, http.MethodGet, "/app/me", bearer, "", nil); res.StatusCode != http.StatusOK {
					t.Fatalf("%s: /app/me %d %s", d, res.StatusCode, body)
				}
				res, body = rawCall(t, srv, http.MethodPost, "/auth/sign-out", bearer, "", map[string]string{})
				if v, set := res.Header[authhttp.SetTokenHeader]; res.StatusCode != http.StatusOK || !set || v[0] != "" {
					t.Fatalf("%s: sign-out %d %s %v", d, res.StatusCode, body, res.Header)
				}
			})
		})
	}
}

// TestTokenDelivery_CookieIsNeverACredential: a live session's token sent
// as the session cookie signs nobody in, behind Middleware, at the Gate
// and at the library's own routes; with an Authorization header beside it,
// the header is the credential.
func TestTokenDelivery_CookieIsNeverACredential(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		_, srv, uid := cookielessWorld(t, e, auth.DeliveryBearer)
		res, _ := rawCall(t, srv, http.MethodPost, "/auth/password/sign-in", nil, "", map[string]string{"identifier": aliceRaw, "password": secret})
		tok := auth.Token(res.Header.Get(authhttp.SetTokenHeader))
		for _, path := range []string{"/app/me", "/app/private", "/auth/session"} {
			res, body := rawCall(t, srv, http.MethodGet, path, nil, tok, nil)
			if path == "/auth/session" {
				if strings.Contains(body, uid) {
					t.Fatalf("%s with the cookie: %d %s", path, res.StatusCode, body)
				}
				continue
			}
			if res.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s with the cookie: %d %s", path, res.StatusCode, body)
			}
		}
		for _, path := range []string{"/app/me", "/app/private"} {
			if res, body := rawCall(t, srv, http.MethodGet, path, map[string]string{"Authorization": "Bearer " + tok.Reveal()}, "not-a-session", nil); res.StatusCode != http.StatusOK || !strings.Contains(body, uid) {
				t.Fatalf("%s with a cookie and the header: %d %s", path, res.StatusCode, body)
			}
		}
		// Sign-out with only the cookie ends nothing.
		if res, _ := rawCall(t, srv, http.MethodPost, "/auth/sign-out", nil, tok, map[string]string{}); res.StatusCode == http.StatusOK {
			if res, _ := rawCall(t, srv, http.MethodGet, "/app/me", map[string]string{"Authorization": "Bearer " + tok.Reveal()}, "", nil); res.StatusCode != http.StatusOK {
				t.Fatal("a cookie signed the session out")
			}
		}
	})
}

// TestTokenDelivery_RedirectSignInsHandOff: under the option alone (no
// WithRedirectHandoff, no ask) the app's link hands off, even for a request
// that asked for bearer delivery; the OAuth start still binds its flow with
// the flow cookie, which is not a session.
func TestTokenDelivery_RedirectSignInsHandOff(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		_, srv, _ := cookielessWorld(t, e, auth.DeliveryRefresh)
		for _, header := range []map[string]string{nil, {authhttp.TokenModeHeader: authhttp.TokenModeBearer}} {
			res, _ := rawCall(t, srv, http.MethodGet, "/auth/signedlink/open?email="+url.QueryEscape(aliceRaw), header, "", nil)
			if res.Header.Get(authhttp.SetTokenHeader) != "" {
				t.Fatal("a redirect carried the token in a header")
			}
			code := handoffCode(t, res, "/after-link")
			res, body := rawCall(t, srv, http.MethodPost, "/auth/redeem", nil, "", map[string]string{"code": code.Reveal()})
			pairOf(t, res, body)
		}

		alpha := &tokensProvider{name: "alpha", profile: oauth.Profile{Subject: "ann-at-alpha", Email: "ann@example.com", EmailVerified: true}}
		a := e.newAuth(t, []auth.Option{auth.WithTokenDelivery(auth.DeliveryBearer)}, e.emailPlugin(), oauth.New(oauth.WithProviders(alpha)))
		web := newApp(t, a)
		res := web.get(t, "/auth/oauth/alpha/start")
		readAll(t, res)
		flow := false
		for _, c := range res.Cookies() {
			flow = flow || c.Name == authhttp.FlowCookieName
			if c.Name == authhttp.CookieName {
				t.Fatal("the OAuth start set the session cookie")
			}
		}
		loc, _ := url.Parse(res.Header.Get("Location"))
		if !flow || loc.Query().Get("state") == "" {
			t.Fatalf("the OAuth start bound no flow: %d %v", res.StatusCode, res.Header)
		}
		res = web.get(t, "/auth/oauth/alpha/callback?"+url.Values{"code": {"c"}, "state": {loc.Query().Get("state")}}.Encode())
		readAll(t, res)
		code := handoffCode(t, res, "/")
		if res, body := redeem(t, web, "", code, ""); res.StatusCode != http.StatusOK || res.Header.Get(authhttp.SetTokenHeader) == "" || len(res.Cookies()) != 0 {
			t.Fatalf("redeem with no mode: %d %s", res.StatusCode, body)
		}
	})
}

// TestTokenDelivery_WiringRefusals: a delivery that is not a bearer one,
// and DeliveryRefresh without WithRefreshTokens, are refused by New;
// DeliveryCookie is the default and keeps cookies.
func TestTokenDelivery_WiringRefusals(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		for name, opts := range map[string][]auth.Option{
			"unknown":               {auth.WithTokenDelivery("carrier-pigeon")},
			"refresh without pairs": {auth.WithSecret(refreshSecret), auth.WithTokenDelivery(auth.DeliveryRefresh)},
		} {
			_, err := auth.New(append([]auth.Option{e.withDB(), auth.WithPlugins(e.emailPlugin(), e.passwordPlugin())}, opts...)...)
			if !errors.Is(err, auth.ErrBadOperation) || !strings.Contains(err.Error(), "WithTokenDelivery") {
				t.Fatalf("%s: %v", name, err)
			}
		}
		a := e.newAuth(t, []auth.Option{auth.WithTokenDelivery(auth.DeliveryCookie)}, e.emailPlugin(), e.passwordPlugin())
		if !a.SessionCookies() || a.TokenDelivery() != auth.DeliveryCookie || a.RedirectHandoffEnabled() {
			t.Fatal("DeliveryCookie changed the deployment")
		}
	})
}
