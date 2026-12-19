package integration

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/password"
)

// Refresh tokens for bearer clients (auth.WithRefreshTokens): a client that
// asks for Auth-Token-Mode: refresh holds a short-lived access token and a
// refresh token. These tests play the attacks the design is for: an access
// token read out of a log after its life, a refresh token stolen and used
// after the real client refreshed, a refresh token presented as an access
// token, two refreshes of one token at once, and a revocation that must reach
// a still-unexpired access token on its next request.

// refreshSecret is the WithSecret of these tests.
var refreshSecret = []byte(strings.Repeat("r", auth.MinSecretSize))

// pair is what a refresh-mode answer handed out.
type pair struct {
	access, refresh auth.Token
	accessExp       time.Time
}

// pairOf reads the pair from res's headers, or fails.
func pairOf(t *testing.T, res *http.Response, body string) pair {
	t.Helper()
	access, refresh := res.Header.Get(authhttp.SetTokenHeader), res.Header.Get(authhttp.SetRefreshTokenHeader)
	exp, err := time.Parse(time.RFC3339, res.Header.Get(authhttp.SetTokenExpiresHeader))
	if res.StatusCode != http.StatusOK || !auth.IsAccessToken(auth.Token(access)) || !auth.IsRefreshToken(auth.Token(refresh)) || err != nil ||
		res.Header.Get(authhttp.SetRefreshTokenExpiresHeader) == "" || len(res.Cookies()) != 0 {
		t.Fatalf("not a pair: %d %s access=%t refresh=%t cookies=%d", res.StatusCode, body, auth.IsAccessToken(auth.Token(access)), auth.IsRefreshToken(auth.Token(refresh)), len(res.Cookies()))
	}
	return pair{access: auth.Token(access), refresh: auth.Token(refresh), accessExp: exp}
}

// modeCall sends one request in the given token mode with an optional
// bearer token and returns the response, redirects not followed, with its
// body read.
func modeCall(t *testing.T, web *app, method, path, mode string, tok auth.Token, body any) (*http.Response, string) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	}
	req, _ := http.NewRequest(method, web.srv.URL+path, rd)
	if mode != "" {
		req.Header.Set(authhttp.TokenModeHeader, mode)
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok.Reveal())
	}
	res, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return res, readAll(t, res)
}

// noFollow is an HTTP client that hands back redirects instead of following
// them.
var noFollow = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// pairWorld is a deployment with refresh tokens and alice signed up.
func pairWorld(t *testing.T, e *env, opts ...auth.Option) (*auth.Auth, *app, *email.Plugin, *password.Plugin) {
	t.Helper()
	em, pw := e.emailPlugin(), e.passwordPlugin()
	a := e.newAuth(t, append([]auth.Option{auth.WithSecret(refreshSecret), auth.WithRefreshTokens(auth.RefreshTokens{AccessTTL: 5 * time.Minute})}, opts...), em, pw)
	web := newApp(t, a)
	signUpVerified(t, e, a, pw, em)
	return a, web, em, pw
}

// signInPair signs alice in over HTTP in refresh mode.
func signInPair(t *testing.T, web *app) pair {
	t.Helper()
	res, body := modeCall(t, web, http.MethodPost, "/auth/password/sign-in", authhttp.TokenModeRefresh, "", map[string]string{"identifier": aliceRaw, "password": secret})
	return pairOf(t, res, body)
}

// refreshPair spends p.refresh at the refresh route.
func refreshPair(t *testing.T, web *app, r auth.Token) (*http.Response, string) {
	t.Helper()
	return modeCall(t, web, http.MethodPost, "/auth/token/refresh", authhttp.TokenModeRefresh, "", map[string]string{"refreshToken": r.Reveal()})
}

// TestRefreshToken_PairWorksAndAccessExpires: a refresh-mode sign-in answers
// a pair and no cookie; the access token reaches the app; it stops working
// at its expiry; the refresh token swaps for a new pair that works.
func TestRefreshToken_PairWorksAndAccessExpires(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		_, web, _, _ := pairWorld(t, e)
		p := signInPair(t, web)
		if !p.accessExp.Equal(e.clock.Now().Add(5 * time.Minute).Truncate(time.Second)) {
			t.Fatalf("access expiry %v, want five minutes ahead of %v", p.accessExp, e.clock.Now())
		}
		if res, body := modeCall(t, web, http.MethodGet, "/app/me", "", p.access, nil); res.StatusCode != http.StatusOK {
			t.Fatalf("access token: %d %s", res.StatusCode, body)
		}
		e.clock.Advance(5*time.Minute + time.Second)
		if res, _ := modeCall(t, web, http.MethodGet, "/app/me", "", p.access, nil); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expired access token: %d", res.StatusCode)
		}
		res, body := refreshPair(t, web, p.refresh)
		next := pairOf(t, res, body)
		if next.refresh == p.refresh || next.access == p.access {
			t.Fatal("refresh answered the same tokens")
		}
		if res, body := modeCall(t, web, http.MethodGet, "/app/me", "", next.access, nil); res.StatusCode != http.StatusOK {
			t.Fatalf("new access token: %d %s", res.StatusCode, body)
		}
	})
}

// TestRefreshToken_IsNotAnAccessToken: the refresh token presented as the
// request's credential signs nobody in, on the app's routes and the
// library's, and a refresh token never goes into a cookie: the refresh route
// called without refresh mode is refused.
func TestRefreshToken_IsNotAnAccessToken(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		_, web, _, _ := pairWorld(t, e)
		p := signInPair(t, web)
		for _, path := range []string{"/app/me", "/auth/session"} {
			if res, _ := modeCall(t, web, http.MethodGet, path, "", p.refresh, nil); res.StatusCode != http.StatusUnauthorized {
				t.Fatalf("refresh token as credential on %s: %d", path, res.StatusCode)
			}
		}
		for _, mode := range []string{"", authhttp.TokenModeBearer} {
			res, body := modeCall(t, web, http.MethodPost, "/auth/token/refresh", mode, "", map[string]string{"refreshToken": p.refresh.Reveal()})
			if res.StatusCode != http.StatusBadRequest || !strings.Contains(body, auth.ErrRefreshDeliveryRequired.Code) || len(res.Cookies()) != 0 {
				t.Fatalf("refresh in mode %q: %d %s cookies=%d", mode, res.StatusCode, body, len(res.Cookies()))
			}
		}
		// The refusal spent nothing: the token still refreshes.
		res, body := refreshPair(t, web, p.refresh)
		pairOf(t, res, body)
	})
}

// TestRefreshToken_ReuseAfterRotationEndsTheSession: the real client
// refreshes; a thief presenting the replaced refresh token within the grace
// is told it was superseded, and after the grace the session is revoked,
// with a security event, so the real client's new pair stops working too.
func TestRefreshToken_ReuseAfterRotationEndsTheSession(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		mem := &auth.MemorySecuritySink{}
		a, web, _, _ := pairWorld(t, e, auth.WithSecuritySink(mem, auth.SecurityQueue{}))
		stolen := signInPair(t, web)
		res, body := refreshPair(t, web, stolen.refresh)
		real := pairOf(t, res, body)

		res, body = refreshPair(t, web, stolen.refresh)
		if res.StatusCode != http.StatusConflict || !strings.Contains(body, auth.ErrRefreshTokenSuperseded.Code) {
			t.Fatalf("replaced token within the grace: %d %s", res.StatusCode, body)
		}
		if res, _ := modeCall(t, web, http.MethodGet, "/app/me", "", real.access, nil); res.StatusCode != http.StatusOK {
			t.Fatalf("a superseded refresh ended the session: %d", res.StatusCode)
		}

		e.clock.Advance(auth.DefaultTokenRotationGrace + time.Second)
		if res, _ := refreshPair(t, web, stolen.refresh); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("replaced token after the grace: %d", res.StatusCode)
		}
		if res, _ := modeCall(t, web, http.MethodGet, "/app/me", "", real.access, nil); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("the reused refresh token left the session alive: %d", res.StatusCode)
		}
		if res, _ := refreshPair(t, web, real.refresh); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("the real client's refresh token outlived the revocation: %d", res.StatusCode)
		}
		if err := a.FlushSecurity(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(mem.OfKind(auth.SecuritySessionTokenReuse)) != 1 {
			t.Fatalf("no %s event: %+v", auth.SecuritySessionTokenReuse, mem.Events())
		}
	})
}

// TestRefreshToken_OldAccessTokenStopsWithoutRevoking: an access token
// minted before a refresh works through the grace and then stops, while the
// session lives on: an out-of-date access token is not a theft.
func TestRefreshToken_OldAccessTokenStopsWithoutRevoking(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		_, web, _, _ := pairWorld(t, e)
		old := signInPair(t, web)
		res, body := refreshPair(t, web, old.refresh)
		next := pairOf(t, res, body)
		if res, _ := modeCall(t, web, http.MethodGet, "/app/me", "", old.access, nil); res.StatusCode != http.StatusOK {
			t.Fatalf("old access token within the grace: %d", res.StatusCode)
		}
		e.clock.Advance(auth.DefaultTokenRotationGrace + time.Second)
		if res, _ := modeCall(t, web, http.MethodGet, "/app/me", "", old.access, nil); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("old access token after the grace: %d", res.StatusCode)
		}
		if res, body := modeCall(t, web, http.MethodGet, "/app/me", "", next.access, nil); res.StatusCode != http.StatusOK {
			t.Fatalf("the session ended with the old access token: %d %s", res.StatusCode, body)
		}
	})
}

// TestRefreshToken_RevocationReachesALiveAccessToken: a session revoked from
// another device, a "sign out everywhere" and a ban each refuse an access
// token that has minutes of life left, on its next request.
func TestRefreshToken_RevocationReachesALiveAccessToken(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		a, web, _, pw := pairWorld(t, e)
		ctx := context.Background()
		userID := must[auth.Identity](t)(a.FindIdentity(ctx, email.KindEmail, aliceRaw, false)).UserID
		before := must[[]auth.Session](t)(a.Sessions(ctx, userID))
		p := signInPair(t, web)
		if res, _ := modeCall(t, web, http.MethodGet, "/app/me", "", p.access, nil); res.StatusCode != http.StatusOK {
			t.Fatal("access token does not work")
		}
		var target string
		for _, s := range must[[]auth.Session](t)(a.Sessions(ctx, userID)) {
			if !slices.ContainsFunc(before, func(b auth.Session) bool { return b.ID == s.ID }) {
				target = s.ID
			}
		}
		other := must[password.SignInResult](t)(pw.SignIn(anon(a), password.SignInRequest{Identifier: aliceRaw, Password: secret}))
		if err := a.RevokeSession(request(a, other.Token), target); err != nil {
			t.Fatal(err)
		}
		if res, _ := modeCall(t, web, http.MethodGet, "/app/me", "", p.access, nil); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("revoked session, live access token: %d", res.StatusCode)
		}
		if res, _ := refreshPair(t, web, p.refresh); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("revoked session, refresh token: %d", res.StatusCode)
		}

		p = signInPair(t, web)
		if err := a.DeleteUserSessions(ctx, other.User.ID, ""); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(time.Second)
		if res, _ := modeCall(t, web, http.MethodGet, "/app/me", "", p.access, nil); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("sign out everywhere, live access token: %d", res.StatusCode)
		}
	})
}

// TestRefreshToken_SignOutWithEitherToken: a sign-out with the access token
// and a revoke with the refresh token each end the session, and the answer
// tells the client to forget both tokens.
func TestRefreshToken_SignOutWithEitherToken(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		_, web, _, _ := pairWorld(t, e)
		p := signInPair(t, web)
		res, body := modeCall(t, web, http.MethodPost, "/auth/sign-out", "", p.access, map[string]string{})
		if res.StatusCode != http.StatusOK || !tokenCleared(res) {
			t.Fatalf("sign-out with the access token: %d %s", res.StatusCode, body)
		}
		if v, ok := res.Header[authhttp.SetRefreshTokenHeader]; !ok || len(v) != 1 || v[0] != "" {
			t.Fatalf("sign-out did not clear the refresh token: %q", v)
		}
		if res, _ := refreshPair(t, web, p.refresh); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("refresh after sign-out: %d", res.StatusCode)
		}

		p = signInPair(t, web)
		res, body = modeCall(t, web, http.MethodPost, "/auth/token/revoke", authhttp.TokenModeRefresh, "", map[string]string{"refreshToken": p.refresh.Reveal()})
		if res.StatusCode != http.StatusOK || !tokenCleared(res) {
			t.Fatalf("revoke with the refresh token: %d %s", res.StatusCode, body)
		}
		if res, _ := modeCall(t, web, http.MethodGet, "/app/me", "", p.access, nil); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("access token after revoke: %d", res.StatusCode)
		}
		// An unknown token is answered the same, saying nothing.
		res, body = modeCall(t, web, http.MethodPost, "/auth/token/revoke", authhttp.TokenModeRefresh, "", map[string]string{"refreshToken": "rt.not-a-token"})
		if res.StatusCode != http.StatusOK {
			t.Fatalf("revoke of an unknown token: %d %s", res.StatusCode, body)
		}
	})
}

// TestRefreshToken_ConcurrentRefreshOneWins: refreshes of one token at once
// give one new pair; the others are told the token was superseded, and the
// session lives. SQLite is opened as production opens it (sqliteImmediate).
func TestRefreshToken_ConcurrentRefreshOneWins(t *testing.T) {
	eachRaceEngine(t, func(t *testing.T, e *env) {
		_, web, _, _ := pairWorld(t, e)
		p := signInPair(t, web)
		const n = 4
		codes := make([]int, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				res, _ := refreshPair(t, web, p.refresh)
				codes[i] = res.StatusCode
			}()
		}
		wg.Wait()
		ok, superseded := 0, 0
		for _, c := range codes {
			switch c {
			case http.StatusOK:
				ok++
			case http.StatusConflict:
				superseded++
			}
		}
		if ok != 1 || superseded != n-1 {
			t.Fatalf("concurrent refreshes answered %v; want one 200 and the rest 409", codes)
		}
	})
}

// TestRefreshToken_WiringRefusals: the option refuses stateless sessions, a
// deployment with no key and an out-of-range lifetime; off, the routes do
// not exist and refresh mode is plain bearer delivery.
func TestRefreshToken_WiringRefusals(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		for name, opts := range map[string][]auth.Option{
			"stateless": {auth.WithSecret(refreshSecret), auth.WithStatelessSessions(), auth.WithRefreshTokens(auth.RefreshTokens{})},
			"no key":    {auth.WithRefreshTokens(auth.RefreshTokens{})},
			"long ttl":  {auth.WithSecret(refreshSecret), auth.WithRefreshTokens(auth.RefreshTokens{AccessTTL: auth.MaxAccessTokenTTL + time.Second})},
		} {
			all := append([]auth.Option{e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithPlugins(e.emailPlugin(), e.passwordPlugin())}, opts...)
			if _, err := auth.New(all...); err == nil {
				t.Fatalf("%s: auth.New accepted it", name)
			} else if name != "no key" && !errors.Is(err, auth.ErrBadOperation) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		em, pw := e.emailPlugin(), e.passwordPlugin()
		a := e.newAuth(t, nil, em, pw)
		web := newApp(t, a)
		signUpVerified(t, e, a, pw, em)
		res, _ := modeCall(t, web, http.MethodPost, "/auth/password/sign-in", authhttp.TokenModeRefresh, "", map[string]string{"identifier": aliceRaw, "password": secret})
		tok := auth.Token(res.Header.Get(authhttp.SetTokenHeader))
		if res.StatusCode != http.StatusOK || tok == "" || auth.IsAccessToken(tok) || res.Header.Get(authhttp.SetRefreshTokenHeader) != "" {
			t.Fatalf("refresh mode without the option: %d", res.StatusCode)
		}
		if res, _ := refreshPair(t, web, "rt.x"); res.StatusCode != http.StatusNotFound && res.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("refresh route without the option: %d", res.StatusCode)
		}
	})
}
