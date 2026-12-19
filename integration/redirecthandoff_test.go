package integration

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/oauth/oauthdev"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/auth/plugin/sessiondata"
	"github.com/ubgo/auth/plugin/twofactor"
)

// Redirect sign-ins handed to a browser app without a cookie
// (auth.WithRedirectHandoff). A sign-in the browser reaches by navigation
// ends with the same redirect, a single-use code in its fragment and no
// session cookie; the page redeems the code in bearer or refresh mode and
// holds the same sign-in. The tests play what an attacker would try: the
// code spent twice, spent late, spent without (or with the wrong) verifier,
// spent after the user signed out everywhere, and a hand-off that would skip
// a second factor the user still owes.

// linkIn is the input of the app's own signed link in these tests.
type linkIn struct {
	Email     string `json:"email"`
	Challenge string `json:"challenge,omitempty"`
}

// linkPlugin is an app's own signed sign-in link, written as an app writes
// one: a Public SignIn query that signs the proven address in, marks the
// session through plugin/sessiondata and redirects into the app. It knows
// nothing of hand-offs except that it may ask for one (a challenge).
type linkPlugin struct {
	sd   *sessiondata.Plugin
	open *auth.Op[linkIn, auth.Done]
}

// linkMark is the session data the link sets.
type linkMark struct {
	Via string `json:"via"`
}

func newLinkPlugin(sd *sessiondata.Plugin) *linkPlugin {
	p := &linkPlugin{sd: sd}
	p.open = auth.Define(auth.OpInfo{ID: "signedlink.open", Kind: auth.Query, Require: auth.Public, Path: "/open", SignIn: true},
		func(ctx context.Context, c *auth.Call, in linkIn) (auth.Done, error) {
			c.RedirectOnError("/error")
			if in.Challenge != "" {
				if err := c.HandOffSession(in.Challenge); err != nil {
					return auth.Done{}, err
				}
			}
			proven, err := c.SignInProvenAs(ctx, email.KindEmail, in.Email, nil)
			if err != nil {
				return auth.Done{}, err
			}
			if err := p.sd.SetFor(ctx, proven.Session, linkMark{Via: "link"}); err != nil {
				return auth.Done{}, err
			}
			c.Effects.Redirect("/after-link")
			return auth.Done{OK: true}, nil
		})
	return p
}

func (p *linkPlugin) Name() string                 { return "signedlink" }
func (p *linkPlugin) Operations() []auth.Operation { return []auth.Operation{p.open} }

// handoffWorld is a deployment with the link, session data, refresh tokens
// and alice signed up, under handoff (nil: the option off).
func handoffWorld(t *testing.T, e *env, handoff *auth.RedirectHandoff, more ...auth.Plugin) (*auth.Auth, *app, *sessiondata.Plugin, string) {
	t.Helper()
	em, pw, sd := e.emailPlugin(), e.passwordPlugin(), sessiondata.New()
	opts := []auth.Option{auth.WithSecret(refreshSecret), auth.WithRefreshTokens(auth.RefreshTokens{})}
	if handoff != nil {
		opts = append(opts, auth.WithRedirectHandoff(*handoff))
	}
	a := e.newAuth(t, opts, append([]auth.Plugin{em, pw, sd, newLinkPlugin(sd)}, more...)...)
	web := newApp(t, a)
	up := signUpVerified(t, e, a, pw, em)
	return a, web, sd, up.User.ID
}

// openLink follows the signed link in a browser and returns the redirect.
func openLink(t *testing.T, web *app, challenge string) *http.Response {
	t.Helper()
	q := url.Values{"email": {aliceRaw}}
	if challenge != "" {
		q.Set("challenge", challenge)
	}
	res := web.get(t, "/auth/signedlink/open?"+q.Encode())
	readAll(t, res)
	return res
}

// handoffCode reads the code from a redirect's fragment, failing when the
// redirect is not to want or sets a session cookie.
func handoffCode(t *testing.T, res *http.Response, want string) auth.Token {
	t.Helper()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("status %d, want a redirect", res.StatusCode)
	}
	for _, c := range res.Cookies() {
		if c.Name == authhttp.CookieName {
			t.Fatalf("the hand-off set the session cookie")
		}
	}
	u, err := url.Parse(res.Header.Get("Location"))
	if err != nil || u.Path != want || u.RawQuery != "" {
		t.Fatalf("redirect to %q, want %s with the code in the fragment only", res.Header.Get("Location"), want)
	}
	f, err := url.ParseQuery(u.Fragment)
	if err != nil || f.Get(auth.RedirectHandoffParam) == "" {
		t.Fatalf("no code in the fragment of %q", res.Header.Get("Location"))
	}
	return auth.Token(f.Get(auth.RedirectHandoffParam))
}

// redeem posts a code in mode, with verifier when not empty.
func redeem(t *testing.T, web *app, mode string, code auth.Token, verifier string) (*http.Response, string) {
	t.Helper()
	body := map[string]string{"code": code.Reveal()}
	if verifier != "" {
		body["verifier"] = verifier
	}
	return modeCall(t, web, http.MethodPost, "/auth/redeem", mode, "", body)
}

// liveSessions counts userID's sessions.
func liveSessions(t *testing.T, a *auth.Auth, userID string) []auth.Session {
	t.Helper()
	return must[[]auth.Session](t)(a.Sessions(context.Background(), userID))
}

// TestRedirectHandoff_LinkSetsNoCookieAndCodeWorksOnce: under AllSignIns the
// app's link, unchanged, ends with the same redirect and a code instead of a
// cookie, leaving no session behind; redeemed in refresh mode the code gives
// the pair of the same sign-in, session data included; a second redemption
// is refused.
func TestRedirectHandoff_LinkSetsNoCookieAndCodeWorksOnce(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		a, web, sd, uid := handoffWorld(t, e, &auth.RedirectHandoff{AllSignIns: true})
		known := map[string]bool{}
		for _, s := range liveSessions(t, a, uid) {
			known[s.ID] = true
		}
		before := len(known)
		code := handoffCode(t, openLink(t, web, ""), "/after-link")
		if n := len(liveSessions(t, a, uid)); n != before {
			t.Fatalf("the hand-off left %d sessions, want %d: the flow's session must wait under the code", n, before)
		}
		res, body := redeem(t, web, authhttp.TokenModeRefresh, code, "")
		p := pairOf(t, res, body)
		if !strings.Contains(body, `"secondFactorRequired":false`) {
			t.Fatalf("redeem answered %s", body)
		}
		if res, body := modeCall(t, web, http.MethodGet, "/app/me", "", p.access, nil); res.StatusCode != http.StatusOK || !strings.Contains(body, uid) {
			t.Fatalf("redeemed session: %d %s", res.StatusCode, body)
		}
		sessions := liveSessions(t, a, uid)
		if len(sessions) != before+1 {
			t.Fatalf("sessions %d after redeem, want %d", len(sessions), before+1)
		}
		var redeemed string
		for _, s := range sessions {
			if !known[s.ID] {
				redeemed = s.ID
			}
		}
		mark, ok, err := sessiondata.GetFor[linkMark](context.Background(), sd, redeemed)
		if err != nil || !ok || mark.Via != "link" {
			t.Fatalf("the link's session data did not survive the hand-off: %+v %v %v", mark, ok, err)
		}
		if res, body := redeem(t, web, authhttp.TokenModeRefresh, code, ""); res.StatusCode != http.StatusBadRequest || !strings.Contains(body, auth.ErrTokenInvalid.Code) {
			t.Fatalf("second redemption: %d %s", res.StatusCode, body)
		}
		// Plain bearer mode gets one token.
		code = handoffCode(t, openLink(t, web, ""), "/after-link")
		res, body = redeem(t, web, authhttp.TokenModeBearer, code, "")
		if tok := auth.Token(res.Header.Get(authhttp.SetTokenHeader)); res.StatusCode != http.StatusOK || tok == "" || auth.IsAccessToken(tok) || len(res.Cookies()) != 0 {
			t.Fatalf("bearer redeem: %d %s", res.StatusCode, body)
		}
	})
}

// TestRedirectHandoff_CodeExpires: a code redeemed after its minute is
// refused.
func TestRedirectHandoff_CodeExpires(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		_, web, _, _ := handoffWorld(t, e, &auth.RedirectHandoff{AllSignIns: true})
		code := handoffCode(t, openLink(t, web, ""), "/after-link")
		e.clock.Advance(auth.DefaultRedirectHandoffTTL + time.Second)
		if res, body := redeem(t, web, authhttp.TokenModeRefresh, code, ""); res.StatusCode != http.StatusBadRequest || !strings.Contains(body, auth.ErrTokenInvalid.Code) {
			t.Fatalf("late redemption: %d %s", res.StatusCode, body)
		}
	})
}

// TestRedirectHandoff_BoundCodeNeedsItsVerifier: a link that asked for a
// hand-off with a challenge (the option without AllSignIns) gives a code
// that is refused without the verifier and with a wrong one, both leaving
// it unspent, and redeemed with the right one.
func TestRedirectHandoff_BoundCodeNeedsItsVerifier(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		_, web, _, _ := handoffWorld(t, e, &auth.RedirectHandoff{})
		verifier := strings.Repeat("v", 43)
		code := handoffCode(t, openLink(t, web, auth.HandoffChallengeOf(verifier)), "/after-link")
		for name, v := range map[string]string{"no verifier": "", "a wrong verifier": strings.Repeat("w", 43)} {
			if res, body := redeem(t, web, authhttp.TokenModeRefresh, code, v); res.StatusCode != http.StatusBadRequest || !strings.Contains(body, auth.ErrTokenInvalid.Code) {
				t.Fatalf("%s: %d %s", name, res.StatusCode, body)
			}
		}
		if res, body := redeem(t, web, authhttp.TokenModeRefresh, code, "short"); res.StatusCode != http.StatusBadRequest || !strings.Contains(body, auth.ErrHandoffVerifierInvalid.Code) {
			t.Fatalf("malformed verifier: %d %s", res.StatusCode, body)
		}
		res, body := redeem(t, web, authhttp.TokenModeRefresh, code, verifier)
		pairOf(t, res, body)
		// A malformed challenge fails the sign-in rather than set a cookie.
		res = openLink(t, web, "not-a-challenge")
		for _, c := range res.Cookies() {
			if c.Name == authhttp.CookieName && c.Value != "" {
				t.Fatal("a refused hand-off set the session cookie")
			}
		}
		if loc := res.Header.Get("Location"); !strings.Contains(loc, auth.ErrHandoffChallengeInvalid.Code) {
			t.Fatalf("malformed challenge landed on %q", loc)
		}
	})
}

// TestRedirectHandoff_OffIsUnchanged: without the option, and with it but
// neither AllSignIns nor an ask, the link sets the cookie as before; a
// request that asked for bearer delivery is never handed off; without the
// option the redeem route does not exist.
func TestRedirectHandoff_OffIsUnchanged(t *testing.T) {
	cookieSet := func(res *http.Response) bool {
		for _, c := range res.Cookies() {
			if c.Name == authhttp.CookieName && c.Value != "" {
				return true
			}
		}
		return false
	}
	for name, h := range map[string]*auth.RedirectHandoff{"off": nil, "not asked": {}} {
		t.Run(strings.ReplaceAll(name, " ", "-"), func(t *testing.T) {
			eachEngine(t, func(t *testing.T, e *env) {
				_, web, _, _ := handoffWorld(t, e, h)
				res := openLink(t, web, "")
				if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/after-link" || !cookieSet(res) {
					t.Fatalf("%d %q cookie=%t", res.StatusCode, res.Header.Get("Location"), cookieSet(res))
				}
				if h == nil {
					if res, _ := redeem(t, web, authhttp.TokenModeBearer, "x", ""); res.StatusCode != http.StatusNotFound && res.StatusCode != http.StatusMethodNotAllowed {
						t.Fatalf("redeem without the option: %d", res.StatusCode)
					}
				}
			})
		})
	}
	eachEngine(t, func(t *testing.T, e *env) {
		_, web, _, _ := handoffWorld(t, e, &auth.RedirectHandoff{AllSignIns: true})
		res, _ := modeCall(t, web, http.MethodGet, "/auth/signedlink/open?email="+url.QueryEscape(aliceRaw), authhttp.TokenModeBearer, "", nil)
		if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/after-link" || res.Header.Get(authhttp.SetTokenHeader) == "" {
			t.Fatalf("bearer request: %d %q", res.StatusCode, res.Header.Get("Location"))
		}
	})
}

// TestRedirectHandoff_SignOutEverywhereBeforeRedeem: a "sign out
// everywhere" between the redirect and the redemption refuses the code.
func TestRedirectHandoff_SignOutEverywhereBeforeRedeem(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		a, web, _, uid := handoffWorld(t, e, &auth.RedirectHandoff{AllSignIns: true})
		code := handoffCode(t, openLink(t, web, ""), "/after-link")
		e.clock.Advance(time.Second)
		if err := a.DeleteUserSessions(context.Background(), uid, ""); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(time.Second)
		if res, body := redeem(t, web, authhttp.TokenModeRefresh, code, ""); res.StatusCode != http.StatusBadRequest || !strings.Contains(body, auth.ErrTokenInvalid.Code) {
			t.Fatalf("redeem after sign out everywhere: %d %s", res.StatusCode, body)
		}
	})
}

// TestRedirectHandoff_SecondFactorStillOwed: for a user whose sign-in asks a
// second factor, the code redeems to a pending session (no pair: a pending
// token is for the second-factor step only), never to a full one.
func TestRedirectHandoff_SecondFactorStillOwed(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		tf := twofactor.New(twofactor.WithEncryptionKey(twoFactorKey), twofactor.WithPolicy(func(context.Context, twofactor.PolicyRequest) (bool, error) { return true, nil }))
		a, web, _, _ := handoffWorld(t, e, &auth.RedirectHandoff{AllSignIns: true}, tf)
		pw := passwordOf(t, a)
		tok := must[password.SignInResult](t)(pw.SignIn(anon(a), password.SignInRequest{Identifier: aliceRaw, Password: secret})).Token
		enrollFactor(t, e, a, tf, tok)
		code := handoffCode(t, openLink(t, web, ""), "/after-link")
		res, body := redeem(t, web, authhttp.TokenModeRefresh, code, "")
		pending := auth.Token(res.Header.Get(authhttp.SetTokenHeader))
		if res.StatusCode != http.StatusOK || !strings.Contains(body, `"secondFactorRequired":true`) || pending == "" || auth.IsAccessToken(pending) || res.Header.Get(authhttp.SetRefreshTokenHeader) != "" {
			t.Fatalf("redeem for a user owing a factor: %d %s", res.StatusCode, body)
		}
		if res, _ := modeCall(t, web, http.MethodGet, "/app/me", "", pending, nil); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("a pending hand-off reached the app: %d", res.StatusCode)
		}
	})
}

// passwordOf returns the password plugin a was built with.
func passwordOf(t *testing.T, a *auth.Auth) *password.Plugin {
	t.Helper()
	for _, p := range a.Plugins() {
		if pw, ok := p.(*password.Plugin); ok {
			return pw
		}
	}
	t.Fatal("no password plugin")
	return nil
}

// TestRedirectHandoff_OAuthStartAsksForIt: an OAuth start with
// delivery=handoff ends its callback with a code in the fragment and no
// cookie, through the plugin's own routes; a start that asks for it without
// the option, with a malformed challenge or an unknown delivery is refused
// before the provider is visited.
func TestRedirectHandoff_OAuthStartAsksForIt(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		alpha := &tokensProvider{name: "alpha", profile: oauth.Profile{Subject: "ann-at-alpha", Email: "ann@example.com", EmailVerified: true}}
		a := e.newAuth(t, []auth.Option{auth.WithSecret(refreshSecret), auth.WithRefreshTokens(auth.RefreshTokens{}), auth.WithRedirectHandoff(auth.RedirectHandoff{})},
			e.emailPlugin(), oauth.New(oauth.WithProviders(alpha)))
		web := newApp(t, a)
		verifier := strings.Repeat("v", 43)
		start := url.Values{"delivery": {oauth.DeliveryHandoff}, "returnTo": {"/app/signed-in"}, "challenge": {auth.HandoffChallengeOf(verifier)}}
		res := web.get(t, "/auth/oauth/alpha/start?"+start.Encode())
		readAll(t, res)
		loc, _ := url.Parse(res.Header.Get("Location"))
		if res.StatusCode != http.StatusFound || loc.Host != "alpha.test" {
			t.Fatalf("start: %d %q", res.StatusCode, res.Header.Get("Location"))
		}
		cb := url.Values{"code": {"the-code"}, "state": {loc.Query().Get("state")}}
		res = web.get(t, "/auth/oauth/alpha/callback?"+cb.Encode())
		readAll(t, res)
		code := handoffCode(t, res, "/app/signed-in")
		res, body := redeem(t, web, authhttp.TokenModeRefresh, code, verifier)
		p := pairOf(t, res, body)
		if res, body := modeCall(t, web, http.MethodGet, "/app/me", "", p.access, nil); res.StatusCode != http.StatusOK {
			t.Fatalf("redeemed OAuth session: %d %s", res.StatusCode, body)
		}

		for name, q := range map[string]url.Values{
			"bad challenge":    {"delivery": {oauth.DeliveryHandoff}, "challenge": {"short"}},
			"unknown delivery": {"delivery": {"carrier-pigeon"}},
			"stray challenge":  {"challenge": {auth.HandoffChallengeOf(verifier)}},
		} {
			res := web.get(t, "/auth/oauth/alpha/start?"+q.Encode())
			body := readAll(t, res)
			if res.StatusCode != http.StatusBadRequest {
				t.Fatalf("%s: %d %s", name, res.StatusCode, body)
			}
		}
		off := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(alpha)))
		if _, err := tokensInvoke[oauth.StartResult](anon(off), off, oauth.StartEndpoint("alpha"), oauth.StartRequest{Delivery: oauth.DeliveryHandoff}); !errors.Is(err, auth.ErrHandoffUnavailable) {
			t.Fatalf("delivery=handoff without the option: %v", err)
		}
	})
}

// bearerCtx is a request from b's page holding its session as a bearer
// token, as a browser app without a cookie sends it.
func bearerCtx(b *tokensBrowser) context.Context {
	return b.a.WithRequest(context.Background(), auth.Request{
		Transport: auth.TransportHTTP, Credential: auth.CredentialBearer, Token: b.session, Delivery: auth.DeliveryBearer,
		Client: auth.Client{IP: "203.0.113.7", UserAgent: "test", Origin: testBaseURL},
	})
}

// flowCtx is the callback's navigation: the flow binding cookie and no
// session cookie.
func flowCtx(a *auth.Auth, flow auth.Token) context.Context {
	return a.WithRequest(context.Background(), auth.Request{
		Transport: auth.TransportHTTP, Flow: flow,
		Client: auth.Client{IP: "203.0.113.7", UserAgent: "test", Origin: testBaseURL},
	})
}

// bearerCheckStart starts a check from b's page with a bearer token and
// returns the flow binding.
func bearerCheckStart(t *testing.T, b *tokensBrowser, in oauth.CheckRequest) auth.Token {
	t.Helper()
	ctx := bearerCtx(b)
	if _, err := tokensInvoke[oauth.StartResult](ctx, b.a, oauth.EndpointCheck, in); err != nil {
		t.Fatal(err)
	}
	for _, ef := range auth.RequestEffects(ctx) {
		if ef.Kind == auth.EffectBindFlow {
			return ef.Token
		}
	}
	t.Fatal("the check bound no flow")
	return ""
}

// TestOAuthCheck_BearerStart: an owner whose page holds a bearer token (no
// session cookie) starts a check; the callback, a navigation that carries
// no session, records the result under the owner and signs nobody in. A
// check whose session ended before the callback is refused and records
// nothing; a check started with a cookie still needs the cookie back; a
// bearer-started check carried into another signed-in browser is refused.
func TestOAuthCheck_BearerStart(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		a, alpha, ann, bob, rec, annID := checkEnv(t, e)
		alpha.profile = oauth.Profile{Subject: "carol-at-alpha", Email: "carol@example.com", EmailVerified: true}
		flow := bearerCheckStart(t, ann, oauth.CheckRequest{Provider: "alpha", ReturnTo: "/app/settings"})
		ctx := flowCtx(a, flow)
		out, err := tokensInvoke[oauth.CallbackResult](ctx, a, oauth.CallbackEndpoint("alpha"), oauth.CallbackRequest{Code: "the-code", State: flow.Reveal()})
		if err != nil {
			t.Fatal(err)
		}
		if out.Token != "" || issuedSession(ctx) || out.RedirectTo != "/app/settings?oauthCheck=passed" {
			t.Fatalf("bearer-started check: %+v", out)
		}
		if got := rec.all(); len(got) != 1 || !got[0].OK || got[0].UserID != annID || got[0].Email != "carol@example.com" {
			t.Fatalf("recorded %+v", got)
		}

		// Carried into Bob's signed-in browser.
		flow = bearerCheckStart(t, ann, oauth.CheckRequest{Provider: "alpha"})
		bob.flow = flow
		if _, err := bob.callback("alpha", oauth.CallbackRequest{Code: "the-code", State: flow.Reveal()}); !errors.Is(err, oauth.ErrStateInvalid) && !errors.Is(err, errAdminsOnly) {
			t.Fatalf("bearer-started check in another browser: %v", err)
		}

		// Started with the cookie, returned without it.
		if _, err := ann.checkStart(oauth.CheckRequest{Provider: "alpha"}); err != nil {
			t.Fatal(err)
		}
		if _, err := tokensInvoke[oauth.CallbackResult](flowCtx(a, ann.flow), a, oauth.CallbackEndpoint("alpha"), oauth.CallbackRequest{Code: "the-code", State: ann.flow.Reveal()}); err == nil {
			t.Fatal("a cookie-started check passed without the cookie")
		}

		// The session ended between start and callback.
		flow = bearerCheckStart(t, ann, oauth.CheckRequest{Provider: "alpha"})
		if err := a.DeleteUserSessions(context.Background(), annID, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := tokensInvoke[oauth.CallbackResult](flowCtx(a, flow), a, oauth.CallbackEndpoint("alpha"), oauth.CallbackRequest{Code: "the-code", State: flow.Reveal()}); !errors.Is(err, oauth.ErrStateInvalid) {
			t.Fatalf("check after the session ended: %v", err)
		}
		if got := rec.all(); len(got) != 1 {
			t.Fatalf("refused checks were recorded: %+v", got)
		}
	})
}

// TestRedirectHandoff_DevProvider: the development stand-in, through the
// oauth plugin's own start, consent, approve and callback pages, under
// AllSignIns: the callback lands on the app with a code and no cookie, and
// the page redeems it for a pair in refresh mode.
func TestRedirectHandoff_DevProvider(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		var h http.Handler
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
		t.Cleanup(srv.Close)
		back := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
		t.Cleanup(back.Close)
		dev, err := oauthdev.New(srv.URL, oauthdev.Development(true), oauthdev.BackendURL(back.URL))
		if err != nil {
			t.Fatal(err)
		}
		a, err := auth.New(e.withDB(), auth.WithBaseURL(srv.URL), auth.WithClock(e.clock.Now), auth.WithRateStore(auth.NewMemoryRateStore(e.clock.Now)),
			auth.WithSecret(refreshSecret), auth.WithRefreshTokens(auth.RefreshTokens{}), auth.WithRedirectHandoff(auth.RedirectHandoff{AllSignIns: true}),
			auth.WithPlugins(e.emailPlugin(), oauth.New(oauth.WithProviders(dev.Provider()))))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = a.Close() })
		if _, err := a.Migrate(context.Background()); err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		mux.Handle("/auth/", authhttp.Handler(a, authhttp.Prefix("/auth")))
		mux.Handle(oauthdev.PathPrefix+"/", dev)
		mux.Handle("/app/me", authhttp.Middleware(a)(authhttp.RequireUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(authhttp.MustUser(r))
		}))))
		h = mux

		jar, _ := cookiejar.New(nil)
		client := *srv.Client()
		client.Jar = jar
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		hop := func(target string, want int) *http.Response {
			res, err := client.Get(target)
			if err != nil {
				t.Fatal(err)
			}
			if body := readAll(t, res); res.StatusCode != want {
				t.Fatalf("GET %s = %d %s, want %d", target, res.StatusCode, body, want)
			}
			return res
		}
		consent := hop(srv.URL+"/auth/oauth/dev/start?returnTo=%2Fapp%2Fhome", http.StatusFound).Header.Get("Location")
		hop(consent, http.StatusOK)
		u, _ := url.Parse(consent)
		approve := url.Values{"persona": {"alice"}, "state": u.Query()["state"], "redirect_uri": u.Query()["redirect_uri"]}
		callback := hop(srv.URL+"/dev/oauth/approve?"+approve.Encode(), http.StatusFound).Header.Get("Location")
		code := handoffCode(t, hop(callback, http.StatusFound), "/app/home")
		for _, c := range jar.Cookies(u) {
			if c.Name == authhttp.CookieName {
				t.Fatal("the browser holds a session cookie")
			}
		}

		call := func(method, path, mode string, tok auth.Token, body any) (*http.Response, string) {
			var rd io.Reader
			if body != nil {
				b, _ := json.Marshal(body)
				rd = strings.NewReader(string(b))
			}
			req, _ := http.NewRequest(method, srv.URL+path, rd)
			if mode != "" {
				req.Header.Set(authhttp.TokenModeHeader, mode)
			}
			if tok != "" {
				req.Header.Set("Authorization", "Bearer "+tok.Reveal())
			}
			res, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			return res, readAll(t, res)
		}
		res, body := call(http.MethodPost, "/auth/redeem", authhttp.TokenModeRefresh, "", map[string]string{"code": code.Reveal()})
		p := pairOf(t, res, body)
		if res, body := call(http.MethodGet, "/app/me", "", p.access, nil); res.StatusCode != http.StatusOK || !strings.Contains(body, `"Name":"Alice Example"`) {
			t.Fatalf("/app/me with the redeemed access token: %d %s", res.StatusCode, body)
		}
	})
}
