package integration

// Known browsers (docs/concepts/known-browsers.md): a browser that signed in
// to an account is counted apart from strangers by the per-account sign-in
// rule, so guesses at an address cannot lock its owner out, while strangers
// and a stolen cookie each keep a limit. Every test drives the real HTTP
// handler with a cookie jar per browser and a new client address per
// request, so only the per-account rules are under test.

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/password"
)

// kbClientHeader carries the test's client address to authhttp.ClientIPFunc.
const kbClientHeader = "X-Test-Client"

// kbCookie is the wire name of the known-browser cookie under authhttp's
// default prefix.
const kbCookie = "__Host-auth_" + auth.KnownBrowserCookie

// kbNextPassword is the test password an account changes to.
const kbNextPassword = "another long passphrase"

// bob is a second account's address.
const bob = "bob@example.com"

// kbSecret and kbNextSecret are two WithSecret values, for key rotation.
var (
	kbSecret     = []byte(strings.Repeat("k", auth.MinSecretSize))
	kbNextSecret = []byte(strings.Repeat("n", auth.MinSecretSize))
)

// kbWorld is one app: the Auth, its HTTP handler, and a source of client
// addresses that never repeats.
type kbWorld struct {
	e   *env
	a   *auth.Auth
	pw  *password.Plugin
	ban *banPlugin
	srv *httptest.Server
	ips *atomic.Int64
}

// newKBWorld builds the app with a secret (unless opts bring their own
// first) and the email, password and ban plugins.
func newKBWorld(t *testing.T, e *env, opts ...auth.Option) *kbWorld {
	t.Helper()
	w := &kbWorld{e: e, pw: e.passwordPlugin(), ban: &banPlugin{}, ips: &atomic.Int64{}}
	w.a = e.newAuth(t, opts, e.emailPlugin(), w.pw, w.ban)
	w.serve(t)
	return w
}

// serve mounts the handler, reading the client address from kbClientHeader.
func (w *kbWorld) serve(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle("/auth/", authhttp.Handler(w.a, authhttp.Prefix("/auth"),
		authhttp.ClientIPFunc(func(r *http.Request) string { return r.Header.Get(kbClientHeader) })))
	w.srv = httptest.NewServer(mux)
	t.Cleanup(w.srv.Close)
}

// user creates an account with a verified address and the password secret.
func (w *kbWorld) user(t *testing.T, addr string) string {
	t.Helper()
	ctx := context.Background()
	u := must[auth.User](t)(w.a.CreateUser(ctx, auth.NewUser{}))
	must[auth.Identity](t)(w.a.CreateIdentity(ctx, auth.NewIdentity{UserID: u.ID, Kind: email.KindEmail, Raw: addr, Verified: true, Primary: true}))
	if err := w.pw.SetPassword(ctx, u.ID, secret); err != nil {
		t.Fatal(err)
	}
	return u.ID
}

// kbBrowser is one browser: its own cookie jar.
type kbBrowser struct {
	w      *kbWorld
	jar    http.CookieJar
	client *http.Client
}

func (w *kbWorld) browser() *kbBrowser {
	jar, _ := cookiejar.New(nil)
	b := &kbBrowser{w: w, jar: &secureJar{jar}}
	b.client = &http.Client{Jar: b.jar, Transport: kbTransport{ips: w.ips}}
	return b
}

// kbTransport sends the app's Origin and a new client address per request.
type kbTransport struct{ ips *atomic.Int64 }

func (k kbTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	n := k.ips.Add(1)
	r.Header.Set(kbClientHeader, fmt.Sprintf("10.%d.%d.%d", n>>16&0xff, n>>8&0xff, n&0xff))
	if r.Method == http.MethodPost && r.Header.Get("Origin") == "" {
		r.Header.Set("Origin", testBaseURL)
	}
	return http.DefaultTransport.RoundTrip(r)
}

// kbAnswer is what a client sees of one answer.
type kbAnswer struct {
	status int
	body   string
	header http.Header
}

func (b *kbBrowser) post(t *testing.T, path string, body string) kbAnswer {
	t.Helper()
	res, err := b.client.Post(b.w.srv.URL+path, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return kbAnswer{status: res.StatusCode, body: readAll(t, res), header: res.Header}
}

func (b *kbBrowser) signIn(t *testing.T, addr, pass string) kbAnswer {
	t.Helper()
	return b.post(t, "/auth/password/sign-in", fmt.Sprintf(`{"identifier":%q,"password":%q}`, addr, pass))
}

// cookie returns the browser's known-browser cookie value, "" for none.
func (b *kbBrowser) cookie() string {
	u, _ := url.Parse(b.w.srv.URL)
	for _, c := range b.jar.Cookies(u) {
		if c.Name == kbCookie {
			return c.Value
		}
	}
	return ""
}

// setCookie puts value in the browser's jar as its known-browser cookie, as
// a thief who copied it would.
func (b *kbBrowser) setCookie(value string) {
	u, _ := url.Parse(b.w.srv.URL)
	b.jar.SetCookies(u, []*http.Cookie{{Name: kbCookie, Value: value, Path: "/", Secure: true, HttpOnly: true}})
}

// exhaust spends addr's strangers' budget: wrong passwords from new
// browsers are refused as wrong until the per-account rule answers 429,
// which must happen by the sixth attempt (the owner's first sign-in, made as
// a stranger, may already have taken one of the five).
func (w *kbWorld) exhaust(t *testing.T, addr string) {
	t.Helper()
	for i := range 6 {
		got := w.browser().signIn(t, addr, "wrong guess")
		switch got.status {
		case http.StatusTooManyRequests:
			return
		case http.StatusUnauthorized:
		default:
			t.Fatalf("stranger guess %d at %s: %d %s, want 401 or 429", i+1, addr, got.status, got.body)
		}
	}
	t.Fatalf("six stranger guesses at %s and no 429", addr)
}

// signedIn fails unless b signs in to addr with the right password.
func (b *kbBrowser) signedIn(t *testing.T, addr, why string) {
	t.Helper()
	if got := b.signIn(t, addr, secret); got.status != http.StatusOK {
		t.Fatalf("%s: sign-in to %s = %d %s, want 200", why, addr, got.status, got.body)
	}
}

// lockedOut fails unless b's right password for addr is refused as rate
// limited: the browser counts as a stranger.
func (b *kbBrowser) lockedOut(t *testing.T, addr, why string) {
	t.Helper()
	if got := b.signIn(t, addr, secret); got.status != http.StatusTooManyRequests {
		t.Fatalf("%s: sign-in to %s = %d %s, want 429 (counted as a stranger)", why, addr, got.status, got.body)
	}
}

// The reported attack, before and after: a stranger who knows the owner's
// address sends wrong passwords until the per-account rule refuses, then the
// owner signs in with the right password. With known browsers off (the
// behaviour before the fix) the owner is locked out; with them on, the
// owner's browser, known from an earlier sign-in, signs in, while the
// stranger stays limited and a browser that never signed in is limited too.
func TestKnownBrowser_StrangersCannotLockTheOwnerOut(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		t.Run("before: known browsers off", func(t *testing.T) {
			w := newKBWorld(t, e, auth.WithSecret(kbSecret), auth.WithKnownBrowserLifetime(0))
			w.user(t, alice)
			owner := w.browser()
			owner.signedIn(t, alice, "the owner's first sign-in")
			if owner.cookie() != "" {
				t.Fatal("a known-browser cookie was set with known browsers off")
			}
			w.exhaust(t, alice)
			owner.lockedOut(t, alice, "the owner after a stranger's guesses, feature off")
		})
		t.Run("after", func(t *testing.T) {
			w := newKBWorld(t, e, auth.WithSecret(kbSecret))
			w.user(t, bob)
			owner := w.browser()
			owner.signedIn(t, bob, "the owner's first sign-in")
			if owner.cookie() == "" {
				t.Fatal("no known-browser cookie after a good sign-in")
			}
			w.exhaust(t, bob)
			owner.signedIn(t, bob, "the owner after a stranger's guesses")
			owner.signedIn(t, bob, "the owner again")
			w.browser().lockedOut(t, bob, "a browser that never signed in")
		})
	})
}

// A known browser has a limit of its own: five wrong passwords from it, then
// 429, even with the strangers' budget untouched. A copy of its cookie in
// another browser (a stolen cookie) shares that one counter, so copies do not
// multiply guesses; strangers stay on their own counter throughout.
func TestKnownBrowser_OwnLimitAndCopiedCookie(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newKBWorld(t, e, auth.WithSecret(kbSecret))
		w.user(t, alice)
		owner := w.browser()
		owner.signedIn(t, alice, "first sign-in")
		thief := w.browser()
		thief.setCookie(owner.cookie())
		for i := range 3 {
			if got := thief.signIn(t, alice, "wrong guess"); got.status != http.StatusUnauthorized {
				t.Fatalf("thief guess %d: %d", i+1, got.status)
			}
		}
		for i := range 2 {
			if got := owner.signIn(t, alice, "typo typo"); got.status != http.StatusUnauthorized {
				t.Fatalf("owner typo %d: %d", i+1, got.status)
			}
		}
		if got := thief.signIn(t, alice, secret); got.status != http.StatusTooManyRequests {
			t.Fatalf("the sixth attempt on the known browser's counter = %d, want 429", got.status)
		}
		// The strangers' counter was never touched.
		w.browser().signedIn(t, alice, "a stranger with the right password")
		e.clock.Advance(15*time.Minute + time.Second)
		owner.signedIn(t, alice, "the owner once the window passed")
	})
}

// What ends a known browser: a password change, a reset, "sign out
// everywhere", a ban, the lifetime. A plain sign-out keeps it. After each
// end the next good sign-in makes the browser known again.
func TestKnownBrowser_WhatEndsIt(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		cases := []struct {
			name string
			end  func(t *testing.T, w *kbWorld, b *kbBrowser, userID string)
			ends bool
		}{
			{"plain sign-out keeps it", func(t *testing.T, _ *kbWorld, b *kbBrowser, _ string) {
				if got := b.post(t, "/auth/sign-out", ""); got.status != http.StatusOK {
					t.Fatalf("sign-out: %d %s", got.status, got.body)
				}
			}, false},
			{"password change", func(t *testing.T, _ *kbWorld, b *kbBrowser, _ string) {
				if got := b.post(t, "/auth/password/change", fmt.Sprintf(`{"current":%q,"new":%q}`, secret, kbNextPassword)); got.status != http.StatusOK {
					t.Fatalf("change: %d %s", got.status, got.body)
				}
			}, true},
			{"password set by the app", func(t *testing.T, w *kbWorld, _ *kbBrowser, userID string) {
				if err := w.pw.SetPassword(ctx, userID, kbNextPassword); err != nil {
					t.Fatal(err)
				}
			}, true},
			{"password reset", func(t *testing.T, w *kbWorld, _ *kbBrowser, userID string) {
				idn := must[[]auth.Identity](t)(w.a.Identities(ctx, userID))[0]
				if _, err := w.pw.Forgot(anon(w.a), idn.Value); err != nil {
					t.Fatal(err)
				}
				tok := w.e.mail.LastToken(t, w.a, idn.Value)
				next := password.Secret(kbNextPassword)
				if err := w.pw.Reset(anon(w.a), password.ResetRequest{Token: tok.Wire(), Password: next}); err != nil {
					t.Fatal(err)
				}
			}, true},
			{"sign out everywhere", func(t *testing.T, _ *kbWorld, b *kbBrowser, _ string) {
				if got := b.post(t, "/auth/sign-out-all", ""); got.status != http.StatusOK {
					t.Fatalf("sign-out-all: %d %s", got.status, got.body)
				}
			}, true},
			{"every session ended by the app", func(t *testing.T, w *kbWorld, _ *kbBrowser, userID string) {
				if err := w.a.DeleteUserSessions(ctx, userID, ""); err != nil {
					t.Fatal(err)
				}
			}, true},
			{"account switched off", func(t *testing.T, w *kbWorld, _ *kbBrowser, userID string) {
				w.ban.banned = userID
			}, true},
			{"lifetime passed", func(*testing.T, *kbWorld, *kbBrowser, string) {
				e.clock.Advance(auth.DefaultKnownBrowserLifetime)
			}, true},
		}
		for i, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				// One database for every case, so each has its own account.
				addr := fmt.Sprintf("case%d@example.com", i)
				w := newKBWorld(t, e, auth.WithSecret(kbSecret))
				userID := w.user(t, addr)
				owner := w.browser()
				owner.signedIn(t, addr, "first sign-in")
				// The clock moves on so the end is strictly later than the
				// sign-in, as it is outside a test.
				e.clock.Advance(time.Second)
				tc.end(t, w, owner, userID)
				w.exhaust(t, addr)
				if !tc.ends {
					owner.signedIn(t, addr, "still known")
					return
				}
				// The counter is spent, so an attempt counted as a stranger's
				// is 429 whatever the password; a known browser would reach
				// the password check and answer 401 or 200 instead.
				if got := owner.signIn(t, addr, kbNextPassword); got.status != http.StatusTooManyRequests {
					t.Fatalf("after %s: %d %s, want 429 (no longer known)", tc.name, got.status, got.body)
				}
			})
		}
	})
}

// Several accounts on one browser: each good sign-in adds its account, both
// stay known, and the sixth account pushes out the oldest
// (MaxKnownBrowserAccounts). A browser known for one account is a stranger
// to another.
func TestKnownBrowser_SeveralAccountsOnOneBrowser(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newKBWorld(t, e, auth.WithSecret(kbSecret))
		addrs := make([]string, auth.MaxKnownBrowserAccounts+1)
		for i := range addrs {
			addrs[i] = fmt.Sprintf("person%d@example.com", i)
			w.user(t, addrs[i])
		}
		other := "other@example.com"
		w.user(t, other)
		shared := w.browser()
		for _, a := range addrs {
			shared.signedIn(t, a, "adding an account")
		}
		for _, a := range append(addrs, other) {
			w.exhaust(t, a)
		}
		shared.lockedOut(t, addrs[0], "the oldest account, pushed out")
		for _, a := range addrs[1:] {
			shared.signedIn(t, a, "a remembered account")
		}
		shared.lockedOut(t, other, "an account this browser never signed in to")
	})
}

// A cookie the server did not write is a stranger's: changed bytes, a
// truncated value, garbage, a known-browser value moved into another
// cookie's name, and the right value of another app (another secret).
func TestKnownBrowser_ForgedCookies(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newKBWorld(t, e, auth.WithSecret(kbSecret))
		w.user(t, alice)
		owner := w.browser()
		owner.signedIn(t, alice, "first sign-in")
		good := owner.cookie()
		otherApp := newKBWorld(t, e, auth.WithSecret(kbNextSecret))
		otherApp.user(t, "someone@example.com")
		elsewhere := otherApp.browser()
		elsewhere.signedIn(t, "someone@example.com", "sign-in on the other app")
		flipped := []byte(good)
		flipped[3] ^= 0x01
		w.exhaust(t, alice)
		for name, value := range map[string]string{
			"one byte changed": string(flipped),
			"truncated":        good[:len(good)-4],
			"garbage":          "AAAA.9999999999.AAAA",
			"no signature":     strings.SplitN(good, ".", 2)[0],
			"other app's":      elsewhere.cookie(),
		} {
			b := w.browser()
			b.setCookie(value)
			b.lockedOut(t, alice, name)
		}
		owner.signedIn(t, alice, "the real cookie still works")
	})
}

// Key rotation: a cookie signed under the old secret is still known when the
// app runs with the new secret first and the old one second, and stops being
// known once the old secret is dropped.
func TestKnownBrowser_KeyRotation(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		before := newKBWorld(t, e, auth.WithSecret(kbSecret))
		before.user(t, alice)
		owner := before.browser()
		owner.signedIn(t, alice, "sign-in before the rotation")
		value := owner.cookie()

		for _, tc := range []struct {
			name    string
			secrets [][]byte
			known   bool
		}{
			{"new and old", [][]byte{kbNextSecret, kbSecret}, true},
			{"new only", [][]byte{kbNextSecret}, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				// A second Auth on the same database, with a rate store of
				// its own.
				w := &kbWorld{e: e, pw: e.passwordPlugin(), ban: before.ban, ips: before.ips}
				w.a = e.newAuth(t, []auth.Option{auth.WithSecret(tc.secrets[0], tc.secrets[1:]...)}, e.emailPlugin(), w.pw, w.ban)
				w.serve(t)
				w.exhaust(t, alice)
				b := w.browser()
				b.setCookie(value)
				if tc.known {
					b.signedIn(t, alice, "known under the old key")
					return
				}
				b.lockedOut(t, alice, "the old key dropped")
			})
		}
	})
}

// The cookie: __Host- name, HttpOnly, Secure, SameSite=Lax, Path=/, no
// Domain, expiring with the lifetime; its value holds neither the address
// nor the user id. Without WithSecret no cookie is written and the owner is
// limited as before, which is the upgrade path for an app with no secret.
func TestKnownBrowser_CookieAndNoSecret(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newKBWorld(t, e, auth.WithSecret(kbSecret))
		userID := w.user(t, alice)
		req, _ := http.NewRequest(http.MethodPost, w.srv.URL+"/auth/password/sign-in", strings.NewReader(fmt.Sprintf(`{"identifier":%q,"password":%q}`, alice, secret)))
		req.Header.Set("Content-Type", "application/json")
		res, err := (&http.Client{Transport: kbTransport{ips: w.ips}}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = readAll(t, res)
		var got *http.Cookie
		for _, c := range res.Cookies() {
			if c.Name == kbCookie {
				got = c
			}
		}
		if got == nil {
			t.Fatalf("no %s in %v", kbCookie, res.Header.Values("Set-Cookie"))
		}
		if !got.HttpOnly || !got.Secure || got.SameSite != http.SameSiteLaxMode || got.Path != "/" || got.Domain != "" {
			t.Fatalf("attributes: %+v", got)
		}
		want := e.clock.Now().Add(auth.DefaultKnownBrowserLifetime)
		if d := got.Expires.Sub(want); d < -time.Second || d > time.Second {
			t.Fatalf("expires %v, want about %v", got.Expires, want)
		}
		enc, _, _ := strings.Cut(got.Value, ".")
		raw, err := base64.RawURLEncoding.DecodeString(enc)
		if err != nil {
			t.Fatal(err)
		}
		for _, leak := range []string{alice, "alice", userID} {
			if strings.Contains(string(raw), leak) || strings.Contains(got.Value, leak) {
				t.Fatalf("the cookie holds %q", leak)
			}
		}

		plain := newKBWorld(t, e)
		plain.user(t, bob)
		owner := plain.browser()
		owner.signedIn(t, bob, "sign-in without a secret")
		if owner.cookie() != "" {
			t.Fatal("a known-browser cookie without WithSecret")
		}
		plain.exhaust(t, bob)
		owner.lockedOut(t, bob, "no secret: the behaviour before")
	})
}

// An answer says nothing about the browser or the account: a wrong password
// from a known browser, from a stranger, and for an address with no account
// all answer the same status, body and headers, and none sets a cookie.
func TestKnownBrowser_AnswersRevealNothing(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newKBWorld(t, e, auth.WithSecret(kbSecret))
		w.user(t, alice)
		owner := w.browser()
		owner.signedIn(t, alice, "first sign-in")
		answers := map[string]kbAnswer{
			"known browser":  owner.signIn(t, alice, "wrong guess"),
			"stranger":       w.browser().signIn(t, alice, "wrong guess"),
			"no account":     owner.signIn(t, "nobody@example.com", "wrong guess"),
			"no account new": w.browser().signIn(t, "nobody@example.com", "wrong guess"),
		}
		ref := answers["stranger"]
		for name, got := range answers {
			if got.status != ref.status || got.body != ref.body {
				t.Fatalf("%s: %d %s, stranger: %d %s", name, got.status, got.body, ref.status, ref.body)
			}
			if c := got.header.Values("Set-Cookie"); len(c) != 0 {
				t.Fatalf("%s set cookies: %v", name, c)
			}
			for k := range got.header {
				if k != "Date" && got.header.Get(k) != ref.header.Get(k) {
					t.Fatalf("%s: header %s = %q, stranger: %q", name, k, got.header.Get(k), ref.header.Get(k))
				}
			}
			if len(got.header) != len(ref.header) {
				t.Fatalf("%s: headers %v, stranger: %v", name, got.header, ref.header)
			}
		}
	})
}

// Each entry keeps its own lifetime: a sign-in to another account renews the
// cookie, but an account's entry still ends the lifetime after its own last
// sign-in, and a sign-in renews only the entry of the account it was for.
func TestKnownBrowser_EntryLifetimeInARenewedCookie(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newKBWorld(t, e, auth.WithSecret(kbSecret))
		w.user(t, alice)
		w.user(t, bob)
		b := w.browser()
		b.signedIn(t, alice, "alice's sign-in")
		e.clock.Advance(auth.DefaultKnownBrowserLifetime - 24*time.Hour)
		b.signedIn(t, bob, "bob's sign-in renews the cookie")
		e.clock.Advance(48 * time.Hour)
		w.exhaust(t, alice)
		w.exhaust(t, bob)
		b.lockedOut(t, alice, "alice's entry is past its lifetime")
		b.signedIn(t, bob, "bob's entry is not")
	})
}

// kbProbe is a third-party sign-in plugin on the core mechanism alone: a
// code instead of a password, its own fingerprint per user, and a lookup
// that counts how often it runs.
type kbProbe struct {
	op          *auth.Op[kbProbeIn, auth.Done]
	a           *auth.Auth
	fingerprint map[string]string
	lookups     atomic.Int64
}

// kbProbeIn names the account by an identifier, like a sign-in form.
type kbProbeIn struct {
	Identifier string `json:"identifier"`
	Code       string `json:"code"`
}

func (in kbProbeIn) RateIdentifier() string { return in.Identifier }
func (in kbProbeIn) RateIdentifierOf() (auth.IdentifierKindName, string) {
	return "", in.Identifier
}

// kbProbeCode is the one code kbProbe accepts.
const kbProbeCode = "open sesame"

func newKBProbe() *kbProbe {
	p := &kbProbe{fingerprint: map[string]string{}}
	p.op = auth.Define(auth.OpInfo{ID: "kbprobe.sign-in", Kind: auth.Mutation, Require: auth.Public, Path: "/sign-in", SignIn: true},
		func(ctx context.Context, c *auth.Call, in kbProbeIn) (auth.Done, error) {
			idn, _, err := c.Auth.FindSignInIdentity(ctx, in.Identifier)
			if err != nil || in.Code != kbProbeCode {
				return auth.Done{}, password.ErrInvalidCredentials
			}
			return auth.Done{OK: true}, c.RememberBrowser(idn.UserID, p.fingerprint[idn.UserID])
		})
	return p
}

func (*kbProbe) Name() string                   { return "kbprobe" }
func (p *kbProbe) Init(a *auth.Auth) error      { p.a = a; return nil }
func (p *kbProbe) Operations() []auth.Operation { return []auth.Operation{p.op} }
func (p *kbProbe) RateLimits() []auth.RateRule {
	return auth.KnownBrowserRateRules("kbprobe.sign-in", 3, time.Hour, p.lookup)
}

func (p *kbProbe) lookup(ctx context.Context, c *auth.Call) (string, string, error) {
	p.lookups.Add(1)
	in := c.Input.(kbProbeIn)
	idn, _, err := c.Auth.FindSignInIdentity(ctx, in.Identifier)
	if err != nil {
		return "", "", nil
	}
	return idn.UserID, p.fingerprint[idn.UserID], nil
}

// The mechanism serves any plugin (KnownBrowserRateRules, RememberBrowser),
// and the database is read only for an account the browser already signed
// in to: a stranger, a forged cookie and a known browser trying another
// account cost no lookup; a known browser's attempt costs exactly one,
// shared by the two rules. A changed fingerprint ends the known browser.
func TestKnownBrowser_AnyPluginAndNoLookupForStrangers(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		probe := newKBProbe()
		w := &kbWorld{e: e, pw: e.passwordPlugin(), ban: &banPlugin{}, ips: &atomic.Int64{}}
		w.a = e.newAuth(t, []auth.Option{auth.WithSecret(kbSecret)}, e.emailPlugin(), w.pw, w.ban, probe)
		w.serve(t)
		aliceID := w.user(t, alice)
		w.user(t, bob)
		probe.fingerprint[aliceID] = "credential one"
		try := func(b *kbBrowser, addr, code string) int {
			return b.post(t, "/auth/kbprobe/sign-in", fmt.Sprintf(`{"identifier":%q,"code":%q}`, addr, code)).status
		}
		owner := w.browser()
		if got := try(owner, alice, kbProbeCode); got != http.StatusOK {
			t.Fatalf("first sign-in: %d", got)
		}
		if owner.cookie() == "" {
			t.Fatal("no cookie from a third-party plugin's RememberBrowser")
		}
		probe.lookups.Store(0)
		forged := w.browser()
		forged.setCookie(owner.cookie()[1:])
		for range 3 {
			try(w.browser(), alice, "wrong")
			try(forged, alice, "wrong")
			try(owner, bob, "wrong")
		}
		if n := probe.lookups.Load(); n != 0 {
			t.Fatalf("%d lookups for strangers, a forged cookie and another account; want 0", n)
		}
		if got := try(w.browser(), alice, kbProbeCode); got != http.StatusTooManyRequests {
			t.Fatalf("strangers after their budget: %d, want 429", got)
		}
		if got := try(owner, alice, kbProbeCode); got != http.StatusOK {
			t.Fatalf("the known browser: %d, want 200", got)
		}
		if n := probe.lookups.Load(); n != 1 {
			t.Fatalf("%d lookups for one known attempt, want 1", n)
		}
		probe.fingerprint[aliceID] = "credential two"
		if got := try(owner, alice, kbProbeCode); got != http.StatusTooManyRequests {
			t.Fatalf("after the fingerprint changed: %d, want 429 (a stranger now)", got)
		}
	})
}

// A client in bearer or refresh mode gets no cookie at all, the known-browser
// one included: such a client keeps the strangers' counter.
func TestKnownBrowser_BearerModeGetsNoCookie(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newKBWorld(t, e, auth.WithSecret(kbSecret))
		w.user(t, alice)
		req, _ := http.NewRequest(http.MethodPost, w.srv.URL+"/auth/password/sign-in", strings.NewReader(fmt.Sprintf(`{"identifier":%q,"password":%q}`, alice, secret)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(authhttp.TokenModeHeader, authhttp.TokenModeBearer)
		res, err := (&http.Client{Transport: kbTransport{ips: w.ips}}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body := readAll(t, res)
		if res.StatusCode != http.StatusOK || res.Header.Get(authhttp.SetTokenHeader) == "" {
			t.Fatalf("bearer sign-in: %d %s", res.StatusCode, body)
		}
		if c := res.Cookies(); len(c) != 0 {
			t.Fatalf("bearer mode set cookies: %v", c)
		}
	})
}
