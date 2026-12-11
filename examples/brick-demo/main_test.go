package main

import (
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/password"
)

// browser is a cookie-keeping client that does not follow redirects, posting
// forms the way a browser without JavaScript does.
type browser struct {
	t    *testing.T
	base string
	c    *http.Client
}

var (
	formRe   = regexp.MustCompile(`(?s)<form[^>]*brick:submit="([a-z_]+)"[^>]*>(.*?)</form>`)
	hiddenRe = regexp.MustCompile(`<input type="hidden" name="([a-z:]+)" value="([^"]*)">`)
	linkRe   = regexp.MustCompile(`https?://[^\s"<]+token=[^\s"<]+`)
)

func (b *browser) do(method, path string, form url.Values) (int, string, string) {
	b.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, b.base+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", b.base)
	}
	res, err := b.c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header.Get("Location"), string(out)
}

// submit opens path and posts its action form with fields; it returns the
// status and the redirect target.
func (b *browser) submit(path, action string, fields map[string]string) (int, string) {
	b.t.Helper()
	_, _, page := b.do(http.MethodGet, path, nil)
	for _, m := range formRe.FindAllStringSubmatch(page, -1) {
		if m[1] != action {
			continue
		}
		v := url.Values{}
		for _, h := range hiddenRe.FindAllStringSubmatch(m[2], -1) {
			v.Set(h[1], html.UnescapeString(h[2]))
		}
		for k, x := range fields {
			v.Set(k, x)
		}
		status, loc, _ := b.do(http.MethodPost, path, v)
		return status, loc
	}
	b.t.Fatalf("%s has no %q form:\n%s", path, action, page)
	return 0, ""
}

// lastLink returns the newest mailed link, made relative to the server.
func (b *browser) lastLink() string {
	b.t.Helper()
	_, _, page := b.do(http.MethodGet, "/outbox", nil)
	m := linkRe.FindString(html.UnescapeString(page))
	if m == "" {
		b.t.Fatalf("no link in the outbox:\n%s", page)
	}
	u, _ := url.Parse(m)
	return u.RequestURI()
}

// The demo end to end, without JavaScript: sign up, sign out, forget the
// password, follow the mailed link, set a new one, sign in with it, sign in
// by magic link, see the account page, create an organization, invite
// someone and create an API key.
func TestDemo(t *testing.T) {
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	defer srv.Close()
	// A guarded pool, as every example test opens (authtest.OpenGuardedDB):
	// a second connection taken inside the library's transaction fails.
	db := authtest.OpenGuardedDB(t, "sqlite", "file:"+filepath.Join(t.TempDir(), "demo.db"))
	box := &outbox{}
	a, err := newAuth(db, srv.URL, box, []password.Option{password.Argon2(password.Argon2Params{Memory: 64, Time: 1, Threads: 1})}, nil, auth.WithSecret([]byte(demoSecret())))
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if _, err := a.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	h, err := newHandler(a, box, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = h
	jar, _ := cookiejar.New(nil)
	c := srv.Client()
	c.Jar = jar
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	b := &browser{t: t, base: srv.URL, c: c}

	step := func(what string, status int, loc, want string) {
		t.Helper()
		if status != http.StatusSeeOther || !strings.HasPrefix(loc, want) {
			t.Fatalf("%s: %d to %q, want 303 to %q", what, status, loc, want)
		}
	}
	const first, second = "Gravel-Lantern-Orbit-58", "Copper-Meadow-Signal-71"
	status, loc := b.submit("/sign-up", "create", map[string]string{"name": "Alice Doe", "identifier": "alice@example.com", "password": first})
	if status != http.StatusSeeOther {
		t.Fatalf("sign-up: %d", status)
	}
	step("signed up", status, loc, "/account")
	// The address is verified through the mailed link (a reset link goes
	// only to a verified address).
	status, loc = b.submit(b.lastLink(), "submit", nil)
	step("verify", status, loc, "/account?notice=verified")
	if _, _, page := b.do(http.MethodGet, "/account", nil); !strings.Contains(page, "Alice Doe") {
		t.Fatalf("account page:\n%s", page)
	}
	status, loc = b.submit("/account", "everywhere", nil)
	step("sign out", status, loc, "/sign-in")

	status, loc = b.submit("/forgot-password", "submit", map[string]string{"identifier": "alice@example.com"})
	step("forgot", status, loc, "/sign-in?notice=check")
	status, loc = b.submit(b.lastLink(), "submit", map[string]string{"password": second})
	step("reset", status, loc, "/sign-in?notice=reset")
	status, loc = b.submit("/sign-in", "login", map[string]string{"identifier": "alice@example.com", "password": second})
	step("sign in with the new password", status, loc, "/account")
	status, loc = b.submit("/account", "everywhere", nil)
	step("sign out again", status, loc, "/sign-in")

	status, loc = b.submit("/magic-link-send", "submit", map[string]string{"identifier": "alice@example.com"})
	step("magic link", status, loc, "/sign-in?notice=check")
	status, loc = b.submit(b.lastLink(), "submit", nil)
	step("magic link callback", status, loc, "/account")

	// An organization: create it, invite bob (the mail links to
	// /invitations), and an API key whose secret shows once.
	status, loc = b.submit("/create-organization", "create", map[string]string{"name": "Acme Labs", "slug": "acme-labs"})
	step("create an organization", status, loc, "/organization")
	if _, _, page := b.do(http.MethodGet, "/organization", nil); !strings.Contains(page, "Acme Labs") || !strings.Contains(page, `data-slot="member"`) {
		t.Fatalf("organization page:\n%s", page)
	}
	status, loc = b.submit("/organization", "invite", map[string]string{"email": "bob@example.com", "role": "member"})
	step("invite", status, loc, "/organization")
	if _, _, page := b.do(http.MethodGet, "/outbox", nil); !strings.Contains(page, "bob@example.com") || !strings.Contains(page, b.base+"/invitations") {
		t.Fatalf("no invitation mail to bob linking to /invitations:\n%s", page)
	}
	// The secret is on the page that answers the post (200, not a
	// redirect) and on no later load.
	status, _ = b.submit("/account", "create", map[string]string{"name": "Deploy script"})
	if status != http.StatusOK {
		t.Fatalf("API key: %d, want the page with the secret", status)
	}
	if _, _, page := b.do(http.MethodGet, "/account", nil); !strings.Contains(page, "Deploy script") || strings.Contains(page, "ubk_") && strings.Contains(page, "ab-new-key") {
		t.Fatalf("API key list:\n%s", page)
	}
}
