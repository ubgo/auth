package main

import (
	"encoding/json"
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
	srv  *httptest.Server
}

var (
	formRe   = regexp.MustCompile(`(?s)<form[^>]*brick:submit(?:\.[a-z]+)*="([a-z_]+)"[^>]*>(.*?)</form>`)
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
	status, loc, _ := b.post(path, action, fields)
	return status, loc
}

// post is submit that also returns the page that answered.
func (b *browser) post(path, action string, fields map[string]string) (int, string, string) {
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
		return b.do(http.MethodPost, path, v)
	}
	b.t.Fatalf("%s has no %q form:\n%s", path, action, page)
	return 0, "", ""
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

// demo starts the demo on a test server with a guarded pool and returns
// a browser on it and the outbox.
func demo(t *testing.T) (*browser, *outbox, *auth.Auth) {
	t.Helper()
	srv := httptest.NewUnstartedServer(nil)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	// A guarded pool, as every example test opens (authtest.OpenGuardedDB):
	// a second connection taken inside the library's transaction fails.
	db := authtest.OpenGuardedDB(t, "sqlite", "file:"+filepath.Join(t.TempDir(), "demo.db"))
	box := &outbox{}
	a, err := newAuth(db, srv.URL, box, []password.Option{password.Argon2(password.Argon2Params{Memory: 64, Time: 1, Threads: 1})}, nil, auth.WithSecret([]byte(demoSecret())))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	box.settle = a.WaitDeliveries
	if _, err := a.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	h, err := newHandler(a, box, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = h
	return newBrowser(t, srv), box, a
}

// newBrowser is a browser of its own (its own cookies) on srv.
func newBrowser(t *testing.T, srv *httptest.Server) *browser {
	jar, _ := cookiejar.New(nil)
	c := *srv.Client() // a copy: srv.Client() is one shared client
	c.Jar = jar
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &browser{t: t, base: srv.URL, c: &c, srv: srv}
}

// step checks a no-JavaScript post was answered with a 303 to want.
func step(t *testing.T, what string, status int, loc, want string) {
	t.Helper()
	if status != http.StatusSeeOther || !strings.HasPrefix(loc, want) {
		t.Fatalf("%s: %d to %q, want 303 to %q", what, status, loc, want)
	}
}

// The demo end to end, without JavaScript: sign up, sign out, forget the
// password, follow the mailed link, set a new one, sign in with it, sign in
// by magic link, see the account page, create an organization, invite
// someone and create an API key.
func TestDemo(t *testing.T) {
	b, _, _ := demo(t)
	step := func(what string, status int, loc, want string) { t.Helper(); step(t, what, status, loc, want) }
	const first, second = "Gravel-Lantern-Orbit-58", "Copper-Meadow-Signal-71"
	status, loc := b.submit("/sign-up", "create", map[string]string{"name": "Alice Doe", "identifier": "alice@example.com", "password": first, "terms": termsVersion})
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
	if _, _, page := b.do(http.MethodGet, "/organization", nil); !strings.Contains(page, "Acme Labs") || !strings.Contains(page, ` data-member="`) {
		t.Fatalf("organization page:\n%s", page)
	}
	status, loc = b.submit("/organization", "invite", map[string]string{"draft": "bob@example.com", "role": "member"})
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

// mailedCode is the newest code sent to to (a mail or a text message),
// read outside any link.
func mailedCode(t *testing.T, box *outbox, to string) string {
	t.Helper()
	mails := box.list()
	for i := len(mails) - 1; i >= 0; i-- {
		if m := mails[i]; m.To == to {
			if c := codeRe.FindString(urlRe.ReplaceAllString(m.Text, " ")); c != "" {
				return c
			}
		}
	}
	t.Fatalf("no code sent to %s", to)
	return ""
}

var (
	codeRe  = regexp.MustCompile(`\b\d{6}\b`)
	urlRe   = regexp.MustCompile(`https?://\S+`)
	userRe  = regexp.MustCompile(`href="(/admin/user\?id=[^"]+)"`)
	matchRe = regexp.MustCompile(`data-slot="email-challenge-match">(\d+)<`)
)

// The batch 4 pages end to end, without JavaScript: the admin (the
// verified holder of ADMIN_EMAIL) finds bob in /admin/users and bans
// him, and bob can no longer sign in; activity lists alice's sign-ins;
// on /identity she sets a username and adds a phone number with the
// texted code, then signs in by a code to that number; she signs in by
// an email challenge approved from another browser; and she approves a
// device's code on /device.
func TestDemo_AdminIdentityDevices(t *testing.T) {
	b, box, _ := demo(t)
	const pass = "Gravel-Lantern-Orbit-58"
	signUp := func(br *browser, name, addr string) {
		t.Helper()
		status, loc := br.submit("/sign-up", "create", map[string]string{"name": name, "identifier": addr, "password": pass, "terms": termsVersion})
		step(t, "sign-up "+addr, status, loc, "/account")
		status, loc = br.submit(br.lastLink(), "submit", nil)
		step(t, "verify "+addr, status, loc, "/account?notice=verified")
	}
	bob := newBrowser(t, b.srv)
	signUp(bob, "Bob Stone", "bob@example.com")
	signUp(b, "Alice Doe", adminEmail)

	_, _, users := b.do(http.MethodGet, "/admin/users", nil)
	detail := ""
	for _, row := range strings.Split(users, `data-slot="admin-user-row"`)[1:] {
		if m := userRe.FindStringSubmatch(row); m != nil && strings.Contains(row, "Bob Stone") {
			detail = html.UnescapeString(m[1])
		}
	}
	if detail == "" {
		t.Fatalf("bob is not in /admin/users:\n%s", users)
	}
	status, _ := b.submit(detail, "ban", map[string]string{"reason": "spam", "hours": "0"})
	if status != http.StatusOK && status != http.StatusSeeOther {
		t.Fatalf("ban: %d", status)
	}
	// The ban ended bob's sessions, and he cannot sign in again.
	if _, _, page := bob.do(http.MethodGet, "/account", nil); strings.Contains(page, `brick:submit="everywhere"`) {
		t.Fatal("bob is still signed in after the ban")
	}
	if status, _ := bob.submit("/sign-in", "login", map[string]string{"identifier": "bob@example.com", "password": pass}); status == http.StatusSeeOther {
		t.Fatal("a banned user signed in")
	}
	if _, _, page := b.do(http.MethodGet, "/activity", nil); !strings.Contains(page, `data-slot="audit-event"`) {
		t.Fatalf("no events on /activity:\n%s", page)
	}

	status, _ = b.submit("/identity", "save", map[string]string{"username": "alice_doe"})
	if status != http.StatusOK && status != http.StatusSeeOther {
		t.Fatalf("username: %d", status)
	}
	const number = "+15550142001"
	if status, _ = b.submit("/identity", "add_number", map[string]string{"phone": number}); status != http.StatusOK && status != http.StatusSeeOther {
		t.Fatalf("add a number: %d", status)
	}
	if status, _ = b.submit("/identity", "verify", map[string]string{"phone": number, "code": mailedCode(t, box, number)}); status != http.StatusOK && status != http.StatusSeeOther {
		t.Fatalf("verify the number: %d", status)
	}
	if _, _, page := b.do(http.MethodGet, "/identity", nil); !strings.Contains(page, "alice_doe") || !strings.Contains(page, strings.ReplaceAll(number, "+", "&#43;")) {
		t.Fatalf("identity page:\n%s", page)
	}
	status, loc := b.submit("/account", "everywhere", nil)
	step(t, "sign out", status, loc, "/sign-in")
	status, _, sent := b.post("/phone-sign-in", "send", map[string]string{"phone": number})
	if status != http.StatusOK {
		t.Fatalf("send a code: %d", status)
	}
	status, loc = b.postOn("/phone-sign-in", sent, "verify", map[string]string{"code": mailedCode(t, box, number)})
	step(t, "phone sign-in", status, loc, "/account")
	status, loc = b.submit("/account", "everywhere", nil)
	step(t, "sign out again", status, loc, "/sign-in")

	// An email challenge, approved from another browser with the number
	// the asking page shows; the asking browser then goes on.
	status, _, asked := b.post("/email-sign-in", "start", map[string]string{"identifier": adminEmail})
	n := matchRe.FindStringSubmatch(asked)
	if status != http.StatusOK || n == nil {
		t.Fatalf("start a challenge: %d\n%s", status, asked)
	}
	link := b.lastLink()
	other := newBrowser(t, b.srv)
	if _, _, seen := other.do(http.MethodGet, link, nil); !strings.Contains(seen, `data-slot="email-challenge-context"`) {
		t.Fatalf("the link shows no context:\n%s", seen)
	}
	if status, _, approved := other.post(link, "approve", map[string]string{"match": n[1]}); !strings.Contains(approved, `data-slot="email-challenge-approved"`) {
		t.Fatalf("approve: %d\n%s", status, approved)
	}
	status, loc = b.postOn("/email-sign-in", asked, "finish", nil)
	step(t, "continue after approval", status, loc, "/account")

	// A device asks for a code; alice approves it on /device.
	_, _, issued := b.form(http.MethodPost, "/auth/device/code", url.Values{"client_id": {"acme-tv"}})
	var code struct {
		UserCode string `json:"user_code"`
	}
	if err := json.Unmarshal([]byte(issued), &code); err != nil || code.UserCode == "" {
		t.Fatalf("device code: %v %s", err, issued)
	}
	at := "/device?user_code=" + url.QueryEscape(code.UserCode)
	if _, _, page := b.do(http.MethodGet, at, nil); !strings.Contains(page, "acme-tv") {
		t.Fatalf("the device's request is not shown:\n%s", page)
	}
	status, _, decided := b.post(at, "decide", map[string]string{"decision": "approved"})
	if status != http.StatusOK || !strings.Contains(decided, `data-slot="device-decided"`) {
		t.Fatalf("approve the device: %d\n%s", status, decided)
	}
}

// postOn posts the action form of a page already in hand (its instance
// fields), for a step whose form only that response shows.
func (b *browser) postOn(path, page, action string, fields map[string]string) (int, string) {
	b.t.Helper()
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
	b.t.Fatalf("no %q form in:\n%s", action, page)
	return 0, ""
}

// form posts plain form fields to path, as a device client does.
func (b *browser) form(method, path string, v url.Values) (int, string, string) {
	b.t.Helper()
	return b.do(method, path, v)
}
