package main

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/oauth"
)

const (
	aliceEmail   = "alice@example.com"
	bobEmail     = "bob@example.com"
	malloryEmail = "mallory@example.com"
)

// testApp is the example on a fresh SQLite file, served over TLS.
type testApp struct {
	a   *auth.Auth
	au  *audit.Plugin
	srv *httptest.Server
}

// newTestApp builds the app the way main does and adds Alice, an operator,
// and Bob.
func newTestApp(t *testing.T) *testApp {
	t.Helper()
	db, err := sql.Open("sqlite", sqliteDSN(filepath.Join(t.TempDir(), dbFile)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	au := newAudit()
	a, err := newAuth(db, au, devProvider{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	ctx := context.Background()
	if _, err := a.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for address, name := range map[string]string{aliceEmail: "Alice", bobEmail: "Bob"} {
		if _, err := addPerson(ctx, a, address, name); err != nil {
			t.Fatal(err)
		}
	}
	// TLS, because the session cookie is Secure and a cookie jar keeps such a
	// cookie only for an https URL.
	srv := httptest.NewTLSServer(newHandler(a, au))
	t.Cleanup(srv.Close)
	return &testApp{a: a, au: au, srv: srv}
}

// browser is a client with a cookie jar that sends the app's Origin and
// does not follow redirects, so each hop is checked.
type browser struct {
	app    *testApp
	client *http.Client
}

// browser opens a new browser on the app.
func (app *testApp) browser(t *testing.T) *browser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	// A client of its own (the server's is shared), on the server's transport,
	// which trusts its certificate.
	client := &http.Client{
		Transport:     app.srv.Client().Transport,
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &browser{app: app, client: client}
}

// do sends one request to a path of the app and returns the answer, its
// body already closed.
func (b *browser) do(t *testing.T, method, path string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, b.app.srv.URL+path, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", baseURL)
	req.Header.Set("Content-Type", "application/json")
	res, err := b.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	return res
}

// onApp keeps the path and query of a URL that names baseURL, where main
// would listen; the test server is elsewhere.
func onApp(t *testing.T, u string) string {
	t.Helper()
	parsed, err := url.Parse(u)
	if err != nil || !strings.HasPrefix(u, baseURL+"/") {
		t.Fatalf("%s is not on the app (%v)", u, err)
	}
	return parsed.RequestURI()
}

// signIn runs start, the stand-in provider's page for who, and the
// callback, and returns the callback's status.
func (b *browser) signIn(t *testing.T, who string) int {
	t.Helper()
	start := b.do(t, http.MethodGet, authPrefix+"/"+oauth.PluginName+"/"+providerName+"/start?returnTo=/me")
	if start.StatusCode != http.StatusFound {
		t.Fatalf("start = %d", start.StatusCode)
	}
	page := b.do(t, http.MethodGet, onApp(t, start.Header.Get("Location"))+"&"+url.Values{paramWho: {who}}.Encode())
	if page.StatusCode != http.StatusFound {
		t.Fatalf("stand-in provider = %d", page.StatusCode)
	}
	return b.do(t, http.MethodGet, onApp(t, page.Header.Get("Location"))).StatusCode
}

// everyPage walks the access log from the newest event with accessLog,
// failing on a page longer than pageSize.
func (app *testApp) everyPage(t *testing.T) []audit.Event {
	t.Helper()
	var all []audit.Event
	var at cursor
	for range 20 {
		events, next, err := accessLog(context.Background(), app.au, at)
		if err != nil {
			t.Fatal(err)
		}
		if len(events) == 0 {
			return all
		}
		if len(events) > pageSize {
			t.Fatalf("a page of %d events, want at most %d", len(events), pageSize)
		}
		all, at = append(all, events...), next
	}
	t.Fatal("the access log never ended")
	return nil
}

// TestAccessLog_NamesWhoWasTurnedAwayAndWhoWasDeleted: Alice and Bob were
// added by the administrator and sign in; Mallory was not and is refused at
// the callback, which the log records with her address and the reason. Bob
// deletes his account, and the row of that deletion still names his address
// although no user or identity is left to look it up from.
func TestAccessLog_NamesWhoWasTurnedAwayAndWhoWasDeleted(t *testing.T) {
	app := newTestApp(t)
	alice, bob, mallory := app.browser(t), app.browser(t), app.browser(t)
	if got := alice.signIn(t, aliceEmail); got != http.StatusFound {
		t.Fatalf("alice's callback = %d", got)
	}
	if got := mallory.signIn(t, malloryEmail); got != http.StatusForbidden {
		t.Fatalf("mallory's callback = %d, want 403", got)
	}
	if got := bob.signIn(t, bobEmail); got != http.StatusFound {
		t.Fatalf("bob's callback = %d", got)
	}
	if got := bob.do(t, http.MethodPost, authPrefix+"/account/delete").StatusCode; got != http.StatusOK {
		t.Fatalf("bob deleting his account = %d", got)
	}
	if _, _, err := app.a.FindSignInIdentity(context.Background(), bobEmail); err == nil {
		t.Fatal("bob's address still names an account")
	}

	events := app.everyPage(t)
	want := []struct {
		typ        audit.EventType
		ok         bool
		code       string
		identifier string
	}{
		{audit.TypeUserDeleted, true, "", bobEmail},
		{audit.TypeUserSignedIn, true, "", bobEmail},
		{audit.TypeUserSignedIn, false, oauth.ErrSignUpDisabled.Code, malloryEmail},
		{audit.TypeUserSignedIn, true, "", aliceEmail},
	}
	if len(events) != len(want) {
		t.Fatalf("the access log holds %d events, want %d: %+v", len(events), len(want), events)
	}
	for i, w := range want {
		e := events[i]
		if e.Type != w.typ || e.OK != w.ok || e.Code != w.code || e.Identifier != w.identifier {
			t.Fatalf("event %d = %s ok=%v code=%q identifier=%q, want %+v", i, e.Type, e.OK, e.Code, e.Identifier, w)
		}
	}
}

// TestAccessLog_APageIsNotShiftedByNewEvents: an operator holds the first
// page while another sign-in is recorded; the next page, read from the
// position the first ended on, continues exactly where it stopped. Paging by
// number would show the first page's last event again.
func TestAccessLog_APageIsNotShiftedByNewEvents(t *testing.T) {
	app := newTestApp(t)
	for range 3 {
		if got := app.browser(t).signIn(t, aliceEmail); got != http.StatusFound {
			t.Fatalf("alice's callback = %d", got)
		}
		time.Sleep(2 * time.Millisecond) // three distinct instants, so the order is the order of sign-in
	}
	ctx := context.Background()
	first, next, err := accessLog(ctx, app.au, cursor{})
	if err != nil || len(first) != pageSize {
		t.Fatalf("first page = %d events, %v", len(first), err)
	}
	if got := app.browser(t).signIn(t, malloryEmail); got != http.StatusForbidden {
		t.Fatalf("mallory's callback = %d", got)
	}
	second, _, err := accessLog(ctx, app.au, next)
	if err != nil || len(second) != 1 {
		t.Fatalf("second page = %d events, %v", len(second), err)
	}
	for _, e := range first {
		if e.ID == second[0].ID {
			t.Fatal("the second page repeats an event of the first")
		}
	}
	byNumber, err := app.au.Events(ctx, audit.Query{Types: accessLogTypes, Page: 2, Limit: pageSize})
	if err != nil || len(byNumber.Events) == 0 || byNumber.Events[0].ID != first[pageSize-1].ID {
		t.Fatalf("paging by number was expected to repeat %s: %+v %v", first[pageSize-1].ID, byNumber.Events, err)
	}
}

// TestAccessLog_OnlyAnOperatorReadsIt: Alice is on the operators list, Bob
// is not, and a signed-out caller is refused before the rule is asked.
func TestAccessLog_OnlyAnOperatorReadsIt(t *testing.T) {
	app := newTestApp(t)
	alice, bob := app.browser(t), app.browser(t)
	alice.signIn(t, aliceEmail)
	bob.signIn(t, bobEmail)
	if got := alice.do(t, http.MethodGet, accessLogPath).StatusCode; got != http.StatusOK {
		t.Fatalf("alice reading the log = %d", got)
	}
	if got := bob.do(t, http.MethodGet, accessLogPath).StatusCode; got != http.StatusForbidden {
		t.Fatalf("bob reading the log = %d", got)
	}
	if got := app.browser(t).do(t, http.MethodGet, accessLogPath).StatusCode; got != http.StatusUnauthorized {
		t.Fatalf("signed out = %d", got)
	}
	if got := alice.do(t, http.MethodGet, accessLogPath+"?"+paramBefore+"=yesterday").StatusCode; got != http.StatusBadRequest {
		t.Fatalf("a bad position = %d", got)
	}
}
