package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/admin"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/magiclink"
)

const (
	alice = "alice@example.com"
	bob   = "bob@example.com"
)

// TestAdminOwnAPI_ListedAddressAndGoOnly walks the flow with
// ADMIN_EMAILS=" Alice@Example.com ,": Alice's first sign-in is already an
// admin's, with no grant step, and the app's own admin API answers her; Bob
// is refused by the same handlers, which carry no check of their own; the
// library's admin routes do not exist; and the ban Alice makes through the
// app's route is in the audit log with her as its actor.
func TestAdminOwnAPI_ListedAddressAndGoOnly(t *testing.T) {
	a, box := newTestAuth(t)
	h, err := newHandler(a)
	if err != nil {
		t.Fatal(err)
	}
	aliceB, bobB := newBrowser(t, h), newBrowser(t, h)

	aliceID := signIn(t, a, box, aliceB, alice).User.ID
	bobID := signIn(t, a, box, bobB, bob).User.ID

	page := get[admin.UsersResult](t, aliceB, routeUsers, http.StatusOK)
	if len(page.Users) != 2 {
		t.Fatalf("users = %+v", page.Users)
	}
	for _, u := range page.Users {
		if u.Admin != (u.ID == aliceID) {
			t.Errorf("%s: admin = %v", u.Email, u.Admin)
		}
	}
	if e := get[errorAnswer](t, bobB, routeUsers, http.StatusForbidden); e.Error.Code != admin.ErrForbidden.Code {
		t.Fatalf("bob on the app's admin API = %+v", e.Error)
	}
	if e := get[errorAnswer](t, newBrowser(t, h), routeUsers, http.StatusUnauthorized); e.Error.Code != auth.ErrSignedOut.Code {
		t.Fatalf("signed out on the app's admin API = %+v", e.Error)
	}

	// The library's own admin routes are gone, for an admin too.
	for _, path := range []string{"/auth/admin/users", "/auth/admin/audit"} {
		res, err := aliceB.client.Get(aliceB.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, res.StatusCode)
		}
	}

	post[auth.Done](t, aliceB, routeBan, banRequest{UserID: bobID, Reason: "spam"}, http.StatusOK)
	if e := post[errorAnswer](t, aliceB, routeBan, banRequest{UserID: aliceID}, http.StatusConflict); e.Error.Code != admin.ErrAdminTarget.Code {
		t.Fatalf("banning a listed admin = %+v", e.Error)
	}
	log := get[audit.Page](t, aliceB, routeAudit, http.StatusOK)
	var recorded bool
	for _, ev := range log.Events {
		recorded = recorded || (ev.OK && ev.ActorID == aliceID && ev.SubjectID == bobID)
	}
	if !recorded {
		t.Fatalf("the ban is not in the audit log: %+v", log.Events)
	}
}

// TestAdminEmails_Split: the configured list is split on commas, trimmed,
// and an unset variable names nobody.
func TestAdminEmails_Split(t *testing.T) {
	if got := adminEmails(" alice@example.com, ,bob@example.com"); len(got) != 2 || got[0] != alice || got[1] != bob {
		t.Fatalf("adminEmails = %q", got)
	}
	if got := adminEmails(""); len(got) != 0 {
		t.Fatalf("adminEmails of nothing = %q", got)
	}
}

// signIn asks for a sign-in link at addr and follows it: the first link to
// an address creates its account, with the address verified.
func signIn(t *testing.T, a *auth.Auth, box *mailbox, b *browser, addr string) magiclink.SignInResult {
	t.Helper()
	post[auth.Done](t, b, "/auth/magiclink/send", fields{"identifier": addr}, http.StatusOK)
	return post[magiclink.SignInResult](t, b, "/auth/magiclink/sign-in", fields{"token": tokenOf(t, box.lastLink(t, a, addr))}, http.StatusOK)
}

// newTestAuth builds the app's Auth on a fresh SQLite file with a mailbox
// that records mail instead of printing it.
func newTestAuth(t *testing.T) (*auth.Auth, *mailbox) {
	t.Helper()
	db, err := sql.Open("sqlite", sqliteDSN(filepath.Join(t.TempDir(), dbFile)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	box := &mailbox{}
	a, err := newAuth(db, box, adminEmails(" Alice@Example.com ,"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	if _, err := a.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return a, box
}

// mailbox records every mail sent.
type mailbox struct {
	mu   sync.Mutex
	sent []email.Mail
}

// Send records m.
func (m *mailbox) Send(_ context.Context, mail email.Mail) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, mail)
	return nil
}

// lastLink returns the newest link mailed to addr. Mail goes out after the
// transaction commits, so it waits for deliveries first.
func (m *mailbox) lastLink(t *testing.T, a *auth.Auth, addr string) string {
	t.Helper()
	a.WaitDeliveries()
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.sent) - 1; i >= 0; i-- {
		if m.sent[i].To != addr {
			continue
		}
		for _, field := range strings.Fields(m.sent[i].Text) {
			if strings.HasPrefix(field, baseURL) {
				return field
			}
		}
	}
	t.Fatalf("no link mailed to %s", addr)
	return ""
}

// tokenOf returns the token in a mailed link.
func tokenOf(t *testing.T, link string) string {
	t.Helper()
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("token")
}

// browser is an HTTPS test server and a client with a cookie jar that sends
// the Origin a page of the app would, like a real browser on the app.
type browser struct {
	srv    *httptest.Server
	client *http.Client
	origin string
}

// newBrowser serves h over TLS, because the session cookie is __Host- and
// Secure, and a cookie jar keeps such a cookie only for an https URL.
func newBrowser(t *testing.T, h http.Handler) *browser {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := srv.Client()
	client.Jar = jar
	return &browser{srv: srv, client: client, origin: baseURL}
}

// fields is a JSON request body as a client writes it. The library's own
// request types are not used to send: their secrets (auth.Token) encode as
// "[redacted]" on purpose, so a logged struct never leaks one.
type fields map[string]string

// none is the request body of a route that takes no input, and the answer
// of a call whose body the test does not read.
type none struct{}

// errorAnswer is the JSON shape of every error the library answers.
type errorAnswer struct {
	Error auth.ErrorInfo `json:"error"`
}

// post sends in as JSON with the browser's Origin, checks the status and
// decodes the answer as Out.
func post[Out, In any](t *testing.T, b *browser, path string, in In, status int) Out {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, b.srv.URL+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", b.origin)
	return do[Out](t, b, req, status)
}

// get fetches path, checks the status and decodes the answer as Out.
func get[Out any](t *testing.T, b *browser, path string, status int) Out {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, b.srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	return do[Out](t, b, req, status)
}

func do[Out any](t *testing.T, b *browser, req *http.Request, status int) Out {
	t.Helper()
	var out Out
	res, err := b.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(res.Body); err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != status {
		t.Fatalf("%s %s: status %d, want %d: %s", req.Method, req.URL.Path, res.StatusCode, status, buf.String())
	}
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("%s %s: decode %q: %v", req.Method, req.URL.Path, buf.String(), err)
	}
	return out
}
