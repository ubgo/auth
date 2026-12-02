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
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/magiclink"
	"github.com/ubgo/auth/plugin/organization"
)

const (
	alice = "alice@example.com"
	bob   = "bob@example.com"
	carol = "carol@example.com"
)

// TestJoinOnSignIn_InvitedThenSignsInAlreadyAMember walks the flow: Alice
// creates Acme and invites bob@example.com, who has no account. The
// invitation mail sends him to the sign-in page. His first sign-in creates
// his account and, in the same step, his membership: the first page he
// loads lists Acme with the invited role, and nothing is left to accept.
// Carol, who was not invited, signs in to an empty list.
func TestJoinOnSignIn_InvitedThenSignsInAlreadyAMember(t *testing.T) {
	a, box := newTestAuth(t)
	h, err := newHandler(a)
	if err != nil {
		t.Fatal(err)
	}
	aliceB, bobB, carolB := newBrowser(t, h), newBrowser(t, h), newBrowser(t, h)

	signIn(t, a, box, aliceB, alice)
	org := post[organization.Org](t, aliceB, "/auth/organization/create", organization.CreateRequest{Name: "Acme", Slug: "acme"}, http.StatusOK)
	post[none](t, aliceB, "/auth/organization/invite", organization.InviteRequest{OrgID: org.ID, Email: bob, Role: organization.RoleAdmin}, http.StatusOK)
	a.WaitDeliveries()
	if invite := box.lastMail(t, bob); invite.Subject != inviteSubject || !strings.HasSuffix(invite.Text, baseURL+signInPage) {
		t.Fatalf("invitation mail = %+v, want a link to the sign-in page", invite)
	}

	if first := signIn(t, a, box, bobB, bob); !first.Created {
		t.Fatalf("bob's first sign-in = %+v, want a created account", first)
	}
	got := get[homeResponse](t, bobB, homePage, http.StatusOK)
	if len(got.Organizations) != 1 || got.Organizations[0].ID != org.ID || got.Organizations[0].Role != organization.RoleAdmin {
		t.Fatalf("bob's first page = %+v, want Acme as admin", got)
	}
	if left := get[organization.InvitesResult](t, bobB, "/auth/organization/invites", http.StatusOK).Invites; len(left) != 0 {
		t.Fatalf("invitations left to accept = %+v", left)
	}
	if members := get[organization.MembersResult](t, aliceB, "/auth/organization/members?orgId="+url.QueryEscape(org.ID), http.StatusOK).Members; len(members) != 2 {
		t.Fatalf("members = %+v", members)
	}

	signIn(t, a, box, carolB, carol)
	if got := get[homeResponse](t, carolB, homePage, http.StatusOK); len(got.Organizations) != 0 {
		t.Fatalf("carol, never invited, is in %+v", got.Organizations)
	}
}

// signIn asks for a sign-in link at addr and follows it: the first link to
// an address creates its account, with the address verified.
func signIn(t *testing.T, a *auth.Auth, box *mailbox, b *browser, addr string) magiclink.SignInResult {
	t.Helper()
	post[auth.Done](t, b, "/auth/magiclink/send", fields{"identifier": addr}, http.StatusOK)
	return post[magiclink.SignInResult](t, b, "/auth/magiclink/sign-in", fields{"token": tokenOf(t, box.lastLink(t, a, addr))}, http.StatusOK)
}

// lastMail returns the newest mail sent to addr.
func (m *mailbox) lastMail(t *testing.T, addr string) email.Mail {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.sent) - 1; i >= 0; i-- {
		if m.sent[i].To == addr {
			return m.sent[i]
		}
	}
	t.Fatalf("no mail to %s", addr)
	return email.Mail{}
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
	a, err := newAuth(db, box)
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
