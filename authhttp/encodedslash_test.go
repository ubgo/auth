package authhttp_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
)

// slashAdmin is a plugin named "admin" with one public route,
// /admin/users, standing in for an area the app closes with a mux
// pattern in front of the library. runs counts how often it ran.
type slashAdmin struct {
	users *auth.Op[in, out]
	runs  atomic.Int32
}

func newSlashAdmin() *slashAdmin {
	p := &slashAdmin{}
	p.users = auth.Define(auth.OpInfo{ID: "admin.users", Kind: auth.Query, Require: auth.Public, Path: "/users"},
		func(context.Context, *auth.Call, in) (out, error) {
			p.runs.Add(1)
			return out{Text: "the user list"}, nil
		})
	return p
}

func (p *slashAdmin) Name() string                 { return "admin" }
func (p *slashAdmin) SignsIn() bool                { return true }
func (p *slashAdmin) Operations() []auth.Operation { return []auth.Operation{p.users} }

// guardedServer is an app that closes /auth/admin/ with a ServeMux
// pattern and mounts the library's Handler under /auth/, served over a
// real listener so the request line is parsed the way production parses
// it.
func guardedServer(t *testing.T, opts ...authhttp.Option) (*httptest.Server, *slashAdmin) {
	t.Helper()
	p := newSlashAdmin()
	a, err := auth.New(auth.WithBaseURL(base), auth.WithPlugins(p))
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("/auth/admin/", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "closed by the app", http.StatusForbidden)
	}))
	mux.Handle("/auth/", authhttp.Handler(a, append([]authhttp.Option{authhttp.Prefix(prefix)}, opts...)...))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, p
}

// get sends GET srv+rawPath with the escapes kept as written.
func get(t *testing.T, srv *httptest.Server, rawPath string) (int, string) {
	t.Helper()
	u, err := url.Parse(srv.URL + rawPath)
	if err != nil {
		t.Fatalf("parse %q: %v", rawPath, err)
	}
	res, err := srv.Client().Get(u.String())
	if err != nil {
		t.Fatalf("GET %q: %v", rawPath, err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

// TestHandler_EncodedSlashCannotPassTheAppsMuxGuard pins the guard: the
// app's ServeMux matches the escaped path, so /auth/admin%2Fusers is not
// under its /auth/admin/ pattern and goes to the library, which must not
// decode it into /auth/admin/users and run the closed operation.
func TestHandler_EncodedSlashCannotPassTheAppsMuxGuard(t *testing.T) {
	var log bytes.Buffer
	srv, p := guardedServer(t, authhttp.Logger(slog.New(slog.NewTextHandler(&log, nil))))
	if strings.Contains(log.String(), authhttp.WarnEncodedSlashAllowed) {
		t.Fatalf("warned with the guard on: %q", log.String())
	}

	if status, _ := get(t, srv, "/auth/admin/users"); status != http.StatusForbidden {
		t.Fatalf("plain path: status %d, want the app's 403", status)
	}
	for _, path := range []string{
		"/auth/admin%2Fusers",
		"/auth/admin%2fusers",
		"/auth/admin%5Cusers",
		"/auth/admin%5cusers",
		"/auth/%2Fadmin/users",
	} {
		status, body := get(t, srv, path)
		if status != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", path, status)
		}
		if strings.Contains(body, "admin") || strings.Contains(body, "users") {
			t.Errorf("%s: the answer repeats the path: %q", path, body)
		}
		if !strings.Contains(body, auth.ErrUnknownOperation.Code) {
			t.Errorf("%s: body %q, want %s", path, body, auth.ErrUnknownOperation.Code)
		}
	}
	if n := p.runs.Load(); n != 0 {
		t.Fatalf("the closed operation ran %d times", n)
	}
	// An escape that is not a slash still routes.
	if status, body := get(t, srv, "/auth/admin/users?text=%2F"); status != http.StatusForbidden {
		t.Fatalf("an escaped query: status %d (%s), want the app's 403", status, body)
	}
}

// TestHandler_AllowEncodedSlash shows what the default prevents: with the
// opt-out the escaped path reaches the operation past the app's guard.
func TestHandler_AllowEncodedSlash(t *testing.T) {
	var log bytes.Buffer
	srv, p := guardedServer(t, authhttp.AllowEncodedSlash(), authhttp.Logger(slog.New(slog.NewTextHandler(&log, nil))))
	if !strings.Contains(log.String(), authhttp.WarnEncodedSlashAllowed) {
		t.Fatalf("no start-up warning: %q", log.String())
	}
	status, body := get(t, srv, "/auth/admin%2Fusers")
	if status != http.StatusOK || !strings.Contains(body, "the user list") {
		t.Fatalf("status %d body %q, want the operation's answer", status, body)
	}
	if p.runs.Load() != 1 {
		t.Fatalf("runs %d, want 1", p.runs.Load())
	}
}

// TestOperationHandler_RefusesEncodedSlash: an adapter that mounts each
// route itself gets the same 404, and the same opt-out.
func TestOperationHandler_RefusesEncodedSlash(t *testing.T) {
	p := newSlashAdmin()
	a, err := auth.New(auth.WithBaseURL(base), auth.WithPlugins(p))
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	req := func() *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/auth/admin%2Fusers", nil)
		return r
	}
	rec := httptest.NewRecorder()
	authhttp.OperationHandler(a, p.users).ServeHTTP(rec, req())
	if rec.Code != http.StatusNotFound || p.runs.Load() != 0 {
		t.Fatalf("status %d runs %d, want 404 and no run", rec.Code, p.runs.Load())
	}
	rec = httptest.NewRecorder()
	authhttp.OperationHandler(a, p.users, authhttp.AllowEncodedSlash()).ServeHTTP(rec, req())
	if rec.Code != http.StatusOK || p.runs.Load() != 1 {
		t.Fatalf("opt-out: status %d runs %d, want 200 and one run", rec.Code, p.runs.Load())
	}
}

func TestHasEncodedSlash(t *testing.T) {
	for _, tc := range []struct {
		target string
		want   bool
	}{
		{"/auth/admin/users", false},
		{"/auth/admin%2Fusers", true},
		{"/auth/admin%2fusers", true},
		{"/auth/admin%5Cusers", true},
		{"/auth/admin%5cusers", true},
		{"/auth/a%20b", false},
		{"/auth/admin%252Fusers", false}, // decodes to a literal "%2F", not a slash
		{"/auth/admin?x=%2F", false},     // the query is not the path
	} {
		r := httptest.NewRequest(http.MethodGet, "http://example.com"+tc.target, nil)
		if got := authhttp.HasEncodedSlash(r); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.target, got, tc.want)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.URL.Path = `/auth/admin\users`
	if !authhttp.HasEncodedSlash(r) {
		t.Errorf("a raw backslash is not flagged")
	}
}
