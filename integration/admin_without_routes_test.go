package integration

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/admin"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/password"
)

// withoutRoutesWorld is alice, a granted admin, and bob, with an audit log.
type withoutRoutesWorld struct {
	a    *auth.Auth
	ad   *admin.Plugin
	au   *audit.Plugin
	boss password.SignInResult
	bob  password.SignInResult
}

func newWithoutRoutesWorld(t *testing.T, e *env, opts ...admin.Option) *withoutRoutesWorld {
	t.Helper()
	em, pw := e.emailPlugin(), e.passwordPlugin()
	w := &withoutRoutesWorld{ad: admin.New(opts...), au: audit.New()}
	w.a = e.newAuth(t, nil, em, pw, w.ad, w.au)
	w.boss = signUpVerified(t, e, w.a, pw, em)
	if err := w.ad.Grant(context.Background(), w.boss.User.ID); err != nil {
		t.Fatal(err)
	}
	w.bob = must[password.SignInResult](t)(pw.SignUp(anon(w.a), password.SignUpRequest{Identifier: "bob@example.com", Password: secret, Name: "Bob"}))
	return w
}

// adminRoutes answers each admin route's status for a signed-out request:
// 401 where the route exists (the session requirement speaks), 404 where it
// does not.
func adminRoutes(t *testing.T, a *auth.Auth, ad *admin.Plugin) map[auth.EndpointID]int {
	t.Helper()
	h := authhttp.Handler(a, authhttp.Prefix("/auth"))
	out := map[auth.EndpointID]int{}
	for _, op := range ad.Operations() {
		info := op.Info()
		method := http.MethodPost
		if info.Kind == auth.Query {
			method = http.MethodGet
		}
		r := httptest.NewRequest(method, "/auth/"+admin.PluginName+info.Path, strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", testBaseURL)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		out[info.ID] = rec.Code
	}
	return out
}

// TestAdminWithoutRoutes_GoOnly: with WithoutRoutes no admin operation has
// an HTTP route (every one answers 404, where the default answers 401 to the
// same signed-out request), none is in Auth.Operations or the OpenAPI
// document, and each is still found by id. The Go methods keep working
// inside a request's context with the same checks (a non-admin is refused),
// and the audit log still records them: an impersonation with the admin as
// actor and the user as subject, and its end.
func TestAdminWithoutRoutes_GoOnly(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newWithoutRoutesWorld(t, e, admin.WithoutRoutes())
		for id, code := range adminRoutes(t, w.a, w.ad) {
			if code != http.StatusNotFound {
				t.Errorf("%s answers %d over HTTP, want 404", id, code)
			}
		}
		for _, op := range w.a.Operations() {
			if op.Plugin() == admin.PluginName {
				t.Errorf("Auth.Operations lists %s", op.Info().ID)
			}
		}
		for _, op := range w.ad.Operations() {
			if _, ok := w.a.Operation(op.Info().ID); !ok {
				t.Errorf("Auth.Operation does not find %s", op.Info().ID)
			}
		}
		if doc := string(authhttp.OpenAPIDocument(w.a, authhttp.OpenAPIInfo{Title: "test", Version: "1"}, authhttp.Prefix("/auth"))); strings.Contains(doc, "/auth/admin/") || !strings.Contains(doc, "/auth/sign-out") {
			t.Errorf("the OpenAPI document lists an admin route, or is not the document: %d bytes", len(doc))
		}

		bossCtx := request(w.a, w.boss.Token)
		if got := names(must[admin.UsersResult](t)(w.ad.Users(bossCtx, admin.UsersRequest{Sort: admin.UserSortNameAsc}))); len(got) != 2 {
			t.Fatalf("Users = %v", got)
		}
		if got := names(must[admin.UsersResult](t)(w.ad.SearchUsers(bossCtx, admin.SearchUsersRequest{Value: "bob@"}))); len(got) != 1 || got[0] != "Bob" {
			t.Fatalf("SearchUsers = %v", got)
		}
		if _, err := w.ad.Users(request(w.a, w.bob.Token), admin.UsersRequest{}); err != admin.ErrForbidden {
			t.Fatalf("Users as bob = %v, want ErrForbidden", err)
		}
		if _, err := w.ad.Users(anon(w.a), admin.UsersRequest{}); err != auth.ErrSignedOut {
			t.Fatalf("Users signed out = %v, want ErrSignedOut", err)
		}

		imp := must[admin.ImpersonateResult](t)(w.ad.Impersonate(bossCtx, admin.ImpersonateRequest{UserID: w.bob.User.ID}))
		if imp.User.ID != w.bob.User.ID || imp.Token == "" {
			t.Fatalf("Impersonate = %+v", imp)
		}
		if _, err := w.ad.StopImpersonating(request(w.a, imp.Token)); err != nil {
			t.Fatalf("StopImpersonating: %v", err)
		}
		pg := must[audit.Page](t)(w.ad.Audit(request(w.a, imp.AdminToken), audit.Query{Op: admin.EndpointImpersonate}))
		if len(pg.Events) != 1 || !pg.Events[0].OK || pg.Events[0].ActorID != w.boss.User.ID || pg.Events[0].SubjectID != w.bob.User.ID {
			t.Fatalf("audit of the impersonation = %+v", pg.Events)
		}
		if n := must[audit.Page](t)(w.au.Events(context.Background(), audit.Query{Op: admin.EndpointStopImpersonating})).Total; n != 1 {
			t.Fatalf("audit records of stop-impersonating = %d, want 1", n)
		}
	})
}

// TestAdminWithoutRoutes_DefaultServesRoutes: without the option every admin
// route exists (401 for a signed-out request, never 404) and the operations
// are listed, so the test above tells the two apart.
func TestAdminWithoutRoutes_DefaultServesRoutes(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newWithoutRoutesWorld(t, e)
		for id, code := range adminRoutes(t, w.a, w.ad) {
			if code != http.StatusUnauthorized {
				t.Errorf("%s answers %d over HTTP, want 401", id, code)
			}
		}
		listed := 0
		for _, op := range w.a.Operations() {
			if op.Plugin() == admin.PluginName {
				listed++
			}
		}
		if listed != len(w.ad.Operations()) {
			t.Errorf("Auth.Operations lists %d admin operations, want %d", listed, len(w.ad.Operations()))
		}
		if doc := string(authhttp.OpenAPIDocument(w.a, authhttp.OpenAPIInfo{Title: "test", Version: "1"}, authhttp.Prefix("/auth"))); !strings.Contains(doc, "/auth/admin/users") {
			t.Error("the OpenAPI document does not list /auth/admin/users")
		}
	})
}
