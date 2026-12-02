package authhttp_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
)

// TestGate_SessionTasksAndPublicList: behind Gate a session with a task
// pending is answered 403 auth.session_task_pending on an app route and on a
// library route alike and reaches neither; an ordinary session reaches both;
// no session is 401 auth.signed_out; a listed request passes with no
// session at all.
func TestGate_SessionTasksAndPublicList(t *testing.T) {
	for _, c := range []struct {
		name   string
		tasks  auth.SessionTasks
		cookie bool
		status int
		code   string
	}{
		{"a task pending", auth.SessionTasks{auth.TaskSetupMFA}, true, http.StatusForbidden, auth.ErrSessionTaskPending.Code},
		{"an ordinary session", nil, true, http.StatusNoContent, ""},
		{"no session", nil, false, http.StatusUnauthorized, auth.ErrSignedOut.Code},
	} {
		t.Run(c.name, func(t *testing.T) {
			sess := auth.Session{ID: "ses_1", UserID: "usr_1", ExpiresAt: time.Now().Add(time.Hour), Tasks: c.tasks}
			a, err := auth.New(auth.WithBaseURL(base), auth.WithSessionStore(auth.NewMemorySessionStore()),
				auth.WithSessionCache(fixedCache{s: sess}, time.Minute), auth.WithPlugins(newEffectsPlugin()))
			if err != nil {
				t.Fatal(err)
			}
			gate, err := authhttp.Gate(a, []authhttp.Public{{Pattern: "GET /open", Reason: "the page a signed-out person lands on"}}, authhttp.Prefix(prefix))
			if err != nil {
				t.Fatal(err)
			}
			ran := ""
			h := gate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ran = r.URL.Path
				w.WriteHeader(http.StatusNoContent)
			}))
			for _, route := range []struct{ method, path string }{{http.MethodGet, "/app"}, {http.MethodPost, prefix + "/fx/issue"}} {
				req := httptest.NewRequest(route.method, route.path, nil)
				if c.cookie {
					req.AddCookie(&http.Cookie{Name: authhttp.CookieName, Value: "a-session-token"})
				}
				rec := httptest.NewRecorder()
				ran = ""
				h.ServeHTTP(rec, req)
				if rec.Code != c.status {
					t.Fatalf("%s %s: status %d, want %d: %s", route.method, route.path, rec.Code, c.status, rec.Body.String())
				}
				if c.code != "" && (codeOf(t, rec) != c.code || ran != "") {
					t.Fatalf("%s %s: code %s, ran %q; want %s and nothing run", route.method, route.path, codeOf(t, rec), ran, c.code)
				}
				if c.code == "" && ran != route.path {
					t.Fatalf("%s %s: ran %q", route.method, route.path, ran)
				}
			}
			rec := httptest.NewRecorder()
			ran = ""
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/open", nil))
			if rec.Code != http.StatusNoContent || ran != "/open" {
				t.Fatalf("a listed request: %d, ran %q", rec.Code, ran)
			}
		})
	}
}

// TestGate_RefusesAListWithoutReasons: the reason is required, and the
// refusal names the entry.
func TestGate_RefusesAListWithoutReasons(t *testing.T) {
	a, _ := setup(t)
	if _, err := authhttp.Gate(a, []authhttp.Public{{Pattern: "GET /open"}}); !errors.Is(err, authhttp.ErrPublicReason) {
		t.Fatalf("no reason: %v", err)
	}
	if _, err := authhttp.Gate(a, []authhttp.Public{{Pattern: "GET /open/{", Reason: "r"}}); !errors.Is(err, authhttp.ErrPublicPattern) {
		t.Fatalf("a bad pattern: %v", err)
	}
}
