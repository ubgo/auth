package authhttp_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
)

// afterCookie is a plugin whose after-hook sets a cookie and asks for a
// second redirect, as lastlogin's hook does behind an OAuth callback.
type afterCookie struct{}

func (afterCookie) Name() string { return "aftercookie" }

func (afterCookie) OperationHooks() []auth.OperationHook {
	return []auth.OperationHook{{After: func(_ context.Context, c *auth.Call, _ any) error {
		c.Effects.Redirect("/second")
		return c.Effects.SetCookie("hint", "redir", c.Auth.Now().Add(time.Hour))
	}}}
}

// TestRedirect_KeepsTheEffectsRecordedAfterIt: an operation that redirects
// in its body and an after-hook that sets a cookie answer one 302 carrying
// that cookie. The redirect used to be written where it was recorded, which
// sent the headers, so every cookie or header after it was dropped (an
// OAuth sign-in never updated lastlogin's cookie). The first redirect still
// wins.
func TestRedirect_KeepsTheEffectsRecordedAfterIt(t *testing.T) {
	rd := &redirector{op: auth.Define(auth.OpInfo{ID: "redir.go", Kind: auth.Query, Require: auth.Public, Path: "/go"},
		func(_ context.Context, c *auth.Call, _ in) (out, error) {
			c.Effects.Redirect("/first")
			return out{}, nil
		})}
	a, err := auth.New(auth.WithBaseURL(base), auth.WithPlugins(rd, afterCookie{}))
	if err != nil {
		t.Fatal(err)
	}
	// Result is what was sent: the headers as WriteHeader found them (the
	// recorder's Header() is the live map, later additions included).
	res := do(authhttp.Handler(a), http.MethodGet, "/redir/go", "").Result()
	defer res.Body.Close()
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/first" {
		t.Fatalf("answer = %d %q, want 302 to /first", res.StatusCode, res.Header.Get("Location"))
	}
	if got := strings.Join(res.Header.Values("Set-Cookie"), " | "); !strings.Contains(got, "hint=redir") {
		t.Fatalf("the after-hook's cookie was dropped: %q", got)
	}
}
