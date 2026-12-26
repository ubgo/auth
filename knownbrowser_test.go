package auth_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
)

// TestWithKnownBrowserLifetime: a negative lifetime fails New naming the
// option; 0 (off) and a positive lifetime start.
func TestWithKnownBrowserLifetime(t *testing.T) {
	for _, tc := range []struct {
		d  time.Duration
		ok bool
	}{{-time.Second, false}, {0, true}, {time.Hour, true}} {
		_, err := auth.New(auth.WithBaseURL(trustedOrigin), auth.WithPlugins(newTestPlugin()), auth.WithKnownBrowserLifetime(tc.d))
		if tc.ok != (err == nil) {
			t.Fatalf("WithKnownBrowserLifetime(%v): %v", tc.d, err)
		}
		if err != nil && (!errors.Is(err, auth.ErrBadOperation) || !strings.Contains(err.Error(), "auth.WithKnownBrowserLifetime")) {
			t.Fatalf("WithKnownBrowserLifetime(%v): %v, want ErrBadOperation naming the option", tc.d, err)
		}
	}
}

// TestCheckCookieName_RefusesTheKnownBrowserCookie: a plugin cannot write or
// read the core's known-browser cookie under its own name.
func TestCheckCookieName_RefusesTheKnownBrowserCookie(t *testing.T) {
	if err := auth.CheckCookieName(auth.KnownBrowserCookie); !errors.Is(err, auth.ErrBadCookieName) {
		t.Fatalf("CheckCookieName(%q) = %v, want ErrBadCookieName", auth.KnownBrowserCookie, err)
	}
}

// TestKnownBrowserRateRules_Shape: two ByFunc rules on the operation, each
// with the limit and window given, so the pipeline and New treat them like
// any other rule.
func TestKnownBrowserRateRules_Shape(t *testing.T) {
	rules := auth.KnownBrowserRateRules(opEcho, 5, 15*time.Minute, nil)
	if len(rules) != 2 {
		t.Fatalf("%d rules, want 2", len(rules))
	}
	for _, r := range rules {
		if r.Match != opEcho || r.Key != auth.ByFunc || r.Limit != 5 || r.Window != 15*time.Minute || r.KeyFunc == nil {
			t.Fatalf("rule %+v", r)
		}
	}
}
