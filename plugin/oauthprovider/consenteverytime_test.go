package oauthprovider

import (
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/jwt"
)

// TestConsentEveryTimeWhen_NilRule: a nil rule fails auth.New; the
// provider-wide form and ConsentTTL beside it start.
func TestConsentEveryTimeWhen_NilRule(t *testing.T) {
	ok := []Option{Issuer(testIssuer), LoginPage("/login")}
	for name, c := range map[string]struct {
		opts []Option
		fail bool
	}{
		"nil rule":            {[]Option{ConsentEveryTimeWhen(nil)}, true},
		"every time":          {[]Option{ConsentEveryTime()}, false},
		"every time with TTL": {[]Option{ConsentEveryTime(), ConsentTTL(1)}, false},
	} {
		err := build(t, func(j *jwt.Plugin) []auth.Plugin {
			return []auth.Plugin{j, New(j, append(append([]Option{}, ok...), c.opts...)...)}
		})
		if (err != nil) != c.fail {
			t.Errorf("%s: %v, want failure %v", name, err, c.fail)
		}
	}
}
