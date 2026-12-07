package oauthprovider

import (
	"context"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/jwt"
)

// TestAccessTokenEmailPerResource_Options: AccessTokenEmail beside a
// per-resource form (which would then narrow nothing), an empty or blank
// resource id and a nil rule fail auth.New; each form alone starts.
func TestAccessTokenEmailPerResource_Options(t *testing.T) {
	ok := []Option{Issuer(testIssuer), LoginPage("/login")}
	never := func(context.Context, string) (bool, error) { return false, nil }
	for name, c := range map[string]struct {
		opts []Option
		fail bool
	}{
		"beside AccessTokenEmail, ids":  {[]Option{AccessTokenEmail(), AccessTokenEmailForResources("https://a.example/mcp")}, true},
		"beside AccessTokenEmail, rule": {[]Option{AccessTokenEmailWhen(never), AccessTokenEmail()}, true},
		"empty id":                      {[]Option{AccessTokenEmailForResources("")}, true},
		"two ids in one":                {[]Option{AccessTokenEmailForResources("https://a.example/mcp https://b.example/mcp")}, true},
		"nil rule":                      {[]Option{AccessTokenEmailWhen(nil)}, true},
		"ids":                           {[]Option{AccessTokenEmailForResources("https://a.example/mcp")}, false},
		"rule":                          {[]Option{AccessTokenEmailWhen(never)}, false},
		"provider-wide":                 {[]Option{AccessTokenEmail()}, false},
	} {
		err := build(t, func(j *jwt.Plugin) []auth.Plugin {
			return []auth.Plugin{j, New(j, append(append([]Option{}, ok...), c.opts...)...)}
		})
		if (err != nil) != c.fail {
			t.Errorf("%s: %v, want failure %v", name, err, c.fail)
		}
	}
}
