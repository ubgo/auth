package oauthprovider

import (
	"context"
	"errors"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/jwt"
)

// TestDisableDPoP_RefusedWithDPoPAlgorithms: DisableDPoP with
// DPoPSigningAlgorithms is a contradiction auth.New refuses, in either
// order; each alone starts.
func TestDisableDPoP_RefusedWithDPoPAlgorithms(t *testing.T) {
	ok := []Option{Issuer(testIssuer), LoginPage("/login")}
	for name, c := range map[string]struct {
		opts []Option
		want error
	}{
		"off, then algorithms": {[]Option{DisableDPoP(), DPoPSigningAlgorithms(jwt.EdDSA)}, ErrDPoPDisabled},
		"algorithms, then off": {[]Option{DPoPSigningAlgorithms(jwt.ES256), DisableDPoP()}, ErrDPoPDisabled},
		"off alone":            {[]Option{DisableDPoP()}, nil},
		"algorithms alone":     {[]Option{DPoPSigningAlgorithms(jwt.ES256)}, nil},
	} {
		err := build(t, func(j *jwt.Plugin) []auth.Plugin {
			return []auth.Plugin{j, New(j, append(append([]Option{}, ok...), c.opts...)...)}
		})
		if (c.want == nil && err != nil) || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

// TestDisableDPoPForResources_Options: an empty or blank resource id and a
// nil rule fail auth.New; the per-resource forms start beside
// DPoPSigningAlgorithms (DPoP stays on for everything else).
func TestDisableDPoPForResources_Options(t *testing.T) {
	ok := []Option{Issuer(testIssuer), LoginPage("/login")}
	never := func(context.Context, string) (bool, error) { return false, nil }
	for name, c := range map[string]struct {
		opts []Option
		fail bool
	}{
		"empty id":             {[]Option{DisableDPoPForResources("")}, true},
		"two ids in one":       {[]Option{DisableDPoPForResources("https://a.example/mcp https://b.example/mcp")}, true},
		"nil rule":             {[]Option{DisableDPoPWhen(nil)}, true},
		"ids with algorithms":  {[]Option{DisableDPoPForResources("https://a.example/mcp"), DPoPSigningAlgorithms(jwt.ES256)}, false},
		"rule with algorithms": {[]Option{DisableDPoPWhen(never), DPoPSigningAlgorithms(jwt.ES256)}, false},
	} {
		err := build(t, func(j *jwt.Plugin) []auth.Plugin {
			return []auth.Plugin{j, New(j, append(append([]Option{}, ok...), c.opts...)...)}
		})
		if (err != nil) != c.fail {
			t.Errorf("%s: %v, want failure %v", name, err, c.fail)
		}
	}
}
