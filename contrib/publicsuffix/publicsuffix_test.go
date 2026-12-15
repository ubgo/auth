package publicsuffix_test

import (
	"testing"

	"github.com/ubgo/auth/contrib/publicsuffix"
)

func TestKnownTopLevelDomain(t *testing.T) {
	cases := map[string]bool{
		"com":         true,
		"org":         true,
		"uk":          true,
		"io":          true,
		"museum":      true,
		"COM":         true,
		" com. ":      true,
		"xn--p1ai":    true, // рф
		"рф":          true,
		"sdfasdascom": false,
		"comm":        false,
		"exmaple":     false,
		"test":        false,
		"example":     false,
		"invalid":     false,
		"localhost":   false,
		"":            false,
		".":           false,
		"co.uk":       false,
		"github.io":   false,
		"-com":        false,
		"c_m":         false,
	}
	for tld, want := range cases {
		if got := publicsuffix.KnownTopLevelDomain(tld); got != want {
			t.Errorf("KnownTopLevelDomain(%q) = %v, want %v", tld, got, want)
		}
	}
}
