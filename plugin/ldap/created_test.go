package ldap

import (
	"testing"
	"time"
)

// TestParseGeneralizedTime: the forms directories send for an entry's
// creation time parse to the same instant; anything else does not parse.
func TestParseGeneralizedTime(t *testing.T) {
	want := time.Date(2024, 1, 2, 15, 4, 5, 0, time.UTC)
	for _, s := range []string{"20240102150405Z", "20240102150405.0Z", "20240102150405.123456Z", "20240102170405+0200", "20240102170405+02", " 20240102150405Z "} {
		got, ok := parseGeneralizedTime(s)
		if !ok || !got.Equal(want) {
			t.Errorf("%q = %v, %v; want %v", s, got, ok, want)
		}
	}
	for _, s := range []string{"", "2024-01-02T15:04:05Z", "yesterday"} {
		if _, ok := parseGeneralizedTime(s); ok {
			t.Errorf("%q parsed", s)
		}
	}
	e := Entry{Attributes: map[string][]string{"WhenCreated": {"20240102150405.0Z"}}}
	if got, ok := entryCreated(e); !ok || !got.Equal(want) {
		t.Errorf("entryCreated from whenCreated = %v, %v", got, ok)
	}
}
