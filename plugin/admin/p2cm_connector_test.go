package admin

import "testing"

// Grants denies an unknown connector instead of letting the last resource
// visited decide.
func TestGrants_UnknownConnectorDenied(t *testing.T) {
	granted := Permissions{"organization": {"update"}, "team": {"create"}}
	want := Permissions{"organization": {"delete"}, "team": {"create"}}
	for _, c := range []Connector{"XOR", "and", "NAND"} {
		if Grants(granted, want, c) {
			t.Errorf("connector %q granted", c)
		}
	}
	if !Grants(granted, want, Or) {
		t.Error("OR with one granted resource refused")
	}
}
