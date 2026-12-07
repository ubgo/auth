package access

import (
	"errors"
	"testing"
)

// An unknown connector is denied: "XOR" used to fall through both early
// answers and let the last resource visited decide, so a role without
// organization:delete passed a request naming it beside a granted one.
func TestAuthorize_UnknownConnectorDenied(t *testing.T) {
	ac := MustNew(Statements{"organization": {"update", "delete"}, "team": {"create"}})
	r := ac.MustRole(Permissions{"organization": {"update"}, "team": {"create"}})
	req := Request{"organization": All("delete"), "team": All("create")}
	for _, c := range []Connector{"XOR", "and", "Or ", "NAND"} {
		if err := r.Authorize(req, c); !errors.Is(err, ErrDenied) {
			t.Errorf("connector %q: %v, want ErrDenied", c, err)
		}
	}
	if err := r.Authorize(Request{"team": {Actions: []string{"create"}, Connector: "XOR"}}, And); !errors.Is(err, ErrDenied) {
		t.Errorf("an unknown per-resource connector: %v", err)
	}
	if err := r.Authorize(req, Or); err != nil {
		t.Errorf("OR with one granted resource: %v", err)
	}
	if !Connector("").Known() || !And.Known() || !Or.Known() || Connector("XOR").Known() {
		t.Error("Known")
	}
}
