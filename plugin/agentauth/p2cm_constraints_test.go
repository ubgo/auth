package agentauth

import (
	"errors"
	"testing"
)

// TestConstraints_MissingOrNonScalarBreaksEveryRule pins that a not_in rule
// (like every other operator) is broken by a missing argument and by an
// argument no operand can compare: a grant for "any account but prod"
// must not authorize a call that leaves the account out or wraps prod in
// a list, which an ExecuteFunc could read as prod.
func TestConstraints_MissingOrNonScalarBreaksEveryRule(t *testing.T) {
	notProd := Constraints{"account": Constraint{NotIn: []Primitive{String("prod")}}}
	cases := []struct {
		name string
		args map[string]any
		ok   bool
	}{
		{"other account", map[string]any{"account": "savings"}, true},
		{"excluded value", map[string]any{"account": "prod"}, false},
		{"missing", map[string]any{}, false},
		{"null", map[string]any{"account": nil}, false},
		{"list holding the excluded value", map[string]any{"account": []any{"prod"}}, false},
		{"object", map[string]any{"account": map[string]any{"id": "prod"}}, false},
	}
	for _, c := range cases {
		err := notProd.Validate(c.args)
		if c.ok && err != nil {
			t.Errorf("%s: %v, want allowed", c.name, err)
		}
		if !c.ok && !errors.Is(err, ErrConstraintViolated) {
			t.Errorf("%s: %v, want ErrConstraintViolated", c.name, err)
		}
	}
	// The other operators refuse a list as well.
	for name, cs := range map[string]Constraints{
		"eq":  {"to": Eq(String("alice"))},
		"in":  {"to": Constraint{In: []Primitive{String("alice")}}},
		"max": {"amount": Constraint{Max: func() *float64 { v := 100.0; return &v }()}},
	} {
		if err := cs.Validate(map[string]any{"to": []any{"alice"}, "amount": []any{1.0}}); !errors.Is(err, ErrConstraintViolated) {
			t.Errorf("%s with a list: %v, want ErrConstraintViolated", name, err)
		}
	}
}
