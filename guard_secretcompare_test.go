package auth_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// secretComparisons reports, for one Go expression, whether
// TestGuard_SecretsAreComparedInConstantTime flags it: the guard's rule on a
// single comparison.
func secretComparisons(t *testing.T, expr string) bool {
	t.Helper()
	e, err := parser.ParseExpr(expr)
	if err != nil {
		t.Fatalf("parse %q: %v", expr, err)
	}
	v, ok := e.(*ast.BinaryExpr)
	if !ok || (v.Op != token.EQL && v.Op != token.NEQ) {
		t.Fatalf("%q is not a comparison", expr)
	}
	for _, pair := range [][2]ast.Expr{{v.X, v.Y}, {v.Y, v.X}} {
		name := nameOf(pair[0])
		if secretName.MatchString(name) && !notSecret[name] && !harmless(pair[1]) && !isKindConstant(pair[1]) {
			return true
		}
	}
	return false
}

// TestGuard_SecretComparisonRule pins what the constant-time guard lets
// through: a lifecycle state against a named state is fine, a state against
// another state, a token or a field named like a state constant is not.
func TestGuard_SecretComparisonRule(t *testing.T) {
	cases := []struct {
		expr    string
		flagged bool
	}{
		{`res.State != emailchallenge.StateCompleted`, false},
		{`res.State == emailchallenge.StatePending`, false},
		{`resp.StatusCode == http.StatusOK`, false},
		{`got.Code == auth.CodeRateLimited`, false},
		{`state == ""`, false},
		{`cookie.State != query.State`, true},
		{`state != want`, true},
		{`token == cookie.StateToken`, true},
		{`res.State == cookie.Statefoo`, true},
		{`c.State == other.State_`, true},
		{`code != got.Code`, true},
	}
	for _, c := range cases {
		if got := secretComparisons(t, c.expr); got != c.flagged {
			t.Errorf("%s: flagged = %v, want %v", c.expr, got, c.flagged)
		}
	}
}
