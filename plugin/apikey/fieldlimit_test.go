package apikey

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/ubgo/auth"
)

// TestCheckFieldLength counts characters, not bytes, as a MySQL VARCHAR
// does: MaxFieldLength four-byte characters fit, one more is
// ErrFieldTooLong, a 400 whose message names the field.
func TestCheckFieldLength(t *testing.T) {
	if err := checkFieldLength("scopes", strings.Repeat("\U0001F511", MaxFieldLength)); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	err := checkFieldLength("scopes", strings.Repeat("a", MaxFieldLength+1))
	var ae *auth.Error
	if !errors.Is(err, ErrFieldTooLong) || !errors.As(err, &ae) || ae.Status != http.StatusBadRequest || !strings.Contains(ae.Message, "scopes take 4097 characters") {
		t.Fatalf("over the limit: %v", err)
	}
}

// TestScopeColumn measures the stored form: repeats are stored once, so
// they do not count.
func TestScopeColumn(t *testing.T) {
	long := strings.Repeat("s", MaxFieldLength)
	col, err := scopeColumn([]string{long, long})
	if err != nil || col != long {
		t.Fatalf("a repeated scope at the limit: %v", err)
	}
	if _, err := scopeColumn([]string{long, "t"}); !errors.Is(err, ErrFieldTooLong) {
		t.Fatalf("over the limit: %v", err)
	}
}

// TestValidate_DefaultsThatCannotBeStored: defaults no key could store are
// refused at auth.New, not on every create that relies on them.
func TestValidate_DefaultsThatCannotBeStored(t *testing.T) {
	a, b := strings.Repeat("a", MaxFieldLength), "b"
	_, err := auth.New(auth.WithPlugins(stubSignIn{}, New(Scopes(a, b), DefaultScopes(a, b))))
	if !errors.Is(err, ErrBadScope) || !errors.Is(err, ErrFieldTooLong) {
		t.Fatalf("default scopes over the limit: %v", err)
	}
	if _, err := auth.New(auth.WithPlugins(stubSignIn{}, New(Scopes(a, b), DefaultScopes(a)))); err != nil {
		t.Fatalf("default scopes at the limit: %v", err)
	}
	vocab := Vocabulary{"r": {a}}
	_, err = auth.New(auth.WithPlugins(stubSignIn{}, New(WithPermissions(vocab), DefaultPermissions(Permissions{"r": {a}}))))
	if !errors.Is(err, ErrBadPermissions) || !errors.Is(err, ErrFieldTooLong) {
		t.Fatalf("default permissions over the limit: %v", err)
	}
}
