package authtest

import "testing"

// TestCodeIn_SkipsLinks: a code after a link is found, not a number in
// the link's port or path.
func TestCodeIn_SkipsLinks(t *testing.T) {
	for text, want := range map[string]string{
		"Open https://app.example.com:40693/approve?token=abc\n\nOr type this code: 741221\n": "741221",
		"Your code is 123456.":                                       "123456",
		"Open http://127.0.0.1:8080/x/20261211 to sign in.":          "",
		"Link: https://app.example.com/a/98765 then code 4321 here.": "4321",
	} {
		if got := codeIn(text); got != want {
			t.Errorf("codeIn(%q) = %q, want %q", text, got, want)
		}
	}
}
