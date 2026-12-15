package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// The program runs end to end: the cli key creates, renames and lists
// organizations; it cannot sign the person out everywhere or list keys; a
// key without the cli scope is refused.
//
//ds:def id=testclikeys-run-4mx8qw2n owner=@khanakia stability=stable
func TestCLIKeys_Run(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"cli key: create acme: ok", "cli key: rename acme: ok", "cli key: list: ok, 1 organization(s)",
		"cli key: sign out everywhere: auth.api_key_refused", "cli key: list keys: auth.api_key_refused",
		"reports key: list: auth.api_key_refused",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, out.String())
		}
	}
}
