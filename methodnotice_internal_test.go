package auth

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestSignInMethodAddedOutbox: the outbox restores the notice's data, and
// data that is not JSON is an undecodable message.
func TestSignInMethodAddedOutbox(t *testing.T) {
	want := SignInMethodAddedData{Method: "oauth", Provider: "Widgets", Value: "bob@example.com", IP: "203.0.113.7"}
	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeCoreMessageData(PurposeSignInMethodAdded, raw)
	if d, ok := got.(SignInMethodAddedData); err != nil || !ok || d != want {
		t.Fatalf("decoded = %#v, %v", got, err)
	}
	if _, err := (&Auth{}).decodeMessageData(PurposeSignInMethodAdded, json.RawMessage("{")); !errors.Is(err, ErrMessageDataUndecodable) {
		t.Fatalf("bad JSON = %v, want ErrMessageDataUndecodable", err)
	}
}

// TestSignInMethodText: the English body names what was added (a provider
// account with or without its address, a number, an address), shows the
// device and address only when known, and always says what to do.
func TestSignInMethodText(t *testing.T) {
	at := time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)
	for d, want := range map[SignInMethodAddedData]string{
		{Method: "oauth", Provider: "Widgets", Value: "bob@example.com", At: at}: "a Widgets account (bob@example.com)",
		{Method: "oauth", Provider: "Widgets", At: at}:                           "a Widgets account.",
		{Method: "phone", Value: "+15550100100", At: at}:                         "the phone number +15550100100",
		{Method: "email", Value: "bob@example.com", At: at, IP: "203.0.113.7"}:   "IP address: 203.0.113.7",
		{Method: "email", At: at}:                                                "a new sign-in method",
	} {
		text := signInMethodText(d)
		if !strings.Contains(text, want) || !strings.Contains(text, "If it was not, sign in, remove it") {
			t.Errorf("%+v: %q, want it to contain %q", d, text, want)
		}
		if d.IP == "" && strings.Contains(text, "IP address") {
			t.Errorf("%+v: shows an address it does not have: %q", d, text)
		}
	}
}
