package auth

import (
	"bytes"
	"testing"
)

// TestKnownBrowserJar_RoundTripAndRefusals: encode and decode agree, and a
// value of another version, a short value, a partial entry or more entries
// than MaxKnownBrowserAccounts is refused rather than read.
func TestKnownBrowserJar_RoundTripAndRefusals(t *testing.T) {
	j := knownBrowserJar{browser: bytes.Repeat([]byte{7}, knownBrowserIDSize)}
	for i := range MaxKnownBrowserAccounts {
		e := knownBrowserEntry{issuedAt: int64(1_700_000_000_000 + i)}
		e.account[0], e.binding[0] = byte(i), byte(i+100)
		j.entries = append(j.entries, e)
	}
	enc := j.encode()
	got, err := decodeKnownBrowserJar(enc)
	if err != nil || !bytes.Equal(got.browser, j.browser) || len(got.entries) != len(j.entries) {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
	for i := range j.entries {
		if got.entries[i] != j.entries[i] {
			t.Fatalf("entry %d: %+v, want %+v", i, got.entries[i], j.entries[i])
		}
	}
	tooMany := append(append([]byte(nil), enc...), enc[1+knownBrowserIDSize:1+knownBrowserIDSize+knownBrowserEntrySize]...)
	otherVersion := append([]byte{knownBrowserVersion + 1}, enc[1:]...)
	for name, b := range map[string][]byte{
		"empty":         nil,
		"short":         enc[:knownBrowserIDSize],
		"other version": otherVersion,
		"partial entry": enc[:len(enc)-1],
		"too many":      tooMany,
	} {
		if _, err := decodeKnownBrowserJar(b); err == nil {
			t.Fatalf("%s: decoded", name)
		}
	}
}

// TestKnownBrowserTag_DomainsDiffer: an account tag never equals the binding
// tag of the same parts, and the parts are joined unambiguously.
func TestKnownBrowserTag_DomainsDiffer(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	if bytes.Equal(knownBrowserTag(key, knownBrowserTagAccount, "x"), knownBrowserTag(key, knownBrowserTagBinding, "x")) {
		t.Fatal("account and binding tags collide")
	}
	if bytes.Equal(knownBrowserTag(key, knownBrowserTagBinding, "ab", "c"), knownBrowserTag(key, knownBrowserTagBinding, "a", "bc")) {
		t.Fatal("parts are not joined unambiguously")
	}
}
