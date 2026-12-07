package auth_test

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/ubgo/auth"
)

// returnPathVectors is testdata/return-paths.json: the paths every
// return-path check accepts and the values every one refuses. The same file
// drives oidcclient's floor and the TypeScript client's safeReturnPath, so
// the three cannot drift.
type returnPathVectors struct {
	Accept []string `json:"accept"`
	Refuse []string `json:"refuse"`
}

// returnPathVectorsFile is the shared vector file, relative to this package.
const returnPathVectorsFile = "testdata/return-paths.json"

func loadReturnPathVectors(t *testing.T) returnPathVectors {
	t.Helper()
	raw, err := os.ReadFile(returnPathVectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	var v returnPathVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Accept) == 0 || len(v.Refuse) == 0 {
		t.Fatal("return-path vectors are empty")
	}
	return v
}

// TestIsSameSitePath_Vectors: every accepted path stays accepted (a query, a
// fragment, a mount prefix, an encoded space), and every control character,
// encoding, dot-segment, scheme and slash look-alike trick is refused, raw,
// decoded once and decoded twice.
func TestIsSameSitePath_Vectors(t *testing.T) {
	v := loadReturnPathVectors(t)
	for _, s := range v.Accept {
		if !auth.IsSameSitePath(s) {
			t.Errorf("IsSameSitePath(%q) = false, want true", s)
		}
	}
	for _, s := range v.Refuse {
		if auth.IsSameSitePath(s) {
			t.Errorf("IsSameSitePath(%q) = true, want false", s)
		}
	}
}

// TestIsSameSitePath_EveryControlCharacter covers each C0, DEL and C1
// control character at the start, after the leading slash and inside a
// segment, raw and percent-encoded once and twice.
func TestIsSameSitePath_EveryControlCharacter(t *testing.T) {
	controls := []rune{0x7f}
	for r := rune(0); r < 0x20; r++ {
		controls = append(controls, r)
	}
	for r := rune(0x80); r <= 0x9f; r++ {
		controls = append(controls, r)
	}
	for _, r := range controls {
		c := string(r)
		enc := pctEncode(c)
		for _, s := range []string{
			c + "/x", "/" + c + "/evil.example", "/a" + c + "b", "/a?q=" + c, "/a#" + c,
			"/" + enc + "/evil.example", "/a" + enc + "b", "/a?q=" + enc,
			"/" + strings.ReplaceAll(enc, "%", "%25") + "/evil.example",
		} {
			if auth.IsSameSitePath(s) {
				t.Errorf("IsSameSitePath(%q) accepted control U+%04X", s, r)
			}
		}
	}
}

// pctEncode percent-encodes every byte of s.
func pctEncode(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		b.WriteByte('%')
		b.WriteByte(hex[s[i]>>4])
		b.WriteByte(hex[s[i]&0xf])
	}
	return b.String()
}

// TestIsSameSitePath_LengthAndEncoding: MaxReturnURLLength bytes pass, one
// more does not, and invalid UTF-8, raw or after decoding, is refused.
func TestIsSameSitePath_LengthAndEncoding(t *testing.T) {
	limit := "/" + strings.Repeat("a", auth.MaxReturnURLLength-1)
	if !auth.IsSameSitePath(limit) {
		t.Fatal("a path of exactly MaxReturnURLLength bytes must pass")
	}
	if auth.IsSameSitePath(limit + "a") {
		t.Fatal("a path over MaxReturnURLLength must be refused")
	}
	for _, s := range []string{"/\xff", "/a\xc0\xafb", "/%FF", "/%C0%AF", "/%25C0%25AF"} {
		if auth.IsSameSitePath(s) {
			t.Errorf("IsSameSitePath(%q) accepted invalid UTF-8", s)
		}
	}
}

// TestTrustsReturnURL_PathVectors: TrustsReturnURL takes exactly the paths
// IsSameSitePath takes, so every flow (an OAuth callback, a magic link, a
// password reset) holds the same floor; trusted absolute URLs still pass,
// and the character floor applies to them too.
//
//ds:def id=testtrustsreturnurl-pathvectors-vmgcefxz
func TestTrustsReturnURL_PathVectors(t *testing.T) {
	a, err := newAuth(auth.WithPlugins(newTestPlugin()), auth.WithTrustedOrigins("https://app.example.com", "https://*.example.org", "myapp://"))
	if err != nil {
		t.Fatal(err)
	}
	v := loadReturnPathVectors(t)
	for _, s := range v.Accept {
		if !a.TrustsReturnURL(s) {
			t.Errorf("TrustsReturnURL(%q) = false, want true", s)
		}
	}
	for _, s := range v.Refuse {
		if a.TrustsReturnURL(s) {
			t.Errorf("TrustsReturnURL(%q) = true, want false", s)
		}
	}
	for _, ok := range []string{"https://app.example.com/a?b=c#d", "https://x.example.org/", "myapp://signed-in", "HTTPS://app.example.com/"} {
		if !a.TrustsReturnURL(ok) {
			t.Errorf("TrustsReturnURL(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{
		"https://app.example.com/a\tb", "https://app.example.com\t.evil.example/", "https://app.example.com/\u0085",
		"https://evil.example\uff0f.example.org/", "https://evil.example\u2215x.example.org/", "https://app.example.com/a b",
		"https://app.example.com\\@evil.example/", "https://app.example.com/" + strings.Repeat("a", auth.MaxReturnURLLength),
		"myapp://x\u200b", "javascript:alert(1)//https://app.example.com/",
	} {
		if a.TrustsReturnURL(bad) {
			t.Errorf("TrustsReturnURL(%q) = true, want false", bad)
		}
	}
}

// TestTrustsReturnURL_NoOriginCheckKeepsCharacterFloor: WithoutOriginCheck
// takes any destination, but never a control character, whitespace or a
// backslash, which guard the Location header rather than pick a site.
func TestTrustsReturnURL_NoOriginCheckKeepsCharacterFloor(t *testing.T) {
	a, err := newAuth(auth.WithPlugins(newTestPlugin()), auth.WithoutOriginCheck())
	if err != nil {
		t.Fatal(err)
	}
	if !a.TrustsReturnURL("https://anywhere.example/x") || !a.TrustsReturnURL("/x") {
		t.Fatal("WithoutOriginCheck must accept any plain destination")
	}
	for _, bad := range []string{"", "/\t/x", "/x\r\nSet-Cookie: a=b", "/\\x", "/a b", "/\u0085", "/\u200b"} {
		if a.TrustsReturnURL(bad) {
			t.Errorf("WithoutOriginCheck: TrustsReturnURL(%q) = true, want false", bad)
		}
	}
}

// TestReturnPathVectors_OneCopy: oidcclient, a module with no dependency on
// this one, keeps a byte-for-byte copy of the vectors for its own floor.
func TestReturnPathVectors_OneCopy(t *testing.T) {
	core, err := os.ReadFile(returnPathVectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	copyOf, err := os.ReadFile("oidcclient/" + returnPathVectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(core, copyOf) {
		t.Fatalf("oidcclient/%s differs from %s: copy it over", returnPathVectorsFile, returnPathVectorsFile)
	}
}
