package auth_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
)

// expiryApp is an Auth on a clock the test moves, whose echo hook signs the
// cookie "state" with the value and expiry the test sets, and records what
// SignedCookie reads.
type expiryApp struct {
	a       *auth.Auth
	p       *testPlugin
	now     time.Time
	sign    string
	expires time.Time
	value   string
	ok      bool
}

func newExpiryApp(t *testing.T) *expiryApp {
	t.Helper()
	ea := &expiryApp{now: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)}
	ea.p = newTestPlugin(auth.OperationHook{Match: []auth.EndpointID{opEcho}, Before: func(_ context.Context, c *auth.Call) error {
		ea.value, ea.ok = c.SignedCookie("state")
		if ea.sign == "" {
			return nil
		}
		return c.SetSignedCookie("state", ea.sign, ea.expires)
	}})
	a, err := auth.New(auth.WithBaseURL(trustedOrigin), auth.WithPlugins(ea.p),
		auth.WithSecret([]byte(strings.Repeat("s", 32))), auth.WithClock(func() time.Time { return ea.now }))
	if err != nil {
		t.Fatal(err)
	}
	ea.a = a
	return ea
}

// read presents value as the "state" cookie and returns what SignedCookie
// read.
func (ea *expiryApp) read(t *testing.T, value string) (string, bool) {
	t.Helper()
	ea.sign = ""
	ctx := ea.a.WithRequest(context.Background(), auth.Request{Transport: auth.TransportHTTP, Client: auth.Client{Origin: trustedOrigin}, Cookie: cookieJar(map[string]string{"state": value})})
	if _, err := ea.p.echo.Call(ctx, echoIn{}); err != nil {
		t.Fatal(err)
	}
	return ea.value, ea.ok
}

// signNow signs value with expiresAt and returns the cookie's value.
func (ea *expiryApp) signNow(t *testing.T, value string, expiresAt time.Time) string {
	t.Helper()
	ea.sign, ea.expires = value, expiresAt
	ctx := ea.a.WithRequest(context.Background(), auth.Request{Transport: auth.TransportHTTP, Client: auth.Client{Origin: trustedOrigin}, Cookie: cookieJar(nil)})
	if _, err := ea.p.echo.Call(ctx, echoIn{}); err != nil {
		t.Fatal(err)
	}
	for _, e := range auth.RequestEffects(ctx) {
		if e.Kind == auth.EffectCookie && e.Name == "state" {
			return e.Value
		}
	}
	t.Fatal("no signed cookie recorded")
	return ""
}

// TestSignedCookie_CarriesItsExpiry: the expiry a plugin gives
// SetSignedCookie is signed into the value, so SignedCookie refuses the
// value once that instant has passed by the server's clock, even when the
// browser kept the cookie or the value was copied and replayed later, and
// the client cannot move the expiry. A zero expiry (a deletion) never
// verifies, a value of the earlier format (no signed expiry) is refused, and
// only the canonical decimal expiry SetSignedCookie writes is read.
func TestSignedCookie_CarriesItsExpiry(t *testing.T) {
	ea := newExpiryApp(t)
	exp := ea.now.Add(10 * time.Minute)
	signed := ea.signNow(t, "logout-state", exp)
	enc, rest, _ := strings.Cut(signed, ".")
	expPart, mac, _ := strings.Cut(rest, ".")
	if expPart != strconv.FormatInt(exp.Unix(), 10) || strings.Contains(signed, "logout-state") {
		t.Fatalf("signed value %q", signed)
	}

	if v, ok := ea.read(t, signed); !ok || v != "logout-state" {
		t.Fatalf("within its expiry: %q %v", v, ok)
	}
	ea.now = exp.Add(-time.Second)
	if _, ok := ea.read(t, signed); !ok {
		t.Fatal("refused a second before its expiry")
	}
	for _, at := range []time.Time{exp, exp.Add(time.Hour), exp.Add(30 * 24 * time.Hour)} {
		ea.now = at
		if v, ok := ea.read(t, signed); ok {
			t.Fatalf("replayed at %s, %s after its expiry: read %q", at, at.Sub(exp), v)
		}
	}

	// The client cannot move the expiry: a later one breaks the MAC.
	ea.now = exp.Add(time.Minute)
	later := enc + "." + strconv.FormatInt(exp.Add(time.Hour).Unix(), 10) + "." + mac
	if _, ok := ea.read(t, later); ok {
		t.Fatal("a moved expiry verified")
	}

	// A zero expiry deletes the cookie, and its value never verifies.
	ea.now = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	if _, ok := ea.read(t, ea.signNow(t, "gone", time.Time{})); ok {
		t.Fatal("a value signed with a zero expiry verified")
	}

	// Only the canonical expiry is read: a leading zero or sign is refused
	// before the MAC, which covers the canonical form.
	fresh := ea.signNow(t, "x", ea.now.Add(time.Hour))
	fEnc, fRest, _ := strings.Cut(fresh, ".")
	fExp, fMAC, _ := strings.Cut(fRest, ".")
	for _, bad := range []string{fEnc + ".0" + fExp + "." + fMAC, fEnc + ".+" + fExp + "." + fMAC, fEnc + "." + fMAC, fEnc + ".." + fMAC} {
		if _, ok := ea.read(t, bad); ok {
			t.Fatalf("%q verified", bad)
		}
	}
	if v, ok := ea.read(t, fresh); !ok || v != "x" {
		t.Fatalf("the canonical value: %q %v", v, ok)
	}

	// A value of the earlier format, signed by the same key with no expiry
	// in its MAC, is refused: it would otherwise verify forever.
	key, err := ea.a.Config().DeriveKey(auth.KeyLabelCookies)
	if err != nil {
		t.Fatal(err)
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(auth.KeyLabelCookies + "\x00state\x00logout-state"))
	legacy := base64.RawURLEncoding.EncodeToString([]byte("logout-state")) + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
	if _, ok := ea.read(t, legacy); ok {
		t.Fatal("a value of the earlier format verified")
	}
	// Nor can an earlier MAC be recut into this format: a value signed
	// before as "<expiry>\x00foo" covered the same bytes the new format
	// would sign for expiry and "foo" without the format's own label.
	future := strconv.FormatInt(ea.now.Add(time.Hour).Unix(), 10)
	m = hmac.New(sha256.New, key)
	m.Write([]byte(auth.KeyLabelCookies + "\x00state\x00" + future + "\x00foo"))
	recut := base64.RawURLEncoding.EncodeToString([]byte("foo")) + "." + future + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
	if _, ok := ea.read(t, recut); ok {
		t.Fatal("an earlier-format MAC recut into this format verified")
	}
}

// TestNew_WarnsOnStatelessWithoutRevocations: stateless sessions without a
// revocation list are allowed, but their sign-out only clears the cookie, so
// New says so at every start, naming the option that closes the gap. With a
// list, or with sessions in a store, nothing is logged about it.
func TestNew_WarnsOnStatelessWithoutRevocations(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	p := auth.WithPlugins(newTestPlugin())
	_, log := logged(t, p, auth.WithStatelessSessions(key))
	if !strings.Contains(log, "level=WARN") || !strings.Contains(log, auth.WarnStatelessWithoutRevocations) || !strings.Contains(auth.WarnStatelessWithoutRevocations, "WithSessionRevocations") {
		t.Fatalf("no start-up warning: %q", log)
	}
	if _, log := logged(t, p, auth.WithStatelessSessions(key), auth.WithSessionRevocations(auth.NewMemorySessionRevocations())); strings.Contains(log, auth.WarnStatelessWithoutRevocations) {
		t.Fatalf("warned with a revocation list: %q", log)
	}
	if _, log := logged(t, p); strings.Contains(log, auth.WarnStatelessWithoutRevocations) {
		t.Fatalf("warned with stored sessions: %q", log)
	}
}
