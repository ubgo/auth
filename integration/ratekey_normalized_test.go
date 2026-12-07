package integration

import (
	"errors"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/emailchallenge"
	"github.com/ubgo/auth/plugin/magiclink"
	"github.com/ubgo/auth/plugin/phone"
)

// A per-identifier limit counts the identifier in the form the operation
// stores and compares (auth.KindIdentified): every spelling of one number or
// address shares one budget, and an app's own normalizer decides what is one
// value. Before, each spelling of a phone number got a budget of its own, so
// one number could be texted (or its one-time codes guessed) far past the
// limit, and under phone.WithNormalizer every number typed without "+"
// shared one empty key, so one caller locked every such user out.

// spellings of one number, each a different string.
var oneNumberSpelled = []string{"+15550100200", "+1 5550100200", "+1-555-0100200", "+1 (555) 0100200", "+1.555.0100200"}

// sendUntilRefused calls send with each value in turn and returns how many
// were accepted before the first auth.ErrRateLimited; any other error fails.
func sendUntilRefused(t *testing.T, values []string, send func(string) error) int {
	t.Helper()
	for i, v := range values {
		err := send(v)
		if errors.Is(err, auth.ErrRateLimited) {
			return i
		}
		if err != nil {
			t.Fatalf("send %q: %v", v, err)
		}
	}
	return len(values)
}

// TestRateIdentifier_PhoneSpellingsShareOneBudget: emailchallenge.start
// detects the kind and counts the normalized number; magiclink.send the
// same.
func TestRateIdentifier_PhoneSpellingsShareOneBudget(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		ec := emailchallenge.New()
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), e.phonePlugin(phone.Login(), phone.SignInWithCode()), ec)
		got := sendUntilRefused(t, oneNumberSpelled, func(v string) error {
			_, err := ec.Start(anon(a), v, "")
			return err
		})
		if got != 3 {
			t.Fatalf("emailchallenge.start accepted %d spellings of one number, want 3 (its per-identifier limit)", got)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		ml := magiclink.New()
		a := e.newAuth(t, nil, e.emailPlugin(email.WithNormalizer(dotless)), e.passwordPlugin(), ml)
		spelled := []string{"alice@example.com", "a.lice@example.com", "al.ice@example.com", " ALICE@example.com", "a.l.ice@example.com"}
		if got := sendUntilRefused(t, spelled, func(v string) error { return ml.Send(anon(a), v) }); got != 3 {
			t.Fatalf("magiclink.send accepted %d spellings of one address, want 3", got)
		}
	})
}

// dotless is an app normalizer that drops the dots of the local part, the
// way some mail providers treat them.
func dotless(raw string) (string, error) {
	v, err := email.Normalize(raw)
	if err != nil {
		return "", err
	}
	at := strings.LastIndexByte(v, '@')
	return strings.ReplaceAll(v[:at], ".", "") + v[at:], nil
}

// TestRateIdentifier_EmailCustomNormalizer: the email plugin's own routes
// count by the kind's normalizer, so an app's WithNormalizer folds the
// spellings it treats as one address into one budget.
func TestRateIdentifier_EmailCustomNormalizer(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em := e.emailPlugin(email.WithNormalizer(dotless))
		a := e.newAuth(t, nil, em, e.passwordPlugin())
		spelled := []string{"bob@example.com", "b.ob@example.com", "bo.b@example.com", "b.o.b@example.com"}
		if got := sendUntilRefused(t, spelled, func(v string) error { return em.Resend(anon(a), v) }); got != 3 {
			t.Fatalf("email.resend accepted %d spellings of one address, want 3", got)
		}
	})
}

// TestRateIdentifier_PhoneWithNormalizerKeysPerNumber: under WithNormalizer
// national numbers are keyed by the app's normalized value, so one
// number's spent budget does not lock another number out, and a "+" and a
// national spelling of one number share a budget.
func TestRateIdentifier_PhoneWithNormalizerKeysPerNumber(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		national := func(raw string) (string, error) {
			if strings.HasPrefix(strings.TrimSpace(raw), "+") {
				return phone.Normalize(raw)
			}
			return phone.Normalize("+1" + raw)
		}
		ph := e.phonePlugin(phone.Login(), phone.SignInWithCode(), phone.WithNormalizer(national))
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), ph)
		spelled := []string{"5550100300", "555 0100300", "+15550100300", "555-0100-300"}
		if got := sendUntilRefused(t, spelled, func(v string) error { return ph.SendCode(anon(a), v) }); got != 3 {
			t.Fatalf("phone.send-code accepted %d spellings of one number, want 3", got)
		}
		if err := ph.SendCode(anon(a), "5550100301"); err != nil {
			t.Fatalf("another national number after the first one's limit: %v", err)
		}
	})
}
