package integration

import (
	"testing"

	"github.com/ubgo/auth/plugin/emailchallenge"
)

// Number matching: under CrossDevice the asking page shows a number and an
// approval from another device must repeat it. Without it, a person who got
// a sign-in mail they did not ask for (an attacker started it for their
// address) signed the attacker in with one click on Confirm.

// TestEmailChallenge_CrossDeviceApproveNeedsMatch: a confirm without the
// number, or with a wrong one, cancels the challenge and signs nobody in;
// the right number approves; the asking browser itself needs no number;
// WithoutNumberMatch and SameDevice show none.
func TestEmailChallenge_CrossDeviceApproveNeedsMatch(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw, ec := e.emailPlugin(), e.passwordPlugin(), emailchallenge.New()
		a := e.newAuth(t, nil, em, pw, ec)
		signUpVerified(t, e, a, pw, em)
		attacker := p3Req(a, "", "203.0.113.66", nil, nil)
		victim := p3Req(a, "", "198.51.100.2", nil, nil)

		for _, guess := range []string{"", "x"} {
			st := must[emailchallenge.Result](t)(ec.Start(attacker, alice, ""))
			if len(st.Match) != emailchallenge.MatchDigits {
				t.Fatalf("start = %+v, want a %d-digit match", st, emailchallenge.MatchDigits)
			}
			link := e.mail.LastToken(t, a, alice)
			if cx := must[emailchallenge.ContextResult](t)(ec.Context(victim, link)); !cx.NeedsMatch || cx.State != emailchallenge.StateNeedsConfirmation {
				t.Fatalf("context = %+v, want needs-confirmation with needsMatch", cx)
			}
			if guess == "x" {
				guess = wrongMatch(st.Match)
			}
			if ap := must[emailchallenge.Result](t)(ec.ApproveWithMatch(victim, link, guess)); ap.State != emailchallenge.StateCancelled {
				t.Fatalf("approve with %q = %+v, want cancelled", guess, ap)
			}
			if p := must[emailchallenge.Result](t)(ec.Poll(attacker, st.PollToken.Token())); p.State != emailchallenge.StateExpired || p.Token != "" {
				t.Fatalf("the asker's poll after a wrong number = %+v, want expired", p)
			}
		}

		st := must[emailchallenge.Result](t)(ec.Start(attacker, alice, ""))
		if p := must[emailchallenge.Result](t)(ec.Poll(attacker, st.PollToken.Token())); p.Match != st.Match {
			t.Fatalf("a pending poll shows %q, start showed %q", p.Match, st.Match)
		}
		if ap := must[emailchallenge.Result](t)(ec.ApproveWithMatch(victim, e.mail.LastToken(t, a, alice), st.Match)); ap.State != emailchallenge.StateApproved {
			t.Fatalf("approve with the number = %+v", ap)
		}
		if p := must[emailchallenge.Result](t)(ec.Poll(attacker, st.PollToken.Token())); p.State != emailchallenge.StateCompleted {
			t.Fatalf("poll after the right number = %+v", p)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw, ec := e.emailPlugin(), e.passwordPlugin(), emailchallenge.New(emailchallenge.WithoutNumberMatch())
		a := e.newAuth(t, nil, em, pw, ec)
		signUpVerified(t, e, a, pw, em)
		st := must[emailchallenge.Result](t)(ec.Start(anon(a), alice, ""))
		if st.Match != "" {
			t.Fatalf("WithoutNumberMatch shows %q", st.Match)
		}
		if ap := must[emailchallenge.Result](t)(ec.Approve(anon(a), e.mail.LastToken(t, a, alice))); ap.State != emailchallenge.StateApproved {
			t.Fatalf("approve under WithoutNumberMatch = %+v", ap)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw, ec := e.emailPlugin(), e.passwordPlugin(), emailchallenge.New(emailchallenge.WithLinkMode(emailchallenge.SameDevice))
		a := e.newAuth(t, nil, em, pw, ec)
		signUpVerified(t, e, a, pw, em)
		if st := must[emailchallenge.Result](t)(ec.Start(anon(a), alice, "")); st.Match != "" {
			t.Fatalf("SameDevice shows %q", st.Match)
		}
	})
}

// wrongMatch is a match number other than m.
func wrongMatch(m string) string {
	if m == "00" {
		return "01"
	}
	return "00"
}
