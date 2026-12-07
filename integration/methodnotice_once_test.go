package integration

import (
	"context"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/email"
)

// TestMethodNotice_EmailOnce: an address is a new way in once, so its
// verification tells the user's other identities once. A second verify link
// for the same address (one issued before a newer link spent the older ones,
// or by two sends at once) still verifies when clicked after the first, and
// tells nobody again; a link clicked after an admin verified the address
// (SetFor, which sends no notice) tells nobody either.
func TestMethodNotice_EmailOnce(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw := e.emailPlugin(email.Multiple()), e.passwordPlugin()
		a := e.newAuth(t, nil, em, pw)
		up := signUpVerified(t, e, a, pw, em)
		ctx := request(a, up.Token)

		const bob = "bob@example.com"
		must0(t, em.Add(ctx, bob))
		first := e.mail.LastToken(t, a, bob)
		idn := must[auth.Identity](t)(a.FindIdentity(context.Background(), email.KindEmail, bob, false))
		second := must[auth.Token](t)(a.IssueVerification(context.Background(), email.PurposeVerifyToken, idn.ID, email.DefaultVerifyTTL, ""))

		must[email.VerifyResult](t)(em.Verify(anon(a), first))
		if got := methodNotices(e, a, alice); len(got) != 1 || !strings.Contains(got[0].Text, "the email address "+bob) {
			t.Fatalf("notices after the first link = %+v", got)
		}
		if res, err := em.Verify(anon(a), second); err != nil || res.Email != bob {
			t.Fatalf("the second link = %+v %v", res, err)
		}
		if got := methodNotices(e, a, alice); len(got) != 1 {
			t.Fatalf("the second link of a verified address sent another notice: %+v", got)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw := e.emailPlugin(email.Multiple()), e.passwordPlugin()
		a := e.newAuth(t, nil, em, pw)
		up := signUpVerified(t, e, a, pw, em)
		ctx := request(a, up.Token)

		const bob = "bob@example.com"
		must0(t, em.Add(ctx, bob))
		link := e.mail.LastToken(t, a, bob)
		must0(t, em.SetFor(context.Background(), up.User.ID, bob, true))
		if res, err := em.Verify(anon(a), link); err != nil || res.Email != bob {
			t.Fatalf("the link after SetFor = %+v %v", res, err)
		}
		if got := methodNotices(e, a, alice); len(got) != 0 {
			t.Fatalf("a link of an address the admin verified sent a notice: %+v", got)
		}
	})
}
