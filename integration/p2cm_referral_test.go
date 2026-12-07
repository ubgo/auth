package integration

import (
	"context"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/referral"
)

// A referral is recorded only for a self sign-up: an organization owner
// who adds members by address with her own Referral-Code header creates
// users credited to nobody, while a person signing up with the header is
// credited. A remembered cookie whose code no longer exists is ignored
// rather than failing the sign-up. AttributeWhen replaces the rule.
func TestReferral_OnlySelfSignUpsAreAttributed(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw := e.emailPlugin(), e.passwordPlugin()
		rf := referral.New()
		org := organization.New(organization.AddByAddress())
		a := e.newAuth(t, nil, em, pw, rf, org)
		mallory := signUpVerified(t, e, a, pw, em)
		code := must[referral.Dashboard](t)(rf.MyDashboard(request(a, mallory.Token))).Code
		o := must[organization.Org](t)(org.Create(request(a, mallory.Token), organization.CreateRequest{Name: "Mal", Slug: "mal"}))
		hdr := map[string]string{referral.ReferralHeader: code}
		for _, addr := range []string{"x1@example.com", "x2@example.com"} {
			if _, err := org.AddMemberByAddress(p3Req(a, mallory.Token, "203.0.113.30", hdr, nil), organization.AddByAddressRequest{OrgID: o.ID, Email: addr, Role: organization.RoleMember}); err != nil {
				t.Fatal(err)
			}
		}
		if got := must[referral.Dashboard](t)(rf.MyDashboard(request(a, mallory.Token))).Stats.Total; got != 0 {
			t.Fatalf("add-member with a referral header credited %d referrals", got)
		}
		if _, err := p3SignUp(a, pw, "bob@example.com", "Bob", hdr, nil); err != nil {
			t.Fatal(err)
		}
		if got := must[referral.Dashboard](t)(rf.MyDashboard(request(a, mallory.Token))).Stats.Total; got != 1 {
			t.Fatalf("a self sign-up with the header: %d referrals, want 1", got)
		}
		if _, err := p3SignUp(a, pw, "carol@example.com", "Carol", nil, map[string]string{referral.CookieName: "ZZZZZZZZ"}); err != nil {
			t.Fatalf("a stale referral cookie blocked a sign-up: %v", err)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw := e.emailPlugin(), e.passwordPlugin()
		rf := referral.New(referral.AttributeWhen(func(context.Context, auth.User) bool { return true }))
		org := organization.New(organization.AddByAddress())
		a := e.newAuth(t, nil, em, pw, rf, org)
		mallory := signUpVerified(t, e, a, pw, em)
		code := must[referral.Dashboard](t)(rf.MyDashboard(request(a, mallory.Token))).Code
		o := must[organization.Org](t)(org.Create(request(a, mallory.Token), organization.CreateRequest{Name: "Mal", Slug: "mal"}))
		if _, err := org.AddMemberByAddress(p3Req(a, mallory.Token, "203.0.113.30", map[string]string{referral.ReferralHeader: code}, nil), organization.AddByAddressRequest{OrgID: o.ID, Email: "x1@example.com", Role: organization.RoleMember}); err != nil {
			t.Fatal(err)
		}
		if got := must[referral.Dashboard](t)(rf.MyDashboard(request(a, mallory.Token))).Stats.Total; got != 1 {
			t.Fatalf("AttributeWhen(always): %d referrals, want 1", got)
		}
	})
}
