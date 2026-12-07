package integration

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/ldap"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/auth/plugin/phone"
	"github.com/ubgo/auth/plugin/sso"
	"github.com/ubgo/auth/plugin/sso/ssotest"
)

// methodNoticeSubject is the English subject of auth.PurposeSignInMethodAdded.
const methodNoticeSubject = "A new way to sign in was added to your account"

// methodNotices are the sign-in method notices mailed to addr.
func methodNotices(e *env, a *auth.Auth, addr string) []email.Mail {
	var out []email.Mail
	for _, m := range e.mail.To(a, addr) {
		if m.Subject == methodNoticeSubject {
			out = append(out, m)
		}
	}
	return out
}

// smsNotices are the sign-in method notices texted to number.
func smsNotices(e *env, a *auth.Auth, number string) []string {
	a.WaitDeliveries()
	e.sms.mu.Lock()
	defer e.sms.mu.Unlock()
	var out []string
	for _, text := range e.sms.sent[number] {
		if strings.Contains(text, "A new way to sign in was added") {
			out = append(out, text)
		}
	}
	return out
}

// TestMethodNotice_AddressAndNumber: alice (a verified address and a
// verified number) is told on both when an address is added and verified
// to her account, and on her address when a number is; the new address or
// number itself gets no notice; the text names what was added, the device
// and the address it came from. Her own sign-up verification told nobody,
// since she had nothing verified yet.
func TestMethodNotice_AddressAndNumber(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw, ph := e.emailPlugin(email.Multiple()), e.passwordPlugin(), e.phonePlugin(phone.Login(), phone.Multiple())
		a := e.newAuth(t, nil, em, pw, ph)
		up := signUpVerified(t, e, a, pw, em)
		if n := methodNotices(e, a, alice); len(n) != 0 {
			t.Fatalf("the sign-up's own verification sent notices: %+v", n)
		}
		ctx := request(a, up.Token)
		const first, second = "+15550100100", "+15550100101"
		must0(t, ph.Add(ctx, first))
		must0(t, ph.Verify(ctx, first, e.sms.LastCode(t, a, first)))
		got := methodNotices(e, a, alice)
		if len(got) != 1 || !strings.Contains(got[0].Text, "the phone number "+first) || !strings.Contains(got[0].Text, "Device: test\n") {
			t.Fatalf("notice of the first number = %+v", got)
		}
		if n := smsNotices(e, a, first); len(n) != 0 {
			t.Fatalf("the added number was told about itself: %v", n)
		}

		const bob = "bob@example.com"
		must0(t, em.Add(ctx, bob))
		must[email.VerifyResult](t)(em.Verify(anon(a), e.mail.LastToken(t, a, bob)))
		if got := methodNotices(e, a, alice); len(got) != 2 || !strings.Contains(got[1].Text, "the email address "+bob) {
			t.Fatalf("notices to alice after an address = %+v", got)
		}
		if n := smsNotices(e, a, first); len(n) != 1 || !strings.Contains(n[0], bob) {
			t.Fatalf("notices to the verified number = %v", n)
		}
		if n := methodNotices(e, a, bob); len(n) != 0 {
			t.Fatalf("the added address was told about itself: %+v", n)
		}

		// A number added but not verified is no way in yet: nobody is told.
		must0(t, ph.Add(ctx, second))
		if got := methodNotices(e, a, alice); len(got) != 2 {
			t.Fatalf("an unverified number sent a notice: %+v", got)
		}
	})
}

// TestMethodNotice_ProviderLink: a provider account linked to an existing
// account tells its verified identities, both when the signed-in user links
// it and when a sign-in links it by a matching verified address; a user the
// provider creates tells nobody.
func TestMethodNotice_ProviderLink(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw := e.emailPlugin(), e.passwordPlugin()
		alpha, beta, gamma := newTokensNative("alpha", "alice-at-alpha"), newTokensNative("beta", "alice-at-beta"), newTokensNative("gamma", "carol-at-gamma")
		beta.profile.Email, beta.profile.EmailVerified = alice, true
		gamma.profile.Email, gamma.profile.EmailVerified = "carol@example.com", true
		a := e.newAuth(t, nil, em, pw, oauth.New(oauth.WithProviders(alpha, beta, gamma)))
		up := signUpVerified(t, e, a, pw, em)

		b := &tokensBrowser{a: a, session: up.Token}
		if res, err := b.idToken("alpha", oauth.IDTokenRequest{IDToken: alpha.mint(), Link: true}); err != nil || !res.Linked {
			t.Fatalf("link = %+v %v", res, err)
		}
		got := methodNotices(e, a, alice)
		if len(got) != 1 || !strings.Contains(got[0].Text, "a alpha account") {
			t.Fatalf("notice of the link = %+v", got)
		}

		if _, err := (&tokensBrowser{a: a}).idToken("beta", oauth.IDTokenRequest{IDToken: beta.mint()}); err != nil {
			t.Fatalf("sign-in linked by address: %v", err)
		}
		if got := methodNotices(e, a, alice); len(got) != 2 || !strings.Contains(got[1].Text, "a beta account ("+alice+")") {
			t.Fatalf("notice of the link by address = %+v", got)
		}

		if res, err := (&tokensBrowser{a: a}).idToken("gamma", oauth.IDTokenRequest{IDToken: gamma.mint()}); err != nil || !res.Created {
			t.Fatalf("sign-up through gamma = %+v %v", res, err)
		}
		if n := methodNotices(e, a, "carol@example.com"); len(n) != 0 {
			t.Fatalf("a new user was told about their own first account: %+v", n)
		}
	})
}

// TestMethodNotice_SSOLink: an IdP account linked to an existing account
// tells its verified identities, both when a trusted provider links it by
// the matching verified address and when the app's resolve hook links it;
// the next sign-in through the linked account tells nobody again, a link a
// provisioning hook refused (rolled back) tells nobody, and a user the
// provider creates tells nobody.
func TestMethodNotice_SSOLink(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		var linkTo string
		var refuse error
		w := c2Build(t, e, sso.TrustProviders(c2OIDC), sso.ProvisionUserOnEveryLogin(),
			sso.WithProvisionUser(func(context.Context, *auth.Call, sso.ProvisionEvent) error { return refuse }),
			sso.WithResolveUser(func(context.Context, *auth.Call, sso.ResolveInput) (sso.Decision, error) {
				if linkTo != "" {
					return sso.Decision{Action: sso.ResolveLink, UserID: linkTo}, nil
				}
				return sso.Decision{}, nil
			}))
		w.register(t, w.oidcRequest(c2OIDC))

		// Linked by the matching verified address (a trusted provider, its domain).
		ada, _ := identUser(t, w.a, c2Person)
		if res, err := w.oidcSignIn(t, sso.SignInRequest{ProviderID: c2OIDC}); err != nil || res.Created || res.User.ID != ada {
			t.Fatalf("link by address = %+v %v", res, err)
		}
		got := methodNotices(e, w.a, c2Person)
		if len(got) != 1 || !strings.Contains(got[0].Text, "a "+c2OIDC+" account ("+c2Person+")") || !strings.Contains(got[0].Text, "Device: test\n") {
			t.Fatalf("notice of the link by address = %+v", got)
		}
		if _, err := w.oidcSignIn(t, sso.SignInRequest{ProviderID: c2OIDC}); err != nil {
			t.Fatal(err)
		}
		if got := methodNotices(e, w.a, c2Person); len(got) != 1 {
			t.Fatalf("a sign-in through the linked account sent another notice: %+v", got)
		}

		// Linked by the app's resolve decision.
		const bobAddr = "bob@example.com"
		bob, _ := identUser(t, w.a, bobAddr)
		linkTo = bob
		w.oidc.Person = ssotest.Person{Subject: "sub-bob", Email: "bob@" + r31Domain, EmailVerified: true, Name: "Bob"}
		if res, err := w.oidcSignIn(t, sso.SignInRequest{ProviderID: c2OIDC}); err != nil || res.User.ID != bob {
			t.Fatalf("link by a resolve decision = %+v %v", res, err)
		}
		if got := methodNotices(e, w.a, bobAddr); len(got) != 1 || !strings.Contains(got[0].Text, "a "+c2OIDC+" account (bob@"+r31Domain+")") {
			t.Fatalf("notice of the link by a resolve decision = %+v", got)
		}

		// A link the provisioning hook refused rolled back: nobody is told.
		const carolAddr = "carol@example.com"
		carol, _ := identUser(t, w.a, carolAddr)
		linkTo, refuse = carol, errors.New("not provisioned upstream")
		w.oidc.Person = ssotest.Person{Subject: "sub-carol", Email: "carol@" + r31Domain, EmailVerified: true, Name: "Carol"}
		_, err := w.oidcSignIn(t, sso.SignInRequest{ProviderID: c2OIDC})
		c2Want(t, "a refused link", err, sso.ErrUserRejected)
		if got := methodNotices(e, w.a, carolAddr); len(got) != 0 {
			t.Fatalf("a rolled-back link sent a notice: %+v", got)
		}

		// A user the provider creates tells nobody.
		linkTo, refuse = "", nil
		const danAddr = "dan@" + r31Domain
		w.oidc.Person = ssotest.Person{Subject: "sub-dan", Email: danAddr, EmailVerified: true, Name: "Dan"}
		if res, err := w.oidcSignIn(t, sso.SignInRequest{ProviderID: c2OIDC}); err != nil || !res.Created {
			t.Fatalf("sign-up through the provider = %+v %v", res, err)
		}
		if got := methodNotices(e, w.a, danAddr); len(got) != 0 {
			t.Fatalf("a new user was told about their own first account: %+v", got)
		}
	})
}

// TestMethodNotice_LDAPLink: a directory account linked to an existing
// account by its verified address (LinkByDirectoryEmail) tells its verified
// identities; the next sign-in tells nobody again, a refused link (the
// default) tells nobody, and a user the directory creates tells nobody.
func TestMethodNotice_LDAPLink(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		dir := &fixedDirectory{entry: ldapEntry("uid=alice,ou=people,dc=acme,dc=example", "uuid-a", alice)}
		em, pw := e.emailPlugin(), e.passwordPlugin()
		lp := ldap.New(ldap.WithDirectory(dir), ldap.LinkByDirectoryEmail())
		a := e.newAuth(t, nil, em, pw, lp)
		up := signUpVerified(t, e, a, pw, em)
		if res, err := lp.SignIn(anon(a), "alice", "pw"); err != nil || !res.Linked || res.User.ID != up.User.ID {
			t.Fatalf("link = %+v %v", res, err)
		}
		got := methodNotices(e, a, alice)
		if len(got) != 1 || !strings.Contains(got[0].Text, "a directory account ("+alice+")") || !strings.Contains(got[0].Text, "Device: test\n") {
			t.Fatalf("notice of the link = %+v", got)
		}
		if _, err := lp.SignIn(anon(a), "alice", "pw"); err != nil {
			t.Fatal(err)
		}
		if got := methodNotices(e, a, alice); len(got) != 1 {
			t.Fatalf("a sign-in through the linked account sent another notice: %+v", got)
		}

		const carol = "carol@example.com"
		dir.entry = ldapEntry("uid=carol,ou=people,dc=acme,dc=example", "uuid-c", carol)
		if res, err := lp.SignIn(anon(a), "carol", "pw"); err != nil || !res.Created {
			t.Fatalf("sign-up through the directory = %+v %v", res, err)
		}
		if got := methodNotices(e, a, carol); len(got) != 0 {
			t.Fatalf("a new user was told about their own first account: %+v", got)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		dir := &fixedDirectory{entry: ldapEntry("uid=mallory,ou=people,dc=acme,dc=example", "uuid-m", alice)}
		em, pw := e.emailPlugin(), e.passwordPlugin()
		lp := ldap.New(ldap.WithDirectory(dir))
		a := e.newAuth(t, nil, em, pw, lp)
		signUpVerified(t, e, a, pw, em)
		if _, err := lp.SignIn(anon(a), "mallory", "pw"); !errors.Is(err, ldap.ErrAccountExists) {
			t.Fatalf("err = %v, want ErrAccountExists", err)
		}
		if got := methodNotices(e, a, alice); len(got) != 0 {
			t.Fatalf("a refused link sent a notice: %+v", got)
		}
	})
}

// TestMethodNotice_Off: WithoutSignInMethodNotices sends nothing, and a
// Quiet context (an import) sends nothing either.
func TestMethodNotice_Off(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw, ph := e.emailPlugin(), e.passwordPlugin(), e.phonePlugin(phone.Login())
		a := e.newAuth(t, []auth.Option{auth.WithoutSignInMethodNotices()}, em, pw, ph)
		if a.SignInMethodNotices() {
			t.Fatal("SignInMethodNotices under the option")
		}
		up := signUpVerified(t, e, a, pw, em)
		ctx := request(a, up.Token)
		must0(t, ph.Add(ctx, "+15550100100"))
		must0(t, ph.Verify(ctx, "+15550100100", e.sms.LastCode(t, a, "+15550100100")))
		if n := methodNotices(e, a, alice); len(n) != 0 {
			t.Fatalf("notices under WithoutSignInMethodNotices: %+v", n)
		}

		on := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin())
		if !on.SignInMethodNotices() {
			t.Fatal("notices are off by default")
		}
		u := must[auth.User](t)(on.CreateUser(context.Background(), auth.NewUser{Name: "Dan"}))
		must[auth.Identity](t)(on.CreateIdentity(context.Background(), auth.NewIdentity{UserID: u.ID, Kind: email.KindEmail, Raw: "dan@example.com", Verified: true}))
		if err := on.NotifySignInMethodAdded(auth.Quiet(context.Background()), u.ID, "", auth.SignInMethodAddedData{Method: "email", Value: "x@example.com"}); err != nil {
			t.Fatal(err)
		}
		if n := methodNotices(e, on, "dan@example.com"); len(n) != 0 {
			t.Fatalf("a Quiet context sent a notice: %+v", n)
		}
		if err := on.NotifySignInMethodAdded(context.Background(), u.ID, "", auth.SignInMethodAddedData{Method: "email", Value: "x@example.com"}); err != nil {
			t.Fatal(err)
		}
		if n := methodNotices(e, on, "dan@example.com"); len(n) != 1 || !strings.Contains(n[0].Text, "x@example.com") {
			t.Fatalf("Go call = %+v", n)
		}
	})
}

// TestMethodNotice_Faults: every database failure while the notice is
// prepared reaches the caller of the verify that triggered it.
func TestMethodNotice_Faults(t *testing.T) {
	sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error {
		em, pw, ph := e.emailPlugin(), e.passwordPlugin(), e.phonePlugin(phone.Login())
		a := e.newAuth(t, nil, em, pw, ph)
		up, err := pw.SignUp(anon(a), password.SignUpRequest{Identifier: alice, Password: secret})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := em.Verify(anon(a), e.mail.LastToken(t, a, alice)); err != nil {
			t.Fatal(err)
		}
		ctx := request(a, up.Token)
		if err := ph.Add(ctx, "+15550100100"); err != nil {
			t.Fatal(err)
		}
		code := e.sms.LastCode(t, a, "+15550100100")
		return func(context.Context) error {
			return ph.Verify(ctx, "+15550100100", code)
		}
	})
}

// TestMethodNotice_LDAPLinkFaults: every database failure while a directory
// link and its notice are made reaches the caller of the sign-in.
func TestMethodNotice_LDAPLinkFaults(t *testing.T) {
	sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error {
		dir := &fixedDirectory{entry: ldapEntry("uid=alice,ou=people,dc=acme,dc=example", "uuid-a", alice)}
		em, pw := e.emailPlugin(), e.passwordPlugin()
		lp := ldap.New(ldap.WithDirectory(dir), ldap.LinkByDirectoryEmail())
		a := e.newAuth(t, nil, em, pw, lp)
		if _, err := pw.SignUp(anon(a), password.SignUpRequest{Identifier: alice, Password: secret}); err != nil {
			t.Fatal(err)
		}
		if _, err := em.Verify(anon(a), e.mail.LastToken(t, a, alice)); err != nil {
			t.Fatal(err)
		}
		return func(context.Context) error {
			_, err := lp.SignIn(anon(a), "alice", "pw")
			return err
		}
	})
}
