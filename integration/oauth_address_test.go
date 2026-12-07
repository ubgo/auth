package integration

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/invite"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/password"
)

// addressLog collects what the OnAddressChange hooks heard, and whether
// each ran with no transaction open (so a row it writes survives a
// refusal).
type addressLog struct {
	mu       sync.Mutex
	events   []oauth.AddressChangeEvent
	inTx     []bool
	hookAuth *auth.Auth
}

func (l *addressLog) hook(ctx context.Context, _ *auth.Call, ev oauth.AddressChangeEvent) error {
	conn, err := l.hookAuth.Conn(ctx)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, ev)
	l.inTx = append(l.inTx, conn != l.hookAuth.DB())
	return nil
}

func (l *addressLog) take() ([]oauth.AddressChangeEvent, []bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	evs, tx := l.events, l.inTx
	l.events, l.inTx = nil, nil
	return evs, tx
}

// addressAccount is the one account of user at provider.
func addressAccount(t *testing.T, p *oauth.Plugin, a *auth.Auth, userID string) oauth.Account {
	t.Helper()
	accs := must[[]oauth.Account](t)(p.Accounts(context.Background(), userID))
	if len(accs) != 1 {
		t.Fatalf("accounts of %s = %+v, want one", userID, accs)
	}
	return accs[0]
}

// TestOAuthAddressChange_DefaultSignsIn: without an option a linked
// subject signs its user in whatever address it brings, and nothing is
// recorded, as before.
func TestOAuthAddressChange_DefaultSignsIn(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		alpha := &tokensProvider{name: "alpha", profile: oauth.Profile{Subject: "a-1", Email: alice, EmailVerified: true}}
		op := oauth.New(oauth.WithProviders(alpha))
		a := e.newAuth(t, nil, e.emailPlugin(), op)
		_, first := tokensSignIn(t, a, "alpha")
		alpha.profile.Email = "renamed@example.com"
		_, again := tokensSignIn(t, a, "alpha")
		if again.User.ID != first.User.ID {
			t.Fatalf("returning subject reached %s, want %s", again.User.ID, first.User.ID)
		}
		if acc := addressAccount(t, op, a, first.User.ID); acc.Email != alice {
			t.Fatalf("recorded address = %q, want the link's %q unchanged", acc.Email, alice)
		}
	})
}

// TestOAuthAddressChange_Refused: under RefuseAddressChange a returning
// subject with another address is refused with its own code, no session is
// issued, the hook hears of it outside the transaction with both
// addresses, and after the operator records the new address it signs in.
// A change of letter case or spaces, and an address the provider
// withholds, are not changes.
func TestOAuthAddressChange_Refused(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		log := &addressLog{}
		alpha := &tokensProvider{name: "alpha", profile: oauth.Profile{Subject: "a-1", Email: alice, EmailVerified: true}}
		op := oauth.New(oauth.WithProviders(alpha), oauth.RefuseAddressChange(), oauth.OnAddressChange(log.hook))
		a := e.newAuth(t, nil, e.emailPlugin(), op)
		log.hookAuth = a
		_, first := tokensSignIn(t, a, "alpha")
		if evs, _ := log.take(); len(evs) != 0 {
			t.Fatalf("a sign-up reported changes: %+v", evs)
		}

		alpha.profile.Email = "  ALICE@Example.com "
		tokensSignIn(t, a, "alpha")
		alpha.profile.Email = ""
		tokensSignIn(t, a, "alpha")
		if evs, _ := log.take(); len(evs) != 0 {
			t.Fatalf("case, spaces or a withheld address reported as changes: %+v", evs)
		}

		alpha.profile.Email, alpha.profile.EmailVerified = "renamed@example.com", true
		b := &tokensBrowser{a: a}
		tokensMust(t, b.start("alpha", oauth.StartRequest{}))
		res, err := b.finish("alpha")
		if !errors.Is(err, oauth.ErrAddressChanged) || auth.ErrorOf(err).Code != "oauth.address_changed" {
			t.Fatalf("changed address: %v", err)
		}
		if res.Token != "" || b.session != "" {
			t.Fatalf("a refused sign-in issued a session")
		}
		evs, inTx := log.take()
		if len(evs) != 1 {
			t.Fatalf("events = %+v, want one", evs)
		}
		acc := addressAccount(t, op, a, first.User.ID)
		want := oauth.AddressChangeEvent{Provider: "alpha", Subject: "a-1", AccountID: acc.ID, UserID: first.User.ID,
			Previous: alice, Current: "renamed@example.com", CurrentVerified: true, Refused: true}
		if evs[0] != want {
			t.Fatalf("event = %+v, want %+v", evs[0], want)
		}
		if inTx[0] {
			t.Fatalf("the hook ran inside the flow's transaction")
		}
		if acc.Email != alice {
			t.Fatalf("a refusal recorded %q", acc.Email)
		}

		// The operator confirms the change.
		if err := op.SetAccountEmail(context.Background(), acc.ID, "renamed@example.com"); err != nil {
			t.Fatal(err)
		}
		if _, again := tokensSignIn(t, a, "alpha"); again.User.ID != first.User.ID {
			t.Fatalf("after the operator's change the account reached %s", again.User.ID)
		}
		if evs, _ := log.take(); len(evs) != 0 {
			t.Fatalf("a confirmed address reported a change: %+v", evs)
		}
		if err := op.SetAccountEmail(context.Background(), "acc_missing", "x@example.com"); !errors.Is(err, oauth.ErrNotLinked) {
			t.Fatalf("SetAccountEmail of an unknown account: %v", err)
		}
		if err := op.SetAccountEmail(context.Background(), acc.ID, " "); !errors.Is(err, oauth.ErrNotLinked) {
			t.Fatalf("SetAccountEmail with no address: %v", err)
		}
	})
}

// TestOAuthAddressChange_LinkFlowConfirms: the signed-in owner linking the
// same provider account again confirms its new address.
func TestOAuthAddressChange_LinkFlowConfirms(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		log := &addressLog{}
		alpha := &tokensProvider{name: "alpha", profile: oauth.Profile{Subject: "a-1", Email: alice, EmailVerified: true}}
		op := oauth.New(oauth.WithProviders(alpha), oauth.RefuseAddressChange(), oauth.OnAddressChange(log.hook))
		a := e.newAuth(t, nil, e.emailPlugin(), op)
		log.hookAuth = a
		b, first := tokensSignIn(t, a, "alpha")
		alpha.profile.Email = "renamed@example.com"
		if linked := tokensLink(t, b, "alpha"); !linked.Linked || linked.User.ID != first.User.ID {
			t.Fatalf("link = %+v", linked)
		}
		evs, _ := log.take()
		if len(evs) != 1 || evs[0].Refused || !evs[0].Recorded || evs[0].Current != "renamed@example.com" {
			t.Fatalf("events = %+v, want one recorded change", evs)
		}
		if acc := addressAccount(t, op, a, first.User.ID); acc.Email != "renamed@example.com" {
			t.Fatalf("recorded address = %q", acc.Email)
		}
		tokensSignIn(t, a, "alpha")
	})
}

// TestOAuthAddressChange_ReportOnly: OnAddressChange alone lets the change
// through, reports it once and records the new address; RefuseAddressChange
// with a provider name holds only that provider.
func TestOAuthAddressChange_ReportOnly(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		log := &addressLog{}
		alpha := &tokensProvider{name: "alpha", profile: oauth.Profile{Subject: "a-1", Email: alice, EmailVerified: true}}
		beta := &tokensProvider{name: "beta", profile: oauth.Profile{Subject: "b-1", Email: "bob@example.com", EmailVerified: true}}
		op := oauth.New(oauth.WithProviders(alpha, beta), oauth.RefuseAddressChange("beta"), oauth.OnAddressChange(log.hook))
		a := e.newAuth(t, nil, e.emailPlugin(), op)
		log.hookAuth = a
		_, first := tokensSignIn(t, a, "alpha")
		alpha.profile.Email = "renamed@example.com"
		if _, again := tokensSignIn(t, a, "alpha"); again.User.ID != first.User.ID {
			t.Fatalf("report-only change reached %s", again.User.ID)
		}
		evs, inTx := log.take()
		if len(evs) != 1 || evs[0].Refused || !evs[0].Recorded || evs[0].Previous != alice || inTx[0] {
			t.Fatalf("events = %+v (in tx %v), want one recorded change outside the transaction", evs, inTx)
		}
		tokensSignIn(t, a, "alpha")
		if evs, _ := log.take(); len(evs) != 0 {
			t.Fatalf("the recorded address reported again: %+v", evs)
		}

		tokensSignIn(t, a, "beta")
		beta.profile.Email = "robert@example.com"
		b := &tokensBrowser{a: a}
		tokensMust(t, b.start("beta", oauth.StartRequest{}))
		if _, err := b.finish("beta"); !errors.Is(err, oauth.ErrAddressChanged) {
			t.Fatalf("beta is held to RefuseAddressChange: %v", err)
		}
	})
}

// TestOAuthAddressChange_HookRefusalRollsBack: a change let through in a
// call a ValidateProfile hook then refuses is reported as neither refused
// nor recorded, and the account keeps its address.
func TestOAuthAddressChange_HookRefusalRollsBack(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		log := &addressLog{}
		errNo := auth.NewError("app.no", http.StatusForbidden, "No.")
		var refuse bool
		alpha := &tokensProvider{name: "alpha", profile: oauth.Profile{Subject: "a-1", Email: alice, EmailVerified: true}}
		op := oauth.New(oauth.WithProviders(alpha), oauth.OnAddressChange(log.hook),
			oauth.ValidateProfile(func(_ context.Context, _ *auth.Call, ev oauth.ProfileEvent) error {
				if refuse {
					if ev.LinkedEmail != alice {
						t.Errorf("LinkedEmail = %q, want %q", ev.LinkedEmail, alice)
					}
					return errNo
				}
				return nil
			}))
		a := e.newAuth(t, nil, e.emailPlugin(), op)
		log.hookAuth = a
		_, first := tokensSignIn(t, a, "alpha")
		alpha.profile.Email, refuse = "renamed@example.com", true
		b := &tokensBrowser{a: a}
		tokensMust(t, b.start("alpha", oauth.StartRequest{}))
		if _, err := b.finish("alpha"); !errors.Is(err, errNo) {
			t.Fatalf("hook refusal: %v", err)
		}
		evs, _ := log.take()
		if len(evs) != 1 || evs[0].Refused || evs[0].Recorded {
			t.Fatalf("events = %+v, want one change neither refused nor recorded", evs)
		}
		if acc := addressAccount(t, op, a, first.User.ID); acc.Email != alice {
			t.Fatalf("a rolled-back call recorded %q", acc.Email)
		}
	})
}

// TestOAuthAddressChange_Reauthentication: a re-authentication with a
// changed address is refused under RefuseAddressChange.
func TestOAuthAddressChange_Reauthentication(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		alpha := &tokensProvider{name: "alpha", profile: oauth.Profile{Subject: "a-1", Email: alice, EmailVerified: true}}
		op := oauth.New(oauth.WithProviders(alpha), oauth.RefuseAddressChange())
		a := e.newAuth(t, nil, e.emailPlugin(), op)
		b, _ := tokensSignIn(t, a, "alpha")
		alpha.profile.Email = "renamed@example.com"
		if _, err := b.reauthStart(oauth.ReauthenticateRequest{Provider: "alpha"}); err != nil {
			t.Fatalf("reauth start: %v", err)
		}
		if _, _, err := b.reauthFinish("alpha"); !errors.Is(err, oauth.ErrAddressChanged) {
			t.Fatalf("reauthentication with a changed address: %v", err)
		}
	})
}

// TestOAuthNoImplicitLinking_RefusalReachesTheHook: a new subject whose
// verified address belongs to an existing user is refused, the hook sees
// ActionLinkRefused with that user, and a hook's own error replaces the
// code; a new subject whose address nobody holds still signs up, an
// invited one included.
func TestOAuthNoImplicitLinking_RefusalReachesTheHook(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw := e.emailPlugin(), e.passwordPlugin()
		errReused := auth.NewError("app.address_reused", http.StatusForbidden, "This address belonged to someone else.")
		var seen []oauth.ProfileEvent
		var answer error
		alpha := &tokensProvider{name: "alpha", profile: oauth.Profile{Subject: "a-new", Email: alice, EmailVerified: true}}
		iv := invite.New(invite.Required(), invite.AnyMemberInvites())
		op := oauth.New(oauth.WithProviders(alpha), oauth.NoImplicitLinking(),
			oauth.ValidateProfile(func(_ context.Context, _ *auth.Call, ev oauth.ProfileEvent) error {
				seen = append(seen, ev)
				if ev.Action == oauth.ActionLinkRefused {
					return answer
				}
				return nil
			}))
		a := e.newAuth(t, nil, em, pw, iv, op)
		_, ictx := p3Inviter(t, a, "Ines")
		owner := signUpVerifiedInvited(t, e, a, pw, em, iv, ictx)

		b := &tokensBrowser{a: a}
		tokensMust(t, b.start("alpha", oauth.StartRequest{}))
		if _, err := b.finish("alpha"); !errors.Is(err, oauth.ErrAccountExists) {
			t.Fatalf("a new subject with an existing user's address: %v", err)
		}
		if len(seen) != 1 || seen[0].Action != oauth.ActionLinkRefused || seen[0].UserID != owner.User.ID || seen[0].Profile.Email != alice {
			t.Fatalf("hook saw %+v, want ActionLinkRefused for %s", seen, owner.User.ID)
		}
		answer = errReused
		tokensMust(t, b.start("alpha", oauth.StartRequest{}))
		if _, err := b.finish("alpha"); !errors.Is(err, errReused) {
			t.Fatalf("the hook's own error must replace the code: %v", err)
		}
		if accs := must[[]oauth.Account](t)(op.Accounts(context.Background(), owner.User.ID)); len(accs) != 0 {
			t.Fatalf("a refused subject was linked: %+v", accs)
		}

		// An invited address with no user yet signs up.
		cr := must[invite.Created](t)(iv.Create(ictx, invite.Request{}))
		alpha.profile = oauth.Profile{Subject: "a-invited", Email: "carol@example.com", EmailVerified: true}
		ib := &inviteBrowser{tokensBrowser: tokensBrowser{a: a}, token: cr.Token.Reveal()}
		tokensMust(t, ib.start("alpha"))
		res, err := ib.finish("alpha")
		if err != nil || !res.Created {
			t.Fatalf("invited sign-up under NoImplicitLinking = %+v, %v", res, err)
		}
		if seen[len(seen)-1].Action != oauth.ActionSignUp {
			t.Fatalf("last hook action = %q, want sign_up", seen[len(seen)-1].Action)
		}
		// Without the invite the same kind of sign-up is refused, so the
		// invite really carried it.
		alpha.profile = oauth.Profile{Subject: "a-stranger", Email: "dave@example.com", EmailVerified: true}
		sb := &tokensBrowser{a: a}
		tokensMust(t, sb.start("alpha", oauth.StartRequest{}))
		if _, err := sb.finish("alpha"); !errors.Is(err, invite.ErrRequired) {
			t.Fatalf("uninvited sign-up: %v", err)
		}
	})
}

// signUpVerifiedInvited is signUpVerified under invite.Required: alice
// signs up with an invite from ictx's user.
func signUpVerifiedInvited(t *testing.T, e *env, a *auth.Auth, pw *password.Plugin, em *email.Plugin, iv *invite.Plugin, ictx context.Context) password.SignInResult {
	t.Helper()
	a.WaitDeliveries()
	cr := must[invite.Created](t)(iv.Create(ictx, invite.Request{}))
	hdr := map[string]string{invite.InviteHeader: cr.Token.Reveal()}
	res, err := p3SignUp(a, pw, aliceRaw, "Alice", hdr, nil)
	if err != nil {
		t.Fatalf("invited sign up: %v", err)
	}
	if _, err := em.Verify(anon(a), e.mail.LastToken(t, a, alice)); err != nil {
		t.Fatalf("verify: %v", err)
	}
	return res
}

// inviteBrowser is a tokensBrowser whose requests carry an invite token in
// the invite header, as an invited person's browser does.
type inviteBrowser struct {
	tokensBrowser
	token string
}

func (b *inviteBrowser) ctx() context.Context {
	req := auth.Request{
		Transport: auth.TransportHTTP, Flow: b.flow,
		Client: auth.Client{IP: "203.0.113.7", UserAgent: "test", Origin: testBaseURL},
		Header: func(name string) string {
			if name == invite.InviteHeader {
				return b.token
			}
			return ""
		},
	}
	return b.a.WithRequest(context.Background(), req)
}

func (b *inviteBrowser) start(provider string) error {
	ctx := b.ctx()
	res, err := tokensInvoke[oauth.StartResult](ctx, b.a, oauth.StartEndpoint(provider), oauth.StartRequest{})
	if err != nil {
		return err
	}
	for _, ef := range auth.RequestEffects(ctx) {
		if ef.Kind == auth.EffectBindFlow {
			b.flow = ef.Token
		}
	}
	if u, err := url.Parse(res.URL); err != nil || u.Query().Get("state") != b.flow.Reveal() {
		return errors.New("start URL does not carry the bound state")
	}
	return nil
}

func (b *inviteBrowser) finish(provider string) (oauth.CallbackResult, error) {
	return tokensInvoke[oauth.CallbackResult](b.ctx(), b.a, oauth.CallbackEndpoint(provider), oauth.CallbackRequest{Code: "the-code", State: b.flow.Reveal()})
}

// TestOAuthAddressChange_Faults: every database call of a sign-in that
// records a changed address, and of SetAccountEmail, reaches the caller
// when it fails.
func TestOAuthAddressChange_Faults(t *testing.T) {
	setup := func(t *testing.T, e *faultEnv) (*auth.Auth, *oauth.Plugin, *tokensProvider, oauth.CallbackResult) {
		alpha := &tokensProvider{name: "alpha", profile: oauth.Profile{Subject: "a-1", Email: alice, EmailVerified: true}}
		op := oauth.New(oauth.WithProviders(alpha),
			oauth.OnAddressChange(func(context.Context, *auth.Call, oauth.AddressChangeEvent) error { return nil }))
		a := e.newAuth(t, nil, e.emailPlugin(), op)
		_, res := tokensSignIn(t, a, "alpha")
		alpha.profile.Email = "renamed@example.com"
		return a, op, alpha, res
	}
	t.Run("sign-in", func(t *testing.T) {
		sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error {
			a, _, _, _ := setup(t, e)
			b := &tokensBrowser{a: a}
			tokensMust(t, b.start("alpha", oauth.StartRequest{}))
			return func(context.Context) error { _, err := b.finish("alpha"); return err }
		})
	})
	t.Run("set-account-email", func(t *testing.T) {
		sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error {
			a, op, _, res := setup(t, e)
			acc := addressAccount(t, op, a, res.User.ID)
			return func(ctx context.Context) error { return op.SetAccountEmail(ctx, acc.ID, "renamed@example.com") }
		})
	})
}
