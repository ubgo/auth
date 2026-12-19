package integration

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/oauth"
)

// Checking a provider (oauth.ProviderChecks, EndpointCheck): an admin runs
// the sign-in round trip to see that a provider's settings work; the
// callback exchanges the code and reads the profile, records the outcome and
// lands back, signing nobody in, creating nobody, linking nothing and keeping
// no token, whoever the provider account belongs to.

// checks keeps the recorded outcomes.
type checks struct {
	mu  sync.Mutex
	got []oauth.CheckResult
}

// checks is also the app's Checker: allow decides, RecordCheck keeps.
type checker struct {
	*checks
	allow func(c *auth.Call) error
}

func (k checker) AllowCheck(_ context.Context, c *auth.Call) error { return k.allow(c) }

func (k checker) RecordCheck(ctx context.Context, res oauth.CheckResult) error {
	return k.record(ctx, res)
}

func (r *checks) record(_ context.Context, res oauth.CheckResult) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, res)
	return nil
}

func (r *checks) all() []oauth.CheckResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]oauth.CheckResult(nil), r.got...)
}

// checkStart begins a check in b and keeps the flow binding.
func (b *tokensBrowser) checkStart(in oauth.CheckRequest) (oauth.StartResult, error) {
	ctx := b.ctx()
	res, err := tokensInvoke[oauth.StartResult](ctx, b.a, oauth.EndpointCheck, in)
	if err != nil {
		return res, err
	}
	for _, ef := range auth.RequestEffects(ctx) {
		if ef.Kind == auth.EffectBindFlow {
			b.flow = ef.Token
		}
	}
	return res, nil
}

// errAdminsOnly is the app's refusal of a non-admin.
var errAdminsOnly = auth.NewError("app.admins_only", 403, "Only admins check providers.")

// checkEnv: providers alpha and beta; Ann signed in with alpha and allowed
// to check (the allow function names her), Bob signed in with beta and not.
func checkEnv(t *testing.T, e *env) (a *auth.Auth, alpha *tokensProvider, ann, bob *tokensBrowser, rec *checks, annID string) {
	t.Helper()
	alpha = &tokensProvider{name: "alpha", profile: oauth.Profile{Subject: "ann-at-alpha", Email: "ann@example.com", EmailVerified: true}}
	beta := &tokensProvider{name: "beta", profile: oauth.Profile{Subject: "bob-at-beta", Email: "bob@example.com", EmailVerified: true}}
	rec = &checks{}
	var admin string
	allow := func(c *auth.Call) error {
		if c.User.ID != admin {
			return errAdminsOnly
		}
		return nil
	}
	a = e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(alpha, beta), oauth.ProviderChecks(checker{checks: rec, allow: allow})))
	ann, annRes := tokensSignIn(t, a, "alpha")
	admin = annRes.User.ID
	bob, _ = tokensSignIn(t, a, "beta")
	return a, alpha, ann, bob, rec, annRes.User.ID
}

// TestOAuthCheck_PassesWithoutSigningAnyoneIn: a check that comes back with
// an account nobody has (and then with Bob's) records a pass with the
// address, lands on the page with oauthCheck=passed beside its own query,
// issues no session, creates and links nobody, and leaves Ann's session as
// it was; the state is single use.
func TestOAuthCheck_PassesWithoutSigningAnyoneIn(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		a, alpha, ann, _, rec, annID := checkEnv(t, e)
		users := p2Users(t, e)
		before := must[[]auth.Session](t)(a.Sessions(context.Background(), annID))
		for _, prof := range []oauth.Profile{
			{Subject: "stranger-at-alpha", Email: "carol@example.com", EmailVerified: true},
			{Subject: "bob-at-beta-as-alpha", Email: "bob@example.com", EmailVerified: true},
		} {
			alpha.profile = prof
			res, err := ann.checkStart(oauth.CheckRequest{Provider: "alpha", ReturnTo: "/app/settings?tab=sign-in"})
			if err != nil {
				t.Fatal(err)
			}
			if u, _ := url.Parse(res.URL); u.Query().Get("state") != ann.flow.Reveal() {
				t.Fatalf("start URL %q", res.URL)
			}
			state := ann.flow
			ctx := ann.ctx()
			out, err := tokensInvoke[oauth.CallbackResult](ctx, a, oauth.CallbackEndpoint("alpha"), oauth.CallbackRequest{Code: "the-code", State: state.Reveal()})
			if err != nil {
				t.Fatal(err)
			}
			if out.Token != "" || out.Created || out.Linked || issuedSession(ctx) {
				t.Fatalf("a check signed in, created or linked: %+v", out)
			}
			if out.RedirectTo != "/app/settings?oauthCheck=passed&tab=sign-in" {
				t.Fatalf("landing %q", out.RedirectTo)
			}
			ann.flow = state
			if _, err := tokensInvoke[oauth.CallbackResult](ann.ctx(), a, oauth.CallbackEndpoint("alpha"), oauth.CallbackRequest{Code: "the-code", State: state.Reveal()}); !errors.Is(err, oauth.ErrStateInvalid) {
				t.Fatalf("replayed check: %v", err)
			}
		}
		if n := p2Users(t, e); n != users {
			t.Fatalf("users %d, want %d", n, users)
		}
		accs := must[[]oauth.Account](t)(oauthPlugin(t, a).Accounts(context.Background(), annID))
		if len(accs) != 1 || accs[0].Provider != "alpha" {
			t.Fatalf("Ann's accounts %+v", accs)
		}
		after := must[[]auth.Session](t)(a.Sessions(context.Background(), annID))
		if len(after) != 1 || after[0].ID != before[0].ID {
			t.Fatalf("Ann's sessions %+v", after)
		}
		got := rec.all()
		if len(got) != 2 || !got[0].OK || got[0].Email != "carol@example.com" || !got[0].EmailVerified || got[0].UserID != annID || got[0].Provider != "alpha" || got[0].At.IsZero() {
			t.Fatalf("recorded %+v", got)
		}
	})
}

// TestOAuthCheck_Failures: the provider refusing at its page, and an
// exchange that fails, are recorded with the provider's words and land on
// the page that asked with ?error=; nothing is signed in.
func TestOAuthCheck_Failures(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		a, alpha, ann, _, rec, _ := checkEnv(t, e)
		if _, err := ann.checkStart(oauth.CheckRequest{Provider: "alpha", ReturnTo: "/app/settings"}); err != nil {
			t.Fatal(err)
		}
		ctx := ann.ctx()
		_, err := tokensInvoke[oauth.CallbackResult](ctx, a, oauth.CallbackEndpoint("alpha"), oauth.CallbackRequest{State: ann.flow.Reveal(), Error: "invalid_client", ErrorDescription: "The OAuth client was not found."})
		if !errors.Is(err, oauth.ErrProviderDenied) {
			t.Fatalf("provider refusal: %v", err)
		}
		if loc := redirectOf(ctx); !strings.HasPrefix(loc, "/app/settings?error="+oauth.ErrProviderDenied.Code) {
			t.Fatalf("refusal landed on %q", loc)
		}
		alpha.fail = errors.New("oauth2: cannot fetch token: 401 Unauthorized: invalid_client")
		if _, err := ann.checkStart(oauth.CheckRequest{Provider: "alpha", ReturnTo: "/app/settings"}); err != nil {
			t.Fatal(err)
		}
		_, err = tokensInvoke[oauth.CallbackResult](ann.ctx(), a, oauth.CallbackEndpoint("alpha"), oauth.CallbackRequest{Code: "c", State: ann.flow.Reveal()})
		if !errors.Is(err, oauth.ErrProviderFailed) {
			t.Fatalf("failed exchange: %v", err)
		}
		got := rec.all()
		if len(got) != 2 || got[0].OK || got[0].Code != oauth.ErrProviderDenied.Code || got[0].Message != "invalid_client: The OAuth client was not found." ||
			got[1].OK || got[1].Code != oauth.ErrProviderFailed.Code || got[1].Message != "oauth2: cannot fetch token: 401 Unauthorized: invalid_client" {
			t.Fatalf("recorded %+v", got)
		}
	})
}

// TestOAuthCheck_Refusals: someone the app does not allow, an impersonation
// session, a provider nobody set up and a signed-out caller cannot start a
// check; a check's callback on another session is refused before the
// exchange and records nothing; a plain sign-in's refusal records nothing.
func TestOAuthCheck_Refusals(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		a, alpha, ann, bob, rec, annID := checkEnv(t, e)
		if _, err := bob.checkStart(oauth.CheckRequest{Provider: "alpha"}); !errors.Is(err, errAdminsOnly) {
			t.Fatalf("not allowed: %v", err)
		}
		if _, err := ann.checkStart(oauth.CheckRequest{Provider: "gamma"}); !errors.Is(err, oauth.ErrCheckUnknownProvider) {
			t.Fatalf("unknown provider: %v", err)
		}
		anon := &tokensBrowser{a: a}
		if _, err := anon.checkStart(oauth.CheckRequest{Provider: "alpha"}); !errors.Is(err, auth.ErrSignedOut) {
			t.Fatalf("signed out: %v", err)
		}
		// Started by Ann; the state carried into Bob's browser.
		if _, err := ann.checkStart(oauth.CheckRequest{Provider: "alpha"}); err != nil {
			t.Fatal(err)
		}
		// An exchange would fail with ErrProviderFailed: the refusal must
		// come before it, from the state check.
		bob.flow = ann.flow
		alpha.fail = errors.New("exchanged")
		if _, err := tokensInvoke[oauth.CallbackResult](bob.ctx(), a, oauth.CallbackEndpoint("alpha"), oauth.CallbackRequest{Code: "c", State: bob.flow.Reveal()}); !errors.Is(err, errAdminsOnly) {
			t.Fatalf("callback on Bob's session: %v", err)
		}
		// The same with Ann signed in again elsewhere: allowed, another
		// session.
		if _, err := ann.checkStart(oauth.CheckRequest{Provider: "alpha"}); err != nil {
			t.Fatal(err)
		}
		_, tok, err := a.CreateSession(context.Background(), annID, auth.Client{})
		if err != nil {
			t.Fatal(err)
		}
		other2 := &tokensBrowser{a: a, session: tok, flow: ann.flow}
		if _, err := tokensInvoke[oauth.CallbackResult](other2.ctx(), a, oauth.CallbackEndpoint("alpha"), oauth.CallbackRequest{Code: "c", State: other2.flow.Reveal()}); !errors.Is(err, oauth.ErrStateInvalid) {
			t.Fatalf("callback on Ann's other session: %v", err)
		}
		// An admin acting as Ann (impersonation) checks nothing.
		_, itok, err := a.CreateImpersonationSession(context.Background(), annID, annID, auth.Client{}, 0)
		if err != nil {
			t.Fatal(err)
		}
		imp := &tokensBrowser{a: a, session: itok}
		if _, err := imp.checkStart(oauth.CheckRequest{Provider: "alpha"}); !errors.Is(err, oauth.ErrCheckRefused) {
			t.Fatalf("impersonation: %v", err)
		}
		// A plain sign-in the provider refuses records nothing.
		other := &tokensBrowser{a: a}
		if err := other.start("alpha", oauth.StartRequest{}); err != nil {
			t.Fatal(err)
		}
		if _, err := other.callback("alpha", oauth.CallbackRequest{State: other.flow.Reveal(), Error: "access_denied"}); !errors.Is(err, oauth.ErrProviderDenied) {
			t.Fatal(err)
		}
		if got := rec.all(); len(got) != 0 {
			t.Fatalf("recorded %+v", got)
		}
	})
}

// TestOAuthCheck_OffByDefault: without ProviderChecks there is no check
// operation, and Check answers ErrCheckRefused.
func TestOAuthCheck_OffByDefault(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		alpha := &tokensProvider{name: "alpha", profile: oauth.Profile{Subject: "s"}}
		p := oauth.New(oauth.WithProviders(alpha))
		a := e.newAuth(t, nil, p)
		if _, ok := a.Operation(oauth.EndpointCheck); ok {
			t.Fatal("the check operation exists without ProviderChecks")
		}
		if _, err := p.Check(context.Background(), oauth.CheckRequest{Provider: "alpha"}); !errors.Is(err, oauth.ErrCheckRefused) {
			t.Fatal(err)
		}
	})
}

// redirectOf is the redirect the call in ctx asked for, "" for none.
func redirectOf(ctx context.Context) string {
	for _, ef := range auth.RequestEffects(ctx) {
		if ef.Kind == auth.EffectRedirect {
			return ef.URL
		}
	}
	return ""
}
