package integration

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/password"
)

// TestAuditAnonymousRefusals_BogusCallbacksAndRealSignIns: with AllSignIns
// on, 200 forged OAuth callbacks from one address leave at most the default
// bound (plus one) rows in audit_events, where each used to write one; a
// forged callback from another address is still recorded, and so are a real
// person's OAuth sign-in and a wrong password at her address.
func TestAuditAnonymousRefusals_BogusCallbacksAndRealSignIns(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		alpha := &tokensProvider{name: "alpha", profile: oauth.Profile{Subject: "a-1", Email: alice, EmailVerified: true}}
		em, pw := e.emailPlugin(), e.passwordPlugin()
		au := audit.New(audit.AllSignIns())
		a := e.newAuth(t, nil, em, pw, oauth.New(oauth.WithProviders(alpha)), au)
		owner := signUpVerified(t, e, a, pw, em)
		ctx := context.Background()
		callback := oauth.CallbackEndpoint("alpha")
		refused := func() int64 {
			t.Helper()
			n := int64(0)
			pg := must[audit.Page](t)(au.Events(ctx, audit.Query{Op: callback, Limit: audit.MaxPageSize}))
			for _, ev := range pg.Events {
				if !ev.OK {
					n++
				}
			}
			return n
		}

		const flood = 200
		for range flood {
			if _, err := tokensInvoke[oauth.CallbackResult](fromIP(a, "198.51.100.23"), a, callback, oauth.CallbackRequest{Code: "x", State: "forged"}); err == nil {
				t.Fatal("a forged callback was accepted")
			}
		}
		got := refused()
		if got < 1 || got > audit.DefaultAnonymousRefusalLimit+1 {
			t.Fatalf("%d forged callbacks from one address wrote %d rows, want at most %d", flood, got, audit.DefaultAnonymousRefusalLimit+1)
		}
		if _, err := tokensInvoke[oauth.CallbackResult](fromIP(a, "192.0.2.80"), a, callback, oauth.CallbackRequest{Code: "x", State: "forged"}); err == nil {
			t.Fatal("a forged callback was accepted")
		}
		if n := refused(); n != got+1 {
			t.Fatalf("another address: %d refused rows, want %d", n, got+1)
		}

		// A refusal by a per-account rate rule comes after the input was
		// decoded, so it is recorded (one rate_limit_exceeded event per
		// window, and the refusal itself); a flood of them is bounded too.
		for range flood {
			_, _ = pw.Forgot(fromIP(a, "198.51.100.44"), "nobody@example.com")
		}
		limited := must[audit.Page](t)(au.Events(ctx, audit.Query{Op: password.EndpointForgot, Limit: audit.MaxPageSize}))
		byCode := map[string]int{}
		for _, ev := range limited.Events {
			byCode[ev.Code]++
		}
		if n := byCode[auth.ErrRateLimited.Code]; n < 1 || n > audit.DefaultAnonymousRefusalLimit+1 {
			t.Fatalf("%d rate-limited refusals wrote %d rows, want at most %d (%v)", flood, n, audit.DefaultAnonymousRefusalLimit+1, byCode)
		}

		// Alice signs in for real and mistypes her password once.
		_, res := tokensSignIn(t, a, "alpha")
		if res.User.ID != owner.User.ID {
			t.Fatalf("sign-in = %+v", res)
		}
		if _, err := pw.SignIn(anon(a), password.SignInRequest{Identifier: alice, Password: "wrong"}); !errors.Is(err, password.ErrInvalidCredentials) {
			t.Fatal(err)
		}
		signedIn := must[audit.Page](t)(au.Events(ctx, audit.Query{Op: callback, UserID: owner.User.ID}))
		if len(signedIn.Events) != 1 || !signedIn.Events[0].OK {
			t.Fatalf("alice's sign-in: %+v", signedIn.Events)
		}
		wrong := must[audit.Page](t)(au.Events(ctx, audit.Query{Op: password.EndpointSignIn, Identifier: alice}))
		if len(wrong.Events) != 1 || wrong.Events[0].OK || wrong.Events[0].Code != password.ErrInvalidCredentials.Code {
			t.Fatalf("alice's wrong password: %+v", wrong.Events)
		}
	})
}

// refusingPlugin has one public mutation that always refuses, with no rate
// rule of its own, so the only counter its refusals touch is the audit
// plugin's bound.
type refusingPlugin struct{ op *auth.Op[struct{}, auth.Done] }

// errRefused is refusingPlugin's answer.
var errRefused = auth.NewError("acme.refused", 400, "Refused.")

func newRefusingPlugin() *refusingPlugin {
	return &refusingPlugin{op: auth.Define(auth.OpInfo{ID: "acme.refuse", Kind: auth.Mutation, Require: auth.Public, Path: "/refuse"},
		func(context.Context, *auth.Call, struct{}) (auth.Done, error) { return auth.Done{}, errRefused })}
}

func (p *refusingPlugin) Name() string                 { return "acme" }
func (p *refusingPlugin) Operations() []auth.Operation { return []auth.Operation{p.op} }

// TestAuditAnonymousRefusals_DBRateStoreInsideAnAppTxOnAPoolOfOne: a
// refusal's row and the bound's count are written once the transaction in
// ctx has ended, so refusals made inside an app's own a.Tx on a pool of one
// connection answer instead of waiting for a second connection the
// transaction holds, the bound holds on the database rate store, and the
// rows survive the app's rollback, bounded or not; outside a transaction the
// same store bounds them too.
func TestAuditAnonymousRefusals_DBRateStoreInsideAnAppTxOnAPoolOfOne(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		e.db.SetMaxOpenConns(1)
		for _, tc := range []struct {
			name        string
			opt         audit.Option
			inTx, plain string
			want        int
		}{
			{"bounded", audit.AnonymousRefusals(2, time.Minute), "203.0.113.61", "203.0.113.62", 2},
			{"unbounded", audit.UnboundedAnonymousRefusals(), "203.0.113.71", "203.0.113.72", 5},
		} {
			stub := newRefusingPlugin()
			au := audit.New(tc.opt)
			a, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithClock(e.clock.Now), auth.WithDBRateStore(),
				auth.WithPlugins(e.emailPlugin(), e.passwordPlugin(), stub, au))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = a.Close() })
			if _, err := a.Migrate(context.Background()); err != nil {
				t.Fatal(err)
			}
			for range 5 {
				done := make(chan error, 1)
				go func() {
					done <- a.Tx(fromIP(a, tc.inTx), func(ctx context.Context, _ *sql.Tx) error {
						_, err := stub.op.Call(ctx, struct{}{})
						return err
					})
				}()
				select {
				case err := <-done:
					if !errors.Is(err, errRefused) {
						t.Fatalf("%s: inside a.Tx: %v", tc.name, err)
					}
				case <-time.After(10 * time.Second):
					t.Fatalf("%s: a refusal inside an app's transaction did not answer on a pool of one", tc.name)
				}
			}
			for range 5 {
				if _, err := stub.op.Call(fromIP(a, tc.plain), struct{}{}); !errors.Is(err, errRefused) {
					t.Fatal(err)
				}
			}
			pg := must[audit.Page](t)(au.Events(context.Background(), audit.Query{Op: "acme.refuse", Limit: audit.MaxPageSize}))
			perIP := map[string]int{}
			for _, ev := range pg.Events {
				perIP[ev.IP]++
			}
			if perIP[tc.inTx] != tc.want || perIP[tc.plain] != tc.want {
				t.Fatalf("%s: rows per address = %v, want %d for %s and %s", tc.name, perIP, tc.want, tc.inTx, tc.plain)
			}
		}
	})
}
