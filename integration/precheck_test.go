package integration

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/captcha"
	"github.com/ubgo/auth/plugin/password"
)

// A check that calls another service runs before the operation's
// transaction opens (OperationHook.Precheck): inside it, each call would
// hold a pool connection for the provider's whole round trip, and a flood of
// bot requests, which is what a captcha exists to shed, would exhaust the
// pool and stall every other request.

// TestPrecheck_RunsBeforeTheTransactionAndBeforeHooks: a Precheck sees the
// decoded input, holds no connection, runs before every Before hook, and
// its error refuses the call before anything is written.
func TestPrecheck_RunsBeforeTheTransactionAndBeforeHooks(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		var order []string
		var inUse int
		refuse := errors.New("refused by the precheck")
		hook := auth.OperationHook{
			Match: []auth.EndpointID{password.EndpointSignUp},
			Precheck: func(_ context.Context, c *auth.Call) error {
				order = append(order, "precheck")
				inUse = e.db.Stats().InUse
				if in, ok := c.Input.(password.SignUpRequest); !ok || in.Identifier == "" {
					t.Errorf("precheck input = %#v", c.Input)
				}
				if c.Input.(password.SignUpRequest).Identifier == "mallory@example.com" {
					return refuse
				}
				return nil
			},
			Before: func(context.Context, *auth.Call) error { order = append(order, "before"); return nil },
		}
		em, pw := e.emailPlugin(), e.passwordPlugin()
		a := e.newAuth(t, []auth.Option{auth.WithOperationHooks(hook)}, em, pw)
		if _, err := pw.SignUp(anon(a), password.SignUpRequest{Identifier: "ada@example.com", Password: secret}); err != nil {
			t.Fatal(err)
		}
		if strings.Join(order, ",") != "precheck,before" || inUse != 0 {
			t.Fatalf("order = %v, connections in use during the precheck = %d; want precheck,before and 0", order, inUse)
		}
		if _, err := pw.SignUp(anon(a), password.SignUpRequest{Identifier: "mallory@example.com", Password: secret}); !errors.Is(err, refuse) {
			t.Fatalf("a refusing precheck = %v", err)
		}
		if _, err := a.FindIdentity(context.Background(), "email", "mallory@example.com", false); !errors.Is(err, auth.ErrIdentityNotFound) {
			t.Fatalf("a refused sign-up wrote its identity: %v", err)
		}
	})
}

// TestCaptcha_VerifiesOutsideTheTransaction: the provider is asked while no
// pool connection is held by the call.
func TestCaptcha_VerifiesOutsideTheTransaction(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		inUse := -1
		cp := captcha.New(captcha.VerifierFunc(func(_ context.Context, token, _ string) error {
			inUse = e.db.Stats().InUse
			if token != "solved" {
				return captcha.ErrFailed
			}
			return nil
		}))
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), cp)
		h := authhttp.Handler(a, authhttp.Prefix("/auth"))
		req := httptest.NewRequest(http.MethodPost, "/auth/password/sign-up", strings.NewReader(`{"identifier":"ada@example.com","password":"`+secret+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", testBaseURL)
		req.Header.Set(captcha.TokenHeader, "solved")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("sign-up with an accepted token: %d %s", rec.Code, rec.Body.String())
		}
		if inUse != 0 {
			t.Fatalf("the provider was asked with %d pool connections in use, want 0 (outside the transaction)", inUse)
		}
	})
}
