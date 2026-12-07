package integration

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/deviceauth"
)

// An impersonation session can neither claim nor approve a device code:
// approving would hand the device a full session of the user, unmarked
// and outliving the impersonation's short lifetime. The poller never gets
// a session.
func TestDeviceAuth_ImpersonationCannotApprove(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		dp := deviceauth.New()
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), dp)
		ctx := context.Background()
		alice := must[auth.User](t)(a.CreateUser(ctx, auth.NewUser{}))
		admin := must[auth.User](t)(a.CreateUser(ctx, auth.NewUser{}))
		_, impTok, err := a.CreateImpersonationSession(ctx, alice.ID, admin.ID, auth.Client{}, 30*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		code := must[deviceauth.CodeResult](t)(dp.Code(anon(a), deviceauth.CodeRequest{ClientID: "cli"}))
		if _, err := dp.Verify(request(a, impTok), code.UserCode); !errors.Is(err, auth.ErrImpersonationRefused) {
			t.Fatalf("verify (claim) from impersonation: %v", err)
		}
		if err := dp.Approve(request(a, impTok), code.UserCode); !errors.Is(err, auth.ErrImpersonationRefused) {
			t.Fatalf("approve from impersonation: %v", err)
		}
		if err := dp.Deny(request(a, impTok), code.UserCode); !errors.Is(err, auth.ErrImpersonationRefused) {
			t.Fatalf("deny from impersonation: %v", err)
		}
		e.clock.Advance(10 * time.Second)
		if res, err := dp.Token(anon(a), deviceauth.TokenRequest{GrantType: deviceauth.GrantType, DeviceCode: code.DeviceCode, ClientID: "cli"}); err == nil || res.AccessToken != "" {
			t.Fatalf("the poller got a session: %+v %v", res, err)
		}
		// alice herself still approves.
		_, aliceTok, err := a.CreateSession(ctx, alice.ID, auth.Client{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := dp.Verify(request(a, aliceTok), code.UserCode); err != nil {
			t.Fatal(err)
		}
		if err := dp.Approve(request(a, aliceTok), code.UserCode); err != nil {
			t.Fatalf("alice approves: %v", err)
		}
	})
}

// approve and deny are bounded like verify and give one answer for an
// unknown code, a live unclaimed one and one another user claimed, so
// they are no better a user-code oracle than verify.
func TestDeviceAuth_ApproveIsNoCodeOracle(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		dp := deviceauth.New()
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), dp)
		ctx := context.Background()
		bob := must[auth.User](t)(a.CreateUser(ctx, auth.NewUser{}))
		carol := must[auth.User](t)(a.CreateUser(ctx, auth.NewUser{}))
		_, bobTok, _ := a.CreateSession(ctx, bob.ID, auth.Client{})
		_, carolTok, _ := a.CreateSession(ctx, carol.ID, auth.Client{})
		unclaimed := must[deviceauth.CodeResult](t)(dp.Code(anon(a), deviceauth.CodeRequest{ClientID: "cli"}))
		claimed := must[deviceauth.CodeResult](t)(dp.Code(anon(a), deviceauth.CodeRequest{ClientID: "cli"}))
		if _, err := dp.Verify(request(a, carolTok), claimed.UserCode); err != nil {
			t.Fatal(err)
		}
		for name, code := range map[string]string{"unknown": "ZZZZZZZZ", "live, unclaimed": unclaimed.UserCode, "claimed by carol": claimed.UserCode} {
			if err := dp.Approve(request(a, bobTok), code); !errors.Is(err, deviceauth.ErrInvalidUserCode) {
				t.Fatalf("approve of a %s code: %v, want ErrInvalidUserCode", name, err)
			}
		}
		limited := 0
		for i := 0; i < 40; i++ {
			if err := dp.Approve(request(a, bobTok), "ZZZZZZZZ"); errors.Is(err, auth.ErrRateLimited) {
				limited++
			}
		}
		if limited < 30 {
			t.Fatalf("40 unknown-code approves from one address: %d limited", limited)
		}
		denied := 0
		for i := 0; i < 10; i++ {
			if err := dp.Deny(request(a, carolTok), "ZZZZZZZZ"); errors.Is(err, auth.ErrRateLimited) {
				denied++
			}
		}
		if denied == 0 {
			t.Fatal("deny is not rate limited")
		}
	})
}
