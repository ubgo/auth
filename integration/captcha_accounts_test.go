package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/anonymous"
	"github.com/ubgo/auth/plugin/captcha"
	"github.com/ubgo/auth/plugin/passkey"
	"github.com/ubgo/auth/plugin/siwe"
)

// TestCaptcha_DefaultGuardsFreeAccountCreation: the routes a bot can create
// an account with at no cost are on the default list: a guest
// (anonymous.sign-in, whose session would otherwise reach email.add,
// phone.add and invite.create with no captcha), a passkey sign-up and a
// wallet sign-in. Over HTTP a guest is refused without a token and with a
// rejected one, and created with an accepted one; the Go API, the app's own
// code, is not checked; Unprotect takes the guest route off.
func TestCaptcha_DefaultGuardsFreeAccountCreation(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		const human = "solved"
		provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			_ = json.NewEncoder(w).Encode(map[string]any{"success": r.PostForm.Get("response") == human})
		}))
		t.Cleanup(provider.Close)
		an := anonymous.New()
		cp := captcha.New(captcha.Turnstile("secret", captcha.WithEndpoint(provider.URL)))
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), an, passkey.New(passkey.WithSignUp()), siwe.New(), cp)
		got := cp.Protected()
		for _, id := range []auth.EndpointID{anonymous.EndpointSignIn, passkey.EndpointSignUpBegin, siwe.EndpointVerify} {
			if !slices.Contains(got, id) {
				t.Fatalf("Protected = %v, missing %s", got, id)
			}
		}
		h := authhttp.Handler(a, authhttp.Prefix("/auth"))
		guest := func(token string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodPost, "/auth/anonymous/sign-in", strings.NewReader(`{}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", testBaseURL)
			if token != "" {
				req.Header.Set(captcha.TokenHeader, token)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec
		}
		if rec := guest(""); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), captcha.ErrMissing.Code) {
			t.Fatalf("a guest without a token: %d %s", rec.Code, rec.Body.String())
		}
		if rec := guest("forged"); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), captcha.ErrFailed.Code) {
			t.Fatalf("a guest with a rejected token: %d %s", rec.Code, rec.Body.String())
		}
		if rec := guest(human); rec.Code != http.StatusOK {
			t.Fatalf("a guest with an accepted token: %d %s", rec.Code, rec.Body.String())
		}
		if _, err := an.SignIn(context.Background()); err != nil {
			t.Fatalf("Go API: %v", err)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		cp := captcha.New(captcha.VerifierFunc(func(context.Context, string, string) error { return nil }), captcha.Unprotect(anonymous.EndpointSignIn))
		e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), anonymous.New(), cp)
		if got := cp.Protected(); slices.Contains(got, anonymous.EndpointSignIn) || !slices.Contains(got, auth.EndpointID("password.sign-in")) {
			t.Fatalf("Protected under Unprotect = %v", got)
		}
	})
}
