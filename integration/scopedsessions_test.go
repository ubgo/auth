package integration

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/password"
)

// TestScopedSessions_ASessionCountsOnlyInItsTenant: alice signed up and
// signed in at acme. Without WithScopedSessions her cookie signs her in at
// globex too, as her acme user (the documented default); with it the globex
// request is signed out, for operations and for CurrentUser, while acme and a
// request that names no tenant still see her. Her globex account, a user of
// its own, is seen at globex only.
func TestScopedSessions_ASessionCountsOnlyInItsTenant(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		for _, scoped := range []bool{false, true} {
			var opts []auth.Option
			if scoped {
				opts = append(opts, auth.WithScopedSessions())
			}
			em, pw := e.emailPlugin(email.ScopedByTenant()), e.passwordPlugin()
			a := e.newAuth(t, opts, em, pw)
			acme := must[password.SignInResult](t)(pw.SignUp(auth.WithScope(anon(a), "acme"), password.SignUpRequest{Identifier: alice, Password: secret}))
			globex := must[password.SignInResult](t)(pw.SignUp(auth.WithScope(anon(a), "globex"), password.SignUpRequest{Identifier: alice, Password: secret + " at globex"}))
			if acme.Token == "" || globex.Token == "" {
				t.Fatal("sign-up issued no session")
			}

			in := func(tenant string, tok auth.Token) context.Context {
				ctx := request(a, tok)
				if tenant != "" {
					ctx = auth.WithScope(ctx, tenant)
				}
				return ctx
			}
			sees := func(tenant string, tok auth.Token) (string, error) {
				res, err := a.Session(in(tenant, tok))
				if err != nil {
					return "", err
				}
				return res.User.ID, nil
			}

			for _, tc := range []struct {
				tenant string
				tok    auth.Token
				want   string
			}{
				{"acme", acme.Token, acme.User.ID},
				{"", acme.Token, acme.User.ID},
				{"globex", globex.Token, globex.User.ID},
				{"acme", globex.Token, ""},
				{"globex", acme.Token, ""},
			} {
				want := tc.want
				if !scoped && want == "" {
					// The default: a session is a session in every tenant.
					want = map[auth.Token]string{acme.Token: acme.User.ID, globex.Token: globex.User.ID}[tc.tok]
				}
				got, err := sees(tc.tenant, tc.tok)
				switch {
				case want == "" && !errors.Is(err, auth.ErrSignedOut):
					t.Fatalf("scoped=%v tenant %q: %q, %v; want auth.signed_out", scoped, tc.tenant, got, err)
				case want != "" && (err != nil || got != want):
					t.Fatalf("scoped=%v tenant %q: %q, %v; want %q", scoped, tc.tenant, got, err, want)
				}
				ctx := in(tc.tenant, tc.tok)
				if err := a.Resolve(ctx); err != nil {
					t.Fatal(err)
				}
				if u, ok := auth.CurrentUser(ctx); ok != (want != "") || ok && u.ID != want {
					t.Fatalf("scoped=%v tenant %q: CurrentUser %q %v, want %q", scoped, tc.tenant, u.ID, ok, want)
				}
				if auth.RequestTokenRejected(ctx) {
					t.Fatalf("scoped=%v tenant %q: the token was marked rejected, which would clear a cookie valid in its own tenant", scoped, tc.tenant)
				}
			}
		}
	})
}

// TestScopedSessions_AFreshSignInReadsTheTenantAgain: a FreshSignIn operation
// reads a cached session again from the store; that second read is judged
// against the tenant too, so alice's acme session, cached by an acme request,
// cannot delete her account from globex.
func TestScopedSessions_AFreshSignInReadsTheTenantAgain(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw := e.emailPlugin(email.ScopedByTenant()), e.passwordPlugin()
		a := e.newAuth(t, []auth.Option{auth.WithScopedSessions(), auth.WithAccountDeletion(auth.AccountDeletion{}), auth.WithSessionCache(auth.NewMemorySessionCache(16), time.Minute)}, em, pw)
		acme := must[password.SignInResult](t)(pw.SignUp(auth.WithScope(anon(a), "acme"), password.SignUpRequest{Identifier: alice, Password: secret}))
		// An acme request puts the session in the cache.
		if _, err := a.Session(auth.WithScope(request(a, acme.Token), "acme")); err != nil {
			t.Fatal(err)
		}
		if _, err := a.DeleteAccount(auth.WithScope(request(a, acme.Token), "globex")); !errors.Is(err, auth.ErrSignedOut) {
			t.Fatalf("account deletion from globex: %v, want auth.signed_out", err)
		}
		if _, err := a.Session(auth.WithScope(request(a, acme.Token), "acme")); err != nil {
			t.Fatalf("the acme session after the refused deletion: %v", err)
		}
	})
}
