package integration

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/admin"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/auth/plugin/username"
)

// TestAdminEmails_VerifiedAddressIsAnAdmin: AdminEmails lists bob's address,
// given with other case and spaces, before bob exists. Signing up with it
// grants nothing while it is unverified; verified, bob is an admin at the
// next call exactly as an AdminIDs user is: the default authorizer lets him
// use the admin operations, RolesOf and his users row say admin, the admin
// and role filters count him, AdminUserIDs lists him, and he cannot be
// banned, impersonated, removed or have his password set. RevokeAdmin leaves
// him one, since the list is configuration. When the address stops being
// his, he stops being an admin at the next call. carol, verified at another
// address, never is.
func TestAdminEmails_VerifiedAddressIsAnAdmin(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		const bobMail, carolMail = "bob@example.com", "carol@example.com"
		ctx := context.Background()
		em, pw := e.emailPlugin(), e.passwordPlugin()
		ad := admin.New(admin.AdminEmails("  Bob@Example.COM "))
		a := e.newAuth(t, nil, em, pw, ad)
		boss := signUpVerified(t, e, a, pw, em)
		if err := ad.Grant(ctx, boss.User.ID); err != nil {
			t.Fatal(err)
		}
		bossCtx := func() context.Context { return request(a, boss.Token) }
		signUp := func(addr, name string) password.SignInResult {
			t.Helper()
			return must[password.SignInResult](t)(pw.SignUp(anon(a), password.SignUpRequest{Identifier: addr, Password: secret, Name: name}))
		}
		verify := func(addr string) {
			t.Helper()
			if _, err := em.Verify(anon(a), e.mail.LastToken(t, a, addr)); err != nil {
				t.Fatal(err)
			}
		}
		isAdmin := func(id string) bool {
			t.Helper()
			return must[bool](t)(ad.IsAdmin(ctx, id))
		}
		roles := func(id string) []string {
			t.Helper()
			return must[[]string](t)(ad.RolesOf(ctx, id))
		}

		// Unverified: the address proves nothing yet.
		bob := signUp(bobMail, "Bob")
		if isAdmin(bob.User.ID) {
			t.Fatal("an unverified listed address made an admin")
		}
		if got := roles(bob.User.ID); !slices.Equal(got, []string{admin.RoleUser}) {
			t.Fatalf("roles before verification = %v", got)
		}
		if _, err := ad.Users(request(a, bob.Token), admin.UsersRequest{}); !errors.Is(err, admin.ErrForbidden) {
			t.Fatalf("users before verification = %v, want ErrForbidden", err)
		}
		if err := ad.Ban(bossCtx(), bob.User.ID, "test"); err != nil {
			t.Fatalf("an unverified listed address is protected like an admin: %v", err)
		}
		if err := ad.Unban(bossCtx(), bob.User.ID); err != nil {
			t.Fatal(err)
		}

		// Verified: an admin at the next call, with no grant row.
		verify(bobMail)
		carol := signUp(carolMail, "Carol")
		verify(carolMail)
		if !isAdmin(bob.User.ID) || isAdmin(carol.User.ID) {
			t.Fatalf("IsAdmin: bob %v (want true), carol %v (want false)", isAdmin(bob.User.ID), isAdmin(carol.User.ID))
		}
		if got := roles(bob.User.ID); !slices.Equal(got, []string{admin.RoleAdmin}) {
			t.Fatalf("roles after verification = %v", got)
		}
		var cols admin.AdminColumns
		if err := a.LoadUserColumns(ctx, bob.User.ID, admin.Bindings(&cols)...); err != nil || cols.AdminGrantedAt != nil || cols.Role != "" {
			t.Fatalf("a listed admin has a grant row or a stored role: %+v, %v", cols, err)
		}
		bobTok := must[password.SignInResult](t)(pw.SignIn(anon(a), password.SignInRequest{Identifier: bobMail, Password: secret})).Token
		bobCtx := request(a, bobTok)
		page := must[admin.UsersResult](t)(ad.Users(bobCtx, admin.UsersRequest{Sort: admin.UserSortNameAsc}))
		if got := names(page); !slices.Equal(got, []string{"Alice", "Bob", "Carol"}) {
			t.Fatalf("users as bob = %v", got)
		}
		for _, u := range page.Users {
			wantAdmin := u.Name != "Carol"
			if u.Admin != wantAdmin || slices.Contains(u.Roles, admin.RoleAdmin) != wantAdmin {
				t.Errorf("row %s: admin %v roles %v, want admin %v", u.Name, u.Admin, u.Roles, wantAdmin)
			}
		}
		if ok := must[bool](t)(ad.HasPermission(bobCtx, admin.PermissionRequest{Permissions: admin.Permissions{admin.ResourceUser: {admin.ActionBan}}})); !ok {
			t.Error("has-permission user:ban = false for a listed admin")
		}
		list := func(in admin.UsersRequest) []string {
			t.Helper()
			in.Sort = admin.UserSortNameAsc
			return names(must[admin.UsersResult](t)(ad.Users(bossCtx(), in)))
		}
		if got := list(admin.UsersRequest{Admin: admin.FlagTrue}); !slices.Equal(got, []string{"Alice", "Bob"}) {
			t.Errorf("admin=true = %v", got)
		}
		if got := list(admin.UsersRequest{Admin: admin.FlagFalse}); !slices.Equal(got, []string{"Carol"}) {
			t.Errorf("admin=false = %v", got)
		}
		if got := list(admin.UsersRequest{FilterField: admin.FilterRole, FilterValue: p3Str(admin.RoleAdmin)}); !slices.Equal(got, []string{"Alice", "Bob"}) {
			t.Errorf("role=admin = %v", got)
		}
		if got := list(admin.UsersRequest{FilterField: admin.FilterRole, FilterValue: p3Str(admin.RoleUser)}); !slices.Equal(got, []string{"Carol"}) {
			t.Errorf("role=user = %v", got)
		}
		if got, want := must[[]string](t)(ad.AdminUserIDs(ctx)), sorted(boss.User.ID, bob.User.ID); !slices.Equal(got, want) {
			t.Errorf("AdminUserIDs = %v, want %v", got, want)
		}

		// Protected like an admin.
		for name, err := range map[string]error{
			"ban":          ad.Ban(bossCtx(), bob.User.ID, "test"),
			"BanFor":       ad.BanFor(ctx, bob.User.ID, "test", time.Time{}),
			"remove-user":  ad.RemoveUser(bossCtx(), bob.User.ID),
			"set-password": ad.SetUserPassword(bossCtx(), bob.User.ID, "another long secret 1"),
			"set-email":    ad.SetUserEmail(bossCtx(), admin.SetEmailRequest{UserID: bob.User.ID, Email: "taken@example.com", Verified: true}),
		} {
			if !errors.Is(err, admin.ErrAdminTarget) {
				t.Errorf("%s of a listed admin = %v, want ErrAdminTarget", name, err)
			}
		}
		if _, err := ad.Impersonate(bossCtx(), admin.ImpersonateRequest{UserID: bob.User.ID}); !errors.Is(err, admin.ErrAdminTarget) {
			t.Errorf("impersonating a listed admin = %v, want ErrAdminTarget", err)
		}
		// The list is configuration: taking the rights back changes nothing,
		// and the last-admin count is the granted admins', as with AdminIDs.
		if err := ad.RevokeAdmin(ctx, bob.User.ID); err != nil || !isAdmin(bob.User.ID) {
			t.Errorf("RevokeAdmin of a listed admin = %v, still admin %v; want nil and true", err, isAdmin(bob.User.ID))
		}
		if err := ad.RevokeAdmin(ctx, boss.User.ID); !errors.Is(err, admin.ErrLastAdmin) {
			t.Errorf("revoking the only granted admin = %v, want ErrLastAdmin", err)
		}

		// The address stops being bob's: no admin at the next call, and the
		// session he holds is refused by the same operation it just used.
		if err := em.SetFor(ctx, bob.User.ID, "bob@widgets.example.com", true); err != nil {
			t.Fatal(err)
		}
		if isAdmin(bob.User.ID) {
			t.Fatal("still an admin after losing the listed address")
		}
		if _, err := ad.Users(bobCtx, admin.UsersRequest{}); !errors.Is(err, admin.ErrForbidden) {
			t.Fatalf("users after losing the address = %v, want ErrForbidden", err)
		}
		if got := list(admin.UsersRequest{Admin: admin.FlagTrue}); !slices.Equal(got, []string{"Alice"}) {
			t.Errorf("admin=true after losing the address = %v", got)
		}
		if err := ad.Ban(bossCtx(), bob.User.ID, "test"); err != nil {
			t.Errorf("ban after losing the address = %v", err)
		}
	})
}

// sorted returns ids in order.
func sorted(ids ...string) []string {
	slices.Sort(ids)
	return ids
}

// TestAdminEmails_RefusedAtNew: AdminEmails without the email kind, and an
// address the kind refuses, stop auth.New with an error naming the option.
func TestAdminEmails_RefusedAtNew(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		for name, plugins := range map[string][]auth.Plugin{
			"no email kind":  {username.New(username.Login()), e.passwordPlugin(password.WithoutRecovery()), admin.New(admin.AdminEmails("alice@example.com"))},
			"not an address": {e.emailPlugin(), e.passwordPlugin(), admin.New(admin.AdminEmails("alice@example.com", "not an address"))},
		} {
			_, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithRateStore(auth.NewMemoryRateStore(e.clock.Now)), auth.WithPlugins(plugins...))
			if err == nil || !strings.Contains(err.Error(), "admin.AdminEmails") {
				t.Errorf("%s: auth.New = %v, want an error naming admin.AdminEmails", name, err)
			}
		}
		// The same plugins without the option start.
		if _, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithRateStore(auth.NewMemoryRateStore(e.clock.Now)),
			auth.WithPlugins(username.New(username.Login()), e.passwordPlugin(password.WithoutRecovery()), admin.New())); err != nil {
			t.Errorf("without AdminEmails: %v", err)
		}
	})
}

// TestAdminEmails_EveryDatabaseFailureSurfaces: the lookup of who holds a
// listed address failing reaches the caller of IsAdmin and of users, never
// as "not an admin" or a short page.
func TestAdminEmails_EveryDatabaseFailureSurfaces(t *testing.T) {
	for name, call := range map[string]func(w *adminWorld) error{
		"IsAdmin": func(w *adminWorld) error { _, err := w.ad.IsAdmin(context.Background(), w.bob.User.ID); return err },
		"users":   func(w *adminWorld) error { _, err := w.ad.Users(w.bossCtx(), admin.UsersRequest{}); return err },
	} {
		t.Run(name, func(t *testing.T) {
			sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error {
				w := newAdminWorld(t, e.env, []admin.Option{admin.AdminEmails("bob@example.com")})
				return func(context.Context) error { return call(w) }
			})
		})
	}
}
