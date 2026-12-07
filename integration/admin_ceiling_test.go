package integration

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/ubgo/auth/plugin/admin"
	"github.com/ubgo/auth/plugin/password"
)

// A role can hand out only what it holds: an app gives a "support" role
// user:set-role so support staff can assign plan roles, and that must not
// let them make themselves (or anyone) an admin, or demote an admin.

// ceilingRoles is a role table: admin holds the whole admin vocabulary,
// support may list users and set roles, billing holds an app permission of
// its own, user nothing.
type ceilingRoles map[string]admin.Permissions

func (r ceilingRoles) Authorize(_ context.Context, req admin.AccessRequest) (bool, error) {
	for res, acts := range req.Permissions {
		for _, act := range acts {
			held := false
			for _, role := range req.Roles {
				held = held || slices.Contains(r[role][res], act)
			}
			if !held {
				return false, nil
			}
		}
	}
	return true, nil
}

func (r ceilingRoles) DefinesRole(name string) bool { _, ok := r[name]; return ok }

func newCeilingRoles() ceilingRoles {
	return ceilingRoles{
		admin.RoleAdmin: admin.DefaultStatements.Clone(),
		"support":       {admin.ResourceUser: {admin.ActionSetRole, admin.ActionList, admin.ActionGet}},
		"billing":       {"billing": {"refund"}},
		admin.RoleUser:  {},
	}
}

// TestSetRole_CannotGrantAboveOwnPermissions: support may assign support and
// user, never admin, by set-role or set-admin, to itself or anyone, and may
// not demote an admin; an admin may; RoleCeilingPermissions brings the
// app's own permissions under the ceiling; UncappedRoleGrants lifts it.
func TestSetRole_CannotGrantAboveOwnPermissions(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := newAdminWorld(t, e, []admin.Option{admin.WithAuthorizer(newCeilingRoles()), admin.RoleCeilingPermissions(admin.Permissions{"billing": {"refund"}})})
		ctx := context.Background()
		carol := must[password.SignInResult](t)(w.pw.SignUp(anon(w.a), password.SignUpRequest{Identifier: "carol@example.com", Password: secret}))
		if err := w.ad.SetRoleFor(ctx, carol.User.ID, "support"); err != nil {
			t.Fatal(err)
		}
		support := request(w.a, carol.Token)

		for name, err := range map[string]error{
			"support makes itself admin":  w.ad.SetRole(support, admin.SetRoleRequest{UserID: carol.User.ID, Role: admin.Roles{admin.RoleAdmin}}),
			"support makes bob admin":     w.ad.SetRole(support, admin.SetRoleRequest{UserID: w.bob.User.ID, Role: admin.Roles{"support", admin.RoleAdmin}}),
			"support set-admin on itself": w.ad.SetAdmin(support, carol.User.ID, true),
			"support demotes the admin":   w.ad.SetRole(support, admin.SetRoleRequest{UserID: w.boss.User.ID, Role: admin.Roles{admin.RoleUser}}),
			"support revokes the admin":   w.ad.SetAdmin(support, w.boss.User.ID, false),
			"support grants an app right": w.ad.SetRole(support, admin.SetRoleRequest{UserID: w.bob.User.ID, Role: admin.Roles{"billing"}}),
		} {
			if !errors.Is(err, admin.ErrRoleAboveCaller) {
				t.Errorf("%s = %v, want admin.role_above_caller", name, err)
			}
		}
		if roles := must[[]string](t)(w.ad.RolesOf(ctx, carol.User.ID)); !slices.Equal(roles, []string{"support"}) {
			t.Fatalf("carol's roles after the refusals = %v", roles)
		}
		if err := w.ad.SetRole(support, admin.SetRoleRequest{UserID: w.bob.User.ID, Role: admin.Roles{"support"}}); err != nil {
			t.Fatalf("support grants support: %v", err)
		}
		if err := w.ad.SetRole(support, admin.SetRoleRequest{UserID: w.bob.User.ID, Role: admin.Roles{admin.RoleUser}}); err != nil {
			t.Fatalf("support takes support back: %v", err)
		}
		if err := w.ad.SetRole(w.bossCtx(), admin.SetRoleRequest{UserID: w.bob.User.ID, Role: admin.Roles{admin.RoleAdmin}}); err != nil {
			t.Fatalf("an admin grants admin: %v", err)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		// The built-in admin lacks impersonate-admins, so it cannot hand
		// out a role that holds it.
		roles := newCeilingRoles()
		roles[admin.RoleAdmin] = admin.DefaultRoles()[admin.RoleAdmin]
		roles["super"] = admin.DefaultStatements.Clone()
		w := newAdminWorld(t, e, []admin.Option{admin.WithAuthorizer(roles)})
		if err := w.ad.SetRole(w.bossCtx(), admin.SetRoleRequest{UserID: w.bob.User.ID, Role: admin.Roles{"super"}}); !errors.Is(err, admin.ErrRoleAboveCaller) {
			t.Fatalf("an admin grants impersonate-admins = %v", err)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		w := newAdminWorld(t, e, []admin.Option{admin.WithAuthorizer(newCeilingRoles()), admin.UncappedRoleGrants()})
		carol := must[password.SignInResult](t)(w.pw.SignUp(anon(w.a), password.SignUpRequest{Identifier: "carol@example.com", Password: secret}))
		if err := w.ad.SetRoleFor(context.Background(), carol.User.ID, "support"); err != nil {
			t.Fatal(err)
		}
		if err := w.ad.SetRole(request(w.a, carol.Token), admin.SetRoleRequest{UserID: carol.User.ID, Role: admin.Roles{admin.RoleAdmin}}); err != nil {
			t.Fatalf("under UncappedRoleGrants: %v", err)
		}
	})
}
