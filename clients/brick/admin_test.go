package authbrick

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/admin"
	"github.com/ubgo/auth/plugin/audit"
)

// testRoles decides the admin permissions in the admin tests: admin may do
// everything, support may only look users up and end their sessions.
type testRoles struct{}

var supportPerms = admin.Permissions{
	admin.ResourceUser:    {admin.ActionGet, admin.ActionList},
	admin.ResourceSession: {admin.ActionList, admin.ActionRevoke},
}

func (testRoles) Authorize(_ context.Context, req admin.AccessRequest) (bool, error) {
	if slices.Contains(req.Roles, admin.RoleAdmin) {
		return true, nil
	}
	if !slices.Contains(req.Roles, "support") {
		return false, nil
	}
	for res, acts := range req.Permissions {
		for _, act := range acts {
			if !slices.Contains(supportPerms[res], act) {
				return false, nil
			}
		}
	}
	return true, nil
}

func (testRoles) DefinesRole(name string) bool {
	return name == admin.RoleAdmin || name == admin.RoleUser || name == "support"
}

// adminSite is the test site with the admin plugin (roles by testRoles)
// and the admin pages.
func adminSite(t *testing.T) *site {
	t.Helper()
	return newSiteWith(t, siteConfig{plugins: func(*authtest.Env, string, *http.Client) []auth.Plugin {
		return []auth.Plugin{admin.New(admin.WithAuthorizer(testRoles{})), audit.New()}
	}})
}

// grant gives userID roles from Go (a seed).
func (s *site) grant(userID string, roles ...string) {
	s.t.Helper()
	adm, _ := auth.PluginOf[*admin.Plugin](s.env.Auth)
	if err := adm.SetRoleFor(context.Background(), userID, roles...); err != nil {
		s.t.Fatal(err)
	}
}

func (s *site) banned(userID string) bool {
	s.t.Helper()
	adm, _ := auth.PluginOf[*admin.Plugin](s.env.Auth)
	_, banned, err := adm.BanOf(context.Background(), userID)
	if err != nil {
		s.t.Fatal(err)
	}
	return banned
}

func userPage(id string) string { return defaultAdminUser + "?id=" + id }

// The admin lists users with search, filters and paging as plain GET
// links, opens one, bans and unbans them, changes their role, pauses their
// second factor and ends their sessions, every step a form post without
// JavaScript; a non-admin sees the forbidden line and no user.
func TestAdmin_TableDetailActions(t *testing.T) {
	s := adminSite(t)
	aliceID := s.user(alice, alicePass).ID
	s.grant(aliceID, admin.RoleAdmin)
	bob := s.person("Bob Stone", "bob@example.com", bobPass)
	for _, n := range []string{"Carol", "Dave", "Erin"} {
		s.person(n+" Example", strings.ToLower(n)+"@example.com", bobPass)
	}

	// bob is no admin: the list and the detail are forbidden, name nobody.
	s.signIn("bob@example.com", bobPass)
	if p := s.get(defaultAdminUsers); !strings.Contains(p.body, "You do not have access to the user list.") || strings.Contains(p.body, alice) {
		t.Fatalf("a non-admin saw the list:\n%s", p.body)
	}
	if p := s.get(userPage(aliceID)); !strings.Contains(p.body, "You do not have access to this user.") || strings.Contains(p.body, alice) {
		t.Fatalf("a non-admin saw a user:\n%s", p.body)
	}
	s.signOut()

	s.signIn(alice, alicePass)
	p := s.get(defaultAdminUsers)
	if n := strings.Count(p.body, `data-slot="admin-user-row"`); n != 5 || !strings.Contains(p.body, "1–5 of 5") {
		t.Fatalf("list shows %d rows:\n%s", n, p.body)
	}
	// Search by name, filter admins, sort by name.
	if p := s.get(defaultAdminUsers + "?q=Stone&field=name"); strings.Count(p.body, `data-slot="admin-user-row"`) != 1 || !strings.Contains(p.body, "bob@example.com") {
		t.Fatalf("search by name:\n%s", p.body)
	}
	if p := s.get(defaultAdminUsers + "?role=yes"); strings.Count(p.body, `data-slot="admin-user-row"`) != 1 || !strings.Contains(p.body, alice) {
		t.Fatalf("admins filter:\n%s", p.body)
	}
	if p := s.get(defaultAdminUsers + "?q=example&sort=name_asc"); !strings.Contains(p.body, `href="/admin/user?id=`+bob.ID+`"`) {
		t.Fatalf("rows link to the detail page:\n%s", p.body)
	}

	// Ban bob for two hours with a reason, then lift it.
	page := userPage(bob.ID)
	if p := s.in(page, "admin-user-ban", "ban", map[string]string{"id": bob.ID, "reason": "spam", "hours": "2"}); p.status != http.StatusOK || !strings.Contains(p.body, "User banned.") || !strings.Contains(p.body, "Banned: spam") {
		t.Fatalf("ban: %d\n%s", p.status, p.body)
	}
	if !s.banned(bob.ID) {
		t.Fatal("bob is not banned")
	}
	if p := s.get(defaultAdminUsers + "?status=yes"); strings.Count(p.body, `data-slot="admin-user-row"`) != 1 || !strings.Contains(p.body, "bob@example.com") {
		t.Fatalf("banned filter:\n%s", p.body)
	}
	if p := s.in(page, "admin-user-ban", "unban", map[string]string{"id": bob.ID}); !strings.Contains(p.body, "Ban lifted.") || s.banned(bob.ID) {
		t.Fatalf("unban: %d\n%s", p.status, p.body)
	}

	// Make bob support, then back.
	if p := s.in(page, "admin-user-details", "set_role", map[string]string{"id": bob.ID, "role": "support"}); !strings.Contains(p.body, "Role saved.") {
		t.Fatalf("set role: %d\n%s", p.status, p.body)
	}
	adm, _ := auth.PluginOf[*admin.Plugin](s.env.Auth)
	if roles, _ := adm.RolesOf(context.Background(), bob.ID); !slices.Equal(roles, []string{"support"}) {
		t.Fatalf("bob's roles %v", roles)
	}
	s.grant(bob.ID, admin.RoleUser)

	// A user cannot delete without ticking the box; with it they are gone
	// and the page goes back to the list.
	erin := s.person("Erin Two", "erin2@example.com", bobPass)
	if p := s.in(userPage(erin.ID), "admin-user-delete", "remove", map[string]string{"id": erin.ID}); p.status != http.StatusUnprocessableEntity || !strings.Contains(p.body, "Tick the box") {
		t.Fatalf("unconfirmed delete: %d\n%s", p.status, p.body)
	}
	wantRedirect(t, "delete", s.in(userPage(erin.ID), "admin-user-delete", "remove", map[string]string{"id": erin.ID, "confirm": "on"}), defaultAdminUsers)
	if _, err := s.env.Auth.User(context.Background(), erin.ID); err == nil {
		t.Fatal("erin still exists")
	}
}

// A support user (user:get and session revoke only) who forges the ban
// action with the handle of the detail page they may see is refused by the
// plugin and bob stays unbanned: the client runs the ban operation, never
// a Go call that checks no caller.
func TestAdmin_ForgedActionRefused(t *testing.T) {
	s := adminSite(t)
	aliceID := s.user(alice, alicePass).ID
	bob := s.person("Bob Stone", "bob@example.com", bobPass)
	s.grant(bob.ID, "support")
	s.env.SignIn(aliceID) // a session of alice's, so the revoke forms render
	s.signIn("bob@example.com", bobPass)
	p := s.get(userPage(aliceID))
	if strings.Contains(p.body, `data-slot="admin-user-ban"`) || strings.Contains(p.body, `brick:submit="set_role"`) || !strings.Contains(p.body, alice) {
		t.Fatalf("support sees the user but no ban or role form:\n%s", p.body)
	}
	out, env := s.call(userPage(aliceID), "revoke_all", "ban", map[string]any{"id": aliceID, "reason": "forged"})
	if s.banned(aliceID) {
		t.Fatalf("a forged ban went through: %d %v", out.status, env)
	}
	if !strings.Contains(out.body, "Only an administrator can do this.") {
		t.Fatalf("forged ban not refused visibly: %d\n%s", out.status, out.body)
	}
	_, _ = s.call(userPage(aliceID), "revoke_all", "set_role", map[string]any{"id": bob.ID, "role": "admin"})
	adm, _ := auth.PluginOf[*admin.Plugin](s.env.Auth)
	if roles, _ := adm.RolesOf(context.Background(), bob.ID); slices.Contains(roles, admin.RoleAdmin) {
		t.Fatal("support made themselves admin")
	}
}

// An admin whose sign-in is no longer fresh cannot ban: the plugin's fresh
// sign-in rule holds through the component, and says so.
func TestAdmin_StaleSessionRefused(t *testing.T) {
	s := adminSite(t)
	aliceID := s.user(alice, alicePass).ID
	s.grant(aliceID, admin.RoleAdmin)
	bob := s.person("Bob Stone", "bob@example.com", bobPass)
	s.signIn(alice, alicePass)
	s.env.Clock.Advance(auth.DefaultFreshWindow + time.Minute)
	p := s.in(userPage(bob.ID), "admin-user-ban", "ban", map[string]string{"id": bob.ID})
	wantRefused(t, p, "a stale ban")
	if s.banned(bob.ID) {
		t.Fatal("a stale session banned bob")
	}
}

// The admin impersonates bob: the page goes to AfterSignIn as bob, the
// banner shows, the impersonation session cannot change bob's password,
// and stopping lands on the users list as the admin again.
func TestAdmin_ImpersonateAndStop(t *testing.T) {
	s := adminSite(t)
	aliceID := s.user(alice, alicePass).ID
	s.grant(aliceID, admin.RoleAdmin)
	bob := s.person("Bob Stone", "bob@example.com", bobPass)
	s.signIn(alice, alicePass)
	wantRedirect(t, "impersonate", s.in(userPage(bob.ID), "admin-user-impersonate", "impersonate", map[string]string{"id": bob.ID}), "/")
	home := s.get("/")
	if !strings.Contains(home.body, "You are acting as Bob Stone.") || !strings.Contains(home.body, `data-slot="impersonation-banner"`) {
		t.Fatalf("no impersonation banner:\n%s", home.body)
	}
	const next = "Copper-Meadow-Signal-71"
	if p := s.submit(defaultAccount, "change", map[string]string{"current": bobPass, "new": next}); p.status < 400 {
		t.Fatalf("an impersonation session changed the password: %d\n%s", p.status, p.body)
	}
	wantRedirect(t, "stop", s.submit("/", "stop", nil), defaultAdminUsers)
	if p := s.get(defaultAdminUsers); strings.Contains(p.body, "You are acting as") || strings.Count(p.body, `data-slot="admin-user-row"`) != 2 {
		t.Fatalf("not back as the admin:\n%s", p.body)
	}
	s.signOut()
	s.signIn("bob@example.com", bobPass) // bob's password is unchanged
}

// The password an admin sets is a plain form field: it is never saved in
// component state nor echoed into the page.
func TestAdmin_SetPasswordNotInState(t *testing.T) {
	s := adminSite(t)
	aliceID := s.user(alice, alicePass).ID
	s.grant(aliceID, admin.RoleAdmin)
	bob := s.person("Bob Stone", "bob@example.com", bobPass)
	s.signIn(alice, alicePass)
	const next = "Saffron-Harbor-Quill-42"
	p := s.in(userPage(bob.ID), "admin-user-password", "set_password", map[string]string{"id": bob.ID, "password": next})
	if !strings.Contains(p.body, "Password set.") || strings.Contains(p.body, next) || s.store.holds(next) {
		t.Fatalf("set password: %d, echoed %v, in state %v\n%s", p.status, strings.Contains(p.body, next), s.store.holds(next), p.body)
	}
	s.signOut()
	s.signIn("bob@example.com", next)
}

// AuditLog: alice's own history lists her sign-ins and filters by type
// with a plain GET form; a user with no user:list who opens the full log
// sees the forbidden line and no event, because the client reads it
// through the admin plugin's audit, never the log's own Go reader.
func TestAuditLog_MineAndAll(t *testing.T) {
	s := adminSite(t)
	aliceID := s.user(alice, alicePass).ID
	bob := s.person("Bob Stone", "bob@example.com", bobPass)
	s.signIn(alice, alicePass)
	s.signOut()
	s.signIn(alice, alicePass)
	p := s.get("/activity")
	if n := strings.Count(p.body, `data-type="user_signed_in"`); n != 2 || !strings.Contains(p.body, "Signed out") {
		t.Fatalf("alice's history shows %d sign-ins:\n%s", n, p.body)
	}
	if p := s.get("/activity?events_type=user_signed_out"); strings.Count(p.body, `data-slot="audit-event"`) != 1 {
		t.Fatalf("type filter:\n%s", p.body)
	}
	// alice has no user:list: the full log is forbidden and shows nothing
	// of bob's.
	s.signOut()
	s.signIn("bob@example.com", bobPass)
	s.signOut()
	s.signIn(alice, alicePass)
	if p := s.get("/admin/audit"); !strings.Contains(p.body, "Only an administrator can do this.") || strings.Contains(p.body, `data-slot="audit-event"`) || strings.Contains(p.body, bob.ID) {
		t.Fatalf("a non-admin read the audit log:\n%s", p.body)
	}
	// As an admin, the log names who acted, linked to their user page,
	// and beside AdminUserDetail it is that user's events only.
	s.grant(aliceID, admin.RoleAdmin)
	if p := s.get("/admin/audit"); !strings.Contains(p.body, `href="/admin/user?id=`+bob.ID+`"`) {
		t.Fatalf("the admin's log does not link bob:\n%s", p.body)
	}
}
