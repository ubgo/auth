package integration

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/access"
	"github.com/ubgo/auth/plugin/organization"
)

// A member who manages members gives only roles within their own
// permissions: bob, an admin without organization:delete, cannot give
// himself, an invitee, a new member or a domain's joiners the role an
// owner made with organization:delete, so he cannot then delete the
// organization. The owner still can; AllowGrantingStrongerRoles restores
// the old rule; PreciseRefusals names the refusal.
func TestOrganization_GrantOnlyRolesWithinYourOwn(t *testing.T) {
	setup := func(t *testing.T, e *env, opts ...organization.Option) *r30World {
		w := r30Setup(t, e, append([]organization.Option{organization.DynamicRoles(organization.DynamicRolesConfig{}), organization.AddByAddress(),
			organization.Domains(organization.DomainsConfig{})}, opts...)...)
		if _, err := w.org.CreateRole(w.ownerCtx(), organization.CreateRoleRequest{OrgID: w.o.ID, Role: "deleter",
			Permission: access.Permissions{organization.ResourceOrganization: {organization.ActionDelete}}}); err != nil {
			t.Fatal(err)
		}
		return w
	}
	eachEngine(t, func(t *testing.T, e *env) {
		w := setup(t, e)
		bob := w.as(w.bob)
		refused := func(what string, err error) {
			t.Helper()
			if !errors.Is(err, organization.ErrForbidden) {
				t.Fatalf("%s: %v, want ErrForbidden", what, err)
			}
		}
		refused("set-role on himself", w.org.SetRole(bob, organization.SetRoleRequest{OrgID: w.o.ID, UserID: w.bob.User.ID, Role: "admin,deleter"}))
		refused("set-role on carol", w.org.SetRole(bob, organization.SetRoleRequest{OrgID: w.o.ID, UserID: w.carol.User.ID, Role: "deleter"}))
		refused("invite", w.org.Invite(bob, organization.InviteRequest{OrgID: w.o.ID, Email: "bob.second@example.com", Role: "deleter"}))
		_, err := w.org.AddMemberByAddress(bob, organization.AddByAddressRequest{OrgID: w.o.ID, Email: "dan@example.com", Role: "deleter"})
		refused("add-member", err)
		_, err = w.org.AddDomain(bob, organization.AddDomainRequest{OrgID: w.o.ID, Domain: "acme.example", Enrollment: organization.EnrollJoin, Role: "deleter"})
		refused("a domain's enrollment role", err)
		if err := w.org.Delete(bob, w.o.ID); !errors.Is(err, organization.ErrForbidden) {
			t.Fatalf("bob deletes: %v", err)
		}
		// Roles within his own still work.
		if err := w.org.SetRole(bob, organization.SetRoleRequest{OrgID: w.o.ID, UserID: w.carol.User.ID, Role: organization.RoleAdmin}); err != nil {
			t.Fatalf("admin gives admin: %v", err)
		}
		// The owner gives the role.
		if err := w.org.SetRole(w.ownerCtx(), organization.SetRoleRequest{OrgID: w.o.ID, UserID: w.carol.User.ID, Role: "deleter"}); err != nil {
			t.Fatalf("owner gives deleter: %v", err)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		w := setup(t, e, organization.PreciseRefusals())
		err := w.org.SetRole(w.as(w.bob), organization.SetRoleRequest{OrgID: w.o.ID, UserID: w.bob.User.ID, Role: "admin,deleter"})
		if !errors.Is(err, organization.ErrRoleAboveYours) {
			t.Fatalf("PreciseRefusals: %v, want ErrRoleAboveYours", err)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		w := setup(t, e, organization.AllowGrantingStrongerRoles())
		if err := w.org.SetRole(w.as(w.bob), organization.SetRoleRequest{OrgID: w.o.ID, UserID: w.bob.User.ID, Role: "admin,deleter"}); err != nil {
			t.Fatalf("AllowGrantingStrongerRoles: %v", err)
		}
	})
}

// RequireRole with a custom role admits only members who hold it: a
// custom role ranks 0, and ranking it let every member through.
func TestOrganization_RequireRoleCustomRole(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := r30Setup(t, e, organization.WithRoles(map[organization.Role]access.Role{"billing": organization.DefaultRoles()[organization.RoleMember]}))
		if err := w.org.SetRole(w.ownerCtx(), organization.SetRoleRequest{OrgID: w.o.ID, UserID: w.bob.User.ID, Role: "admin,billing"}); err != nil {
			t.Fatal(err)
		}
		ok := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusNoContent) })
		h := authhttp.Middleware(w.a)(w.org.RequireRole(func(*http.Request) string { return w.o.ID }, "billing")(ok))
		status := func(tok string) int {
			req := httptest.NewRequest(http.MethodGet, "/billing", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec.Code
		}
		if got := status(w.carol.Token.Reveal()); got != http.StatusForbidden {
			t.Fatalf("carol (member) passes RequireRole(billing): %d", got)
		}
		if got := status(w.bob.Token.Reveal()); got != http.StatusNoContent {
			t.Fatalf("bob (billing) is refused: %d", got)
		}
	})
}

// Two owners removing each other at the same time leave one owner: the
// last-owner rule counts with a locking read, so the second removal waits
// for the first and is refused with ErrLastOwner. A hook holds the first
// transaction open after its count until the second has counted too (or
// a timeout passes, which is what the lock makes happen).
func TestOrganization_LastOwnerUnderConcurrency(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		var arrived sync.WaitGroup
		arrived.Add(2)
		hooks := organization.Hooks{BeforeRemoveMember: func(context.Context, organization.MemberChange) error {
			arrived.Done()
			done := make(chan struct{})
			go func() { arrived.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
			}
			return nil
		}}
		w := r30Setup(t, e, organization.WithHooks(hooks))
		if err := w.org.SetRole(w.ownerCtx(), organization.SetRoleRequest{OrgID: w.o.ID, UserID: w.bob.User.ID, Role: organization.RoleOwner}); err != nil {
			t.Fatal(err)
		}
		errs := make([]error, 2)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			errs[0] = w.org.RemoveMember(w.ownerCtx(), organization.MemberRequest{OrgID: w.o.ID, UserID: w.bob.User.ID})
		}()
		go func() {
			defer wg.Done()
			errs[1] = w.org.RemoveMember(w.as(w.bob), organization.MemberRequest{OrgID: w.o.ID, UserID: w.owner.User.ID})
		}()
		wg.Wait()
		ok := 0
		for _, err := range errs {
			if err == nil {
				ok++
			}
		}
		owners := 0
		for _, m := range must[[]organization.MemberView](t)(w.org.Members(request(w.a, w.carol.Token), w.o.ID)) {
			if m.Role.Has(organization.RoleOwner) {
				owners++
			}
		}
		if ok != 1 || owners != 1 {
			t.Fatalf("concurrent removals: %d succeeded (%v), %d owners left; want exactly one and one owner", ok, errs, owners)
		}
	})
}
