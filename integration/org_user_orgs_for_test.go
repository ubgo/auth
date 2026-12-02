package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/organization"
)

// TestOrg_UserOrgsFor: the platform's UserOrgsFor lists the organizations
// of several users in one call, with each user's role, each list ordered by
// name, with no session. bob is a member of acme (through an invitation),
// the owner of beta (CreateFor) and an admin of widgets (AddMember); widgets
// is created before beta, so the order is the name's, not the creation's.
// carol owns widgets and is in nothing else; dave is in no organization and
// an id no user has is in none either: both are absent from the map, never
// an error.
func TestOrg_UserOrgsFor(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := orgSetup(t, e)
		ctx := context.Background()
		bob := w.orgUser(t, e, "bob@example.com")
		w.orgJoin(t, bob, "bob@example.com", organization.RoleMember)
		carol := must[auth.User](t)(w.a.CreateUser(ctx, auth.NewUser{Name: "Carol"}))
		dave := must[auth.User](t)(w.a.CreateUser(ctx, auth.NewUser{Name: "Dave"}))
		widgets := must[organization.Org](t)(w.org.CreateFor(ctx, carol.ID, organization.CreateRequest{Name: "Widgets", Slug: "widgets"}))
		if err := w.org.AddMember(ctx, widgets.ID, bob.User.ID, organization.RoleAdmin); err != nil {
			t.Fatal(err)
		}
		beta := must[organization.Org](t)(w.org.CreateFor(ctx, bob.User.ID, organization.CreateRequest{Name: "Beta", Slug: "beta"}))

		type want struct {
			id   string
			slug string
			role organization.Role
		}
		check := func(name string, got []organization.OrgWithRole, want []want) {
			t.Helper()
			if len(got) != len(want) {
				t.Fatalf("%s: %d organizations, want %d: %+v", name, len(got), len(want), got)
			}
			for i, o := range got {
				if o.ID != want[i].id || o.Slug != want[i].slug || o.Role != want[i].role {
					t.Errorf("%s[%d] = %s %s %s, want %s %s %s", name, i, o.ID, o.Slug, o.Role, want[i].id, want[i].slug, want[i].role)
				}
			}
		}

		// One call for the whole page of users; a repeated id counts once.
		got := must[map[string][]organization.OrgWithRole](t)(w.org.UserOrgsFor(ctx, w.owner.User.ID, bob.User.ID, carol.ID, dave.ID, "no-such-user", bob.User.ID))
		if len(got) != 3 {
			t.Fatalf("UserOrgsFor has %d users, want 3 (alice, bob, carol): %+v", len(got), got)
		}
		check("alice", got[w.owner.User.ID], []want{{w.o.ID, "acme", organization.RoleOwner}})
		check("bob", got[bob.User.ID], []want{
			{w.o.ID, "acme", organization.RoleMember},
			{beta.ID, "beta", organization.RoleOwner},
			{widgets.ID, "widgets", organization.RoleAdmin},
		})
		check("carol", got[carol.ID], []want{{widgets.ID, "widgets", organization.RoleOwner}})
		for name, id := range map[string]string{"dave": dave.ID, "unknown": "no-such-user"} {
			if orgs, ok := got[id]; ok {
				t.Errorf("%s is in the map with %+v, want absent", name, orgs)
			}
		}

		// The same rows as List gives bob himself, signed in.
		mine := must[[]organization.OrgWithRole](t)(w.org.List(request(w.a, bob.Token)))
		if a, b := must[[]byte](t)(json.Marshal(mine)), must[[]byte](t)(json.Marshal(got[bob.User.ID])); string(a) != string(b) {
			t.Errorf("List = %s, UserOrgsFor = %s", a, b)
		}

		// No ids, or only users in none: an empty map, no error.
		for name, ids := range map[string][]string{"no ids": nil, "none": {dave.ID, "no-such-user"}} {
			m, err := w.org.UserOrgsFor(ctx, ids...)
			if err != nil || m == nil || len(m) != 0 {
				t.Errorf("%s = %#v, %v; want an empty map and no error", name, m, err)
			}
		}

		// At most MaxMembersPage distinct ids: one more is ErrBadQuery, and
		// repeats do not count toward the cap.
		many := make([]string, organization.MaxMembersPage)
		for i := range many {
			many[i] = fmt.Sprintf("user-%d", i)
		}
		many[0] = bob.User.ID
		if m, err := w.org.UserOrgsFor(ctx, append(many, bob.User.ID)...); err != nil || len(m[bob.User.ID]) != 3 {
			t.Errorf("MaxMembersPage ids = %d orgs for bob, %v; want 3, no error", len(m[bob.User.ID]), err)
		}
		if _, err := w.org.UserOrgsFor(ctx, append(many, "one-too-many")...); !errors.Is(err, organization.ErrBadQuery) {
			t.Errorf("MaxMembersPage+1 ids = %v, want ErrBadQuery", err)
		}
	})
}
