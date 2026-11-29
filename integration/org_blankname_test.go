package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/organization"
)

// blankNames are names that hold nothing once trimmed.
var blankNames = []string{"", " ", "\t\n "}

// TestOrg_BlankNameIsRefused: an organization's name is trimmed and may not
// be blank, on create and update, from Go, over HTTP and from a Before hook;
// nothing is written by a refused call, and a row stored blank before the
// rule existed can still have its other fields changed.
func TestOrg_BlankNameIsRefused(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		var blankHook bool
		w := orgSetup(t, e, organization.WithHooks(organization.Hooks{
			BeforeCreateOrg: func(_ context.Context, o *organization.Org, _ auth.User) error {
				if blankHook {
					o.Name = "  "
				}
				return nil
			},
			BeforeUpdateOrg: func(_ context.Context, _ organization.Org, o *organization.Org) error {
				if blankHook {
					o.Name = ""
				}
				return nil
			},
		}))
		ctx := request(w.a, w.owner.Token)

		for _, name := range blankNames {
			if _, err := w.org.Create(ctx, organization.CreateRequest{Name: name, Slug: "widgets"}); !errors.Is(err, organization.ErrNameRequired) {
				t.Fatalf("create with name %q: %v", name, err)
			}
			n := name
			if _, err := w.org.Update(ctx, organization.UpdateRequest{OrgID: w.o.ID, Data: organization.OrgUpdate{Name: &n}}); !errors.Is(err, organization.ErrNameRequired) {
				t.Fatalf("update to name %q: %v", name, err)
			}
		}
		if _, err := w.org.CreateFor(context.Background(), w.owner.User.ID, organization.CreateRequest{Name: " ", Slug: "widgets"}); !errors.Is(err, organization.ErrNameRequired) {
			t.Fatalf("CreateFor with a blank name: %v", err)
		}

		// A name with spaces around it is stored trimmed.
		o := must[organization.Org](t)(w.org.Create(ctx, organization.CreateRequest{Name: "  Widgets  ", Slug: "widgets"}))
		if o.Name != "Widgets" {
			t.Fatalf("stored name = %q", o.Name)
		}
		renamed := " Widgets Co "
		if o = must[organization.Org](t)(w.org.Update(ctx, organization.UpdateRequest{OrgID: o.ID, Data: organization.OrgUpdate{Name: &renamed}})); o.Name != "Widgets Co" {
			t.Fatalf("updated name = %q", o.Name)
		}

		// A Before hook that blanks the name is held to the same rule.
		blankHook = true
		if _, err := w.org.Create(ctx, organization.CreateRequest{Name: "Gadgets", Slug: "gadgets"}); !errors.Is(err, organization.ErrNameRequired) {
			t.Fatalf("create blanked by a hook: %v", err)
		}
		logo := "https://cdn.example.com/acme.png"
		if _, err := w.org.Update(ctx, organization.UpdateRequest{OrgID: w.o.ID, Data: organization.OrgUpdate{Logo: &logo}}); !errors.Is(err, organization.ErrNameRequired) {
			t.Fatalf("update blanked by a hook: %v", err)
		}
		blankHook = false
		if got := must[organization.Org](t)(w.org.Get(ctx, organization.GetRequest{OrgID: w.o.ID})); got.Name != "Acme" || got.Logo != nil {
			t.Fatalf("a refused update changed the row: %+v", got)
		}
		if list := must[[]organization.OrgWithRole](t)(w.org.List(ctx)); len(list) != 2 {
			t.Fatalf("organizations after the refusals = %d, want 2", len(list))
		}

		// Over HTTP the refusal is a 400 with the stable code.
		h := authhttp.Handler(w.a, authhttp.Prefix("/auth"))
		hdr := http.Header{"Cookie": {authhttp.CookieName + "=" + w.owner.Token.Reveal()}, "Origin": {testBaseURL}}
		for path, body := range map[string]string{
			"/auth/organization/create": `{"name":"   ","slug":"blank-http"}`,
			"/auth/organization/update": `{"orgId":"` + w.o.ID + `","data":{"name":" "}}`,
		} {
			rec := c1Do(h, http.MethodPost, path, "application/json", body, hdr)
			var b struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &b)
			if rec.Code != http.StatusBadRequest || b.Error.Code != organization.ErrNameRequired.Code {
				t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
			}
		}

		// A row stored blank before the rule existed: its other fields can
		// still change, and its name only to a real one.
		if _, err := e.db.Exec("UPDATE "+tbl(organization.TableNameOrg)+" SET name = '' WHERE id = "+e.d.Placeholder(1), w.o.ID); err != nil {
			t.Fatal(err)
		}
		if got := must[organization.Org](t)(w.org.Update(ctx, organization.UpdateRequest{OrgID: w.o.ID, Data: organization.OrgUpdate{Logo: &logo}})); got.Name != "" || got.Logo == nil {
			t.Fatalf("legacy blank row, logo change = %+v", got)
		}
		blank := " "
		if _, err := w.org.Update(ctx, organization.UpdateRequest{OrgID: w.o.ID, Data: organization.OrgUpdate{Name: &blank}}); !errors.Is(err, organization.ErrNameRequired) {
			t.Fatalf("legacy blank row, blank rename: %v", err)
		}
	})
}

// TestOrg_BlankTeamNameIsRefused: the same rule for teams, on create-team,
// update-team and the default team.
func TestOrg_BlankTeamNameIsRefused(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		var blankHook bool
		w := orgSetup(t, e, organization.Teams(organization.TeamsConfig{}), organization.WithHooks(organization.Hooks{
			BeforeCreateTeam: func(_ context.Context, team *organization.Team) error {
				if blankHook {
					team.Name = " "
				}
				return nil
			},
			BeforeUpdateTeam: func(_ context.Context, _ organization.Team, team *organization.Team) error {
				if blankHook {
					team.Name = ""
				}
				return nil
			},
		}))
		ctx := request(w.a, w.owner.Token)
		teams := must[[]organization.Team](t)(w.org.ListTeams(ctx, w.o.ID))
		if len(teams) != 1 {
			t.Fatalf("default teams = %+v", teams)
		}
		for _, name := range blankNames {
			if _, err := w.org.CreateTeam(ctx, organization.CreateTeamRequest{OrgID: w.o.ID, Name: name}); !errors.Is(err, organization.ErrTeamNameRequired) {
				t.Fatalf("create-team with name %q: %v", name, err)
			}
			n := name
			if _, err := w.org.UpdateTeam(ctx, organization.UpdateTeamRequest{TeamID: teams[0].ID, Data: organization.TeamUpdate{Name: &n}}); !errors.Is(err, organization.ErrTeamNameRequired) {
				t.Fatalf("update-team to name %q: %v", name, err)
			}
		}
		team := must[organization.Team](t)(w.org.CreateTeam(ctx, organization.CreateTeamRequest{OrgID: w.o.ID, Name: " Design "}))
		if team.Name != "Design" {
			t.Fatalf("stored team name = %q", team.Name)
		}
		// A Before hook that blanks the name is held to the same rule.
		blankHook = true
		if _, err := w.org.CreateTeam(ctx, organization.CreateTeamRequest{OrgID: w.o.ID, Name: "Support"}); !errors.Is(err, organization.ErrTeamNameRequired) {
			t.Fatalf("create-team blanked by a hook: %v", err)
		}
		other := "Support"
		if _, err := w.org.UpdateTeam(ctx, organization.UpdateTeamRequest{TeamID: team.ID, Data: organization.TeamUpdate{Name: &other}}); !errors.Is(err, organization.ErrTeamNameRequired) {
			t.Fatalf("update-team blanked by a hook: %v", err)
		}
		blankHook = false
		if got := must[[]organization.Team](t)(w.org.ListTeams(ctx, w.o.ID)); len(got) != 2 {
			t.Fatalf("teams after the refusals = %d, want 2", len(got))
		}

	})
}

// TestOrg_BlankDefaultTeamName: a DefaultTeamName that answers blank fails
// the organization's create, which leaves nothing behind.
func TestOrg_BlankDefaultTeamName(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		blank := func(context.Context, organization.Org, auth.User) (string, error) { return " ", nil }
		w := &orgWorld{em: e.emailPlugin(), pw: e.passwordPlugin(), org: organization.New(organization.Teams(organization.TeamsConfig{DefaultTeamName: blank}))}
		w.a = e.newAuth(t, nil, w.em, w.pw, w.org)
		w.owner = signUpVerified(t, e, w.a, w.pw, w.em)
		ctx := request(w.a, w.owner.Token)
		if _, err := w.org.Create(ctx, organization.CreateRequest{Name: "Widgets", Slug: "widgets"}); !errors.Is(err, organization.ErrTeamNameRequired) {
			t.Fatalf("blank default team name: %v", err)
		}
		if list := must[[]organization.OrgWithRole](t)(w.org.List(ctx)); len(list) != 0 {
			t.Fatalf("a refused create left %d organizations", len(list))
		}
	})
}
