package integration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/sqlb"
)

// urlSafeSlug is an app's narrower slug rule: no trailing or double dash.
var urlSafeSlug = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`).MatchString

// orgPost posts body to the organization route op as the world's owner and
// answers the status and the error code.
func orgPost(w *orgWorld, op, body string) (int, string) {
	h := authhttp.Handler(w.a, authhttp.Prefix("/auth"))
	hdr := http.Header{"Cookie": {authhttp.CookieName + "=" + w.owner.Token.Reveal()}, "Origin": {testBaseURL}}
	rec := c1Do(h, http.MethodPost, "/auth/organization/"+op, "application/json", body, hdr)
	var b struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &b)
	return rec.Code, b.Error.Code
}

// checkSlug answers check-slug's Available for slug as the world's owner.
func (w *orgWorld) checkSlug(t *testing.T, slug string) bool {
	t.Helper()
	return must[organization.SlugResult](t)(w.org.CheckSlug(request(w.a, w.owner.Token), slug)).Available
}

// TestOrg_ReservedSlugs: a reserved slug is refused by create (the request
// over HTTP, Create, CreateFor and EnsureOwners' organization), by a rename
// and by check-slug, after folding; several calls add up; entries
// SlugPattern never accepts change nothing; other slugs work as before.
func TestOrg_ReservedSlugs(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := orgSetup(t, e, organization.ReservedSlugs("admin", " Settings "), organization.ReservedSlugs("login", "-", "_internal"))
		ctx := request(w.a, w.owner.Token)
		for _, slug := range []string{"admin", "ADMIN", " settings", "login"} {
			if _, err := w.org.Create(ctx, organization.CreateRequest{Name: "X", Slug: slug}); !errors.Is(err, organization.ErrSlugReserved) {
				t.Fatalf("Create %q: %v, want ErrSlugReserved", slug, err)
			}
			if w.checkSlug(t, slug) {
				t.Fatalf("check-slug %q: available", slug)
			}
		}
		if code, errCode := orgPost(w, "create", `{"name":"X","slug":"admin"}`); code != http.StatusConflict || errCode != organization.ErrSlugReserved.Code {
			t.Fatalf("create over HTTP: %d %s", code, errCode)
		}
		if _, err := w.org.CreateFor(context.Background(), w.owner.User.ID, organization.CreateRequest{Name: "X", Slug: "settings"}); !errors.Is(err, organization.ErrSlugReserved) {
			t.Fatalf("CreateFor: %v", err)
		}
		if _, err := w.org.Update(ctx, organization.UpdateRequest{OrgID: w.o.ID, Data: organization.OrgUpdate{Slug: ptr("login")}}); !errors.Is(err, organization.ErrSlugReserved) {
			t.Fatalf("rename: %v", err)
		}
		if got := must[organization.Org](t)(w.org.GetFor(context.Background(), w.o.ID)); got.Slug != "acme" {
			t.Fatalf("a refused rename changed the slug: %q", got.Slug)
		}
		// Other slugs work as before.
		if !w.checkSlug(t, "widgets") {
			t.Fatal("check-slug widgets: not available")
		}
		must[organization.Org](t)(w.org.Create(ctx, organization.CreateRequest{Name: "Widgets", Slug: "widgets"}))
	})
}

// TestOrg_ReservedSlugsEnsureOwners: EnsureOwners creates its organization
// through the same rules, so a reserved OrgSlug is refused and nothing is
// written.
func TestOrg_ReservedSlugsEnsureOwners(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		org := organization.New(organization.ReservedSlugs("admin"), organization.FirstOwners())
		a := e.newAuth(t, nil, e.emailPlugin(), e.passwordPlugin(), org)
		_, err := org.EnsureOwners(context.Background(), organization.EnsureOwnersRequest{Emails: []string{"alice@example.com"}, OrgName: "Admin", OrgSlug: "admin"})
		if !errors.Is(err, organization.ErrSlugReserved) {
			t.Fatalf("EnsureOwners with a reserved slug: %v", err)
		}
		if _, err := a.FindIdentity(context.Background(), "email", "alice@example.com", true); !errors.Is(err, auth.ErrIdentityNotFound) {
			t.Fatalf("a refused EnsureOwners left a user behind: %v", err)
		}
		res := must[organization.EnsureOwnersResult](t)(org.EnsureOwners(context.Background(), organization.EnsureOwnersRequest{Emails: []string{"alice@example.com"}, OrgName: "Acme", OrgSlug: "acme"}))
		if len(res.Created) != 1 {
			t.Fatalf("EnsureOwners with a free slug: %+v", res)
		}
	})
}

// TestOrg_SlugRule: a slug SlugPattern accepts but the app's rule refuses
// is ErrBadSlug on create (HTTP and Go), on a rename and on a Before hook's
// slug, and not available at check-slug; slugs the rule accepts work.
func TestOrg_SlugRule(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		hookSlug := ""
		w := orgSetup(t, e, organization.SlugRule(urlSafeSlug), organization.WithHooks(organization.Hooks{
			BeforeCreateOrg: func(_ context.Context, o *organization.Org, _ auth.User) error {
				if hookSlug != "" {
					o.Slug = hookSlug
				}
				return nil
			},
		}))
		ctx := request(w.a, w.owner.Token)
		for _, slug := range []string{"acme-", "a--b", "Widgets-"} {
			if _, err := w.org.Create(ctx, organization.CreateRequest{Name: "X", Slug: slug}); !errors.Is(err, organization.ErrBadSlug) {
				t.Fatalf("Create %q: %v, want ErrBadSlug", slug, err)
			}
			if w.checkSlug(t, slug) {
				t.Fatalf("check-slug %q: available", slug)
			}
		}
		if code, errCode := orgPost(w, "create", `{"name":"X","slug":"x--y"}`); code != http.StatusBadRequest || errCode != organization.ErrBadSlug.Code {
			t.Fatalf("create over HTTP: %d %s", code, errCode)
		}
		if _, err := w.org.Update(ctx, organization.UpdateRequest{OrgID: w.o.ID, Data: organization.OrgUpdate{Slug: ptr("acme-")}}); !errors.Is(err, organization.ErrBadSlug) {
			t.Fatalf("rename: %v", err)
		}
		hookSlug = "hook--slug"
		if _, err := w.org.Create(ctx, organization.CreateRequest{Name: "X", Slug: "fine"}); !errors.Is(err, organization.ErrBadSlug) {
			t.Fatalf("a hook's slug: %v", err)
		}
		hookSlug = ""
		if !w.checkSlug(t, "acme-co") {
			t.Fatal("check-slug acme-co: not available")
		}
		must[organization.Org](t)(w.org.Update(ctx, organization.UpdateRequest{OrgID: w.o.ID, Data: organization.OrgUpdate{Slug: ptr("acme-co")}}))
	})
}

// TestOrg_KeepFormerSlugs: a rename keeps the old slug for the
// organization: nobody else may create or rename to it, check-slug says it
// is taken, FormerSlugOwner and FormerSlugs find it, the organization may
// take it back, and a delete releases it.
func TestOrg_KeepFormerSlugs(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := orgSetup(t, e, organization.KeepFormerSlugs())
		ctx := request(w.a, w.owner.Token)
		bg := context.Background()
		rename := func(orgID, slug string) error {
			_, err := w.org.Update(ctx, organization.UpdateRequest{OrgID: orgID, Data: organization.OrgUpdate{Slug: ptr(slug)}})
			return err
		}
		if list := must[[]organization.FormerSlug](t)(w.org.FormerSlugs(bg, w.o.ID)); len(list) != 0 {
			t.Fatalf("former slugs before any rename: %+v", list)
		}
		if err := rename(w.o.ID, "acme-co"); err != nil {
			t.Fatal(err)
		}
		list := must[[]organization.FormerSlug](t)(w.org.FormerSlugs(bg, w.o.ID))
		if len(list) != 1 || list[0].Slug != "acme" || list[0].RetiredAt.IsZero() {
			t.Fatalf("former slugs after a rename: %+v", list)
		}
		if id, ok, err := w.org.FormerSlugOwner(bg, " ACME "); err != nil || !ok || id != w.o.ID {
			t.Fatalf("FormerSlugOwner(acme) = %q %v %v", id, ok, err)
		}
		if _, ok, err := w.org.FormerSlugOwner(bg, "acme-co"); err != nil || ok {
			t.Fatalf("FormerSlugOwner of a live slug = %v %v", ok, err)
		}
		if _, ok, err := w.org.FormerSlugOwner(bg, "-"); err != nil || ok {
			t.Fatalf("FormerSlugOwner of no slug = %v %v", ok, err)
		}

		// Nobody else takes it: create (HTTP and Go), a rename, check-slug.
		if _, err := w.org.Create(ctx, organization.CreateRequest{Name: "Other", Slug: "acme"}); !errors.Is(err, organization.ErrSlugTaken) {
			t.Fatalf("Create on a former slug: %v", err)
		}
		if code, errCode := orgPost(w, "create", `{"name":"Other","slug":"acme"}`); code != http.StatusConflict || errCode != organization.ErrSlugTaken.Code {
			t.Fatalf("create over HTTP: %d %s", code, errCode)
		}
		if w.checkSlug(t, "acme") {
			t.Fatal("check-slug of a former slug: available")
		}
		widgets := must[organization.Org](t)(w.org.Create(ctx, organization.CreateRequest{Name: "Widgets", Slug: "widgets"}))
		if err := rename(widgets.ID, "acme"); !errors.Is(err, organization.ErrSlugTaken) {
			t.Fatalf("another organization renamed to a former slug: %v", err)
		}

		// The organization takes it back; the slug it leaves is kept now.
		if err := rename(w.o.ID, "acme"); err != nil {
			t.Fatalf("taking back an own former slug: %v", err)
		}
		list = must[[]organization.FormerSlug](t)(w.org.FormerSlugs(bg, w.o.ID))
		if len(list) != 1 || list[0].Slug != "acme-co" {
			t.Fatalf("former slugs after taking one back: %+v", list)
		}
		if _, ok, _ := w.org.FormerSlugOwner(bg, "acme"); ok {
			t.Fatal("a slug taken back is still a former slug")
		}
		if err := rename(w.o.ID, "acme-two"); err != nil {
			t.Fatal(err)
		}
		slugs := []string{}
		for _, f := range must[[]organization.FormerSlug](t)(w.org.FormerSlugs(bg, w.o.ID)) {
			slugs = append(slugs, f.Slug)
		}
		slices.Sort(slugs)
		if !slices.Equal(slugs, []string{"acme", "acme-co"}) {
			t.Fatalf("former slugs after two renames: %v", slugs)
		}
		// A rename that changes only the name records nothing.
		must[organization.Org](t)(w.org.Update(ctx, organization.UpdateRequest{OrgID: w.o.ID, Data: organization.OrgUpdate{Name: ptr("Acme Two")}}))
		if n := len(must[[]organization.FormerSlug](t)(w.org.FormerSlugs(bg, w.o.ID))); n != 2 {
			t.Fatalf("a name change recorded a former slug: %d", n)
		}

		// A delete releases them.
		if err := w.org.Delete(ctx, w.o.ID); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := w.org.FormerSlugOwner(bg, "acme"); err != nil || ok {
			t.Fatalf("a deleted organization's former slug is still held: %v %v", ok, err)
		}
		must[organization.Org](t)(w.org.Create(ctx, organization.CreateRequest{Name: "New Acme", Slug: "acme"}))
	})
}

// TestOrg_SlugOptionsOffByDefault: without the options nothing is reserved,
// SlugPattern alone decides, a rename frees the old slug at once, there is
// no former-slug table, and the lookups answer ErrFormerSlugsOff.
func TestOrg_SlugOptionsOffByDefault(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := orgSetup(t, e)
		ctx := request(w.a, w.owner.Token)
		must[organization.Org](t)(w.org.Create(ctx, organization.CreateRequest{Name: "Admin", Slug: "admin"}))
		must[organization.Org](t)(w.org.Create(ctx, organization.CreateRequest{Name: "Trailing", Slug: "trailing-"}))
		must[organization.Org](t)(w.org.Update(ctx, organization.UpdateRequest{OrgID: w.o.ID, Data: organization.OrgUpdate{Slug: ptr("acme-co")}}))
		must[organization.Org](t)(w.org.Create(ctx, organization.CreateRequest{Name: "Acme again", Slug: "acme"}))
		if _, _, err := w.org.FormerSlugOwner(context.Background(), "acme"); !errors.Is(err, organization.ErrFormerSlugsOff) {
			t.Fatalf("FormerSlugOwner without the option: %v", err)
		}
		if _, err := w.org.FormerSlugs(context.Background(), w.o.ID); !errors.Is(err, organization.ErrFormerSlugsOff) {
			t.Fatalf("FormerSlugs without the option: %v", err)
		}
		if slices.ContainsFunc(w.org.Tables(), func(t sqlb.Table) bool { return t.Name == organization.TableNameFormerSlug }) {
			t.Fatal("the former-slug table is declared without the option")
		}
	})
}

// TestOrg_KeepFormerSlugsFaults fails each database call of a rename and of
// a delete under KeepFormerSlugs in turn: none is reported as a success.
func TestOrg_KeepFormerSlugsFaults(t *testing.T) {
	for name, run := range map[string]func(w *orgWorld) func(context.Context) error{
		"rename": func(w *orgWorld) func(context.Context) error {
			ctx := request(w.a, w.owner.Token)
			return func(context.Context) error {
				_, err := w.org.Update(ctx, organization.UpdateRequest{OrgID: w.o.ID, Data: organization.OrgUpdate{Slug: ptr("acme-co")}})
				return err
			}
		},
		"create": func(w *orgWorld) func(context.Context) error {
			ctx := request(w.a, w.owner.Token)
			return func(context.Context) error {
				_, err := w.org.Create(ctx, organization.CreateRequest{Name: "Widgets", Slug: "widgets"})
				return err
			}
		},
		"check-slug": func(w *orgWorld) func(context.Context) error {
			ctx := request(w.a, w.owner.Token)
			return func(context.Context) error {
				_, err := w.org.CheckSlug(ctx, "widgets")
				return err
			}
		},
		"delete": func(w *orgWorld) func(context.Context) error {
			ctx := request(w.a, w.owner.Token)
			return func(context.Context) error { return w.org.Delete(ctx, w.o.ID) }
		},
		"FormerSlugs": func(w *orgWorld) func(context.Context) error {
			return func(ctx context.Context) error {
				_, err := w.org.FormerSlugs(ctx, w.o.ID)
				return err
			}
		},
		"FormerSlugOwner": func(w *orgWorld) func(context.Context) error {
			return func(ctx context.Context) error {
				_, _, err := w.org.FormerSlugOwner(ctx, "acme")
				return err
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error {
				return run(orgSetup(t, e.env, organization.KeepFormerSlugs(), organization.ReservedSlugs("admin")))
			})
		})
	}
}
