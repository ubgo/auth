package main

import (
	"net/http"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authtest"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/organization"
)

// app is the example on the test harness: SQLite in memory, recorded mail,
// the example's own plugin list and routes.
type app struct {
	env *authtest.Env
	h   http.Handler
}

// newApp builds the app the way main does, on the harness instead of a file.
func newApp(t *testing.T) *app {
	t.Helper()
	env := authtest.New(t, authtest.WithBaseURL(baseURL), authtest.WithPlugins(func(e *authtest.Env) []auth.Plugin {
		return plugins(e.Mail)
	}))
	h, err := newHandler(env.Auth)
	if err != nil {
		t.Fatal(err)
	}
	return &app{env: env, h: h}
}

// as is a browser signed in as a new person with a verified address.
func (a *app) as(name, address string) *authtest.Browser {
	u := a.env.CreateUser(name, authtest.Identity{Kind: email.KindEmail, Value: address})
	b := a.env.Browser(a.h)
	b.SetSession(a.env.SignIn(u.ID))
	return b
}

// create posts a create and answers the response.
func create(b *authtest.Browser, name, slug string) *authtest.Response {
	return b.Post(authPrefix+"/organization/create", map[string]string{"name": name, "slug": slug})
}

// TestAddresses_AppWordsAreNotOrganizations: the app's own top-level words
// are refused as slugs, and check-slug says so before the form submits.
func TestAddresses_AppWordsAreNotOrganizations(t *testing.T) {
	a := newApp(t)
	alice := a.as("Alice", "alice@example.com")
	for _, slug := range appWords {
		if code := create(alice, "X", slug).Expect(http.StatusConflict).ErrorCode(); code != organization.ErrSlugReserved.Code {
			t.Fatalf("create %q: %s", slug, code)
		}
	}
	var res organization.SlugResult
	alice.Get(authPrefix + "/organization/check-slug?slug=settings").Expect(http.StatusOK).Decode(&res)
	if res.Available {
		t.Fatal("check-slug settings: available")
	}
}

// TestAddresses_OnlyRoutableSlugs: a slug the router cannot serve is refused
// even though SlugPattern accepts it.
func TestAddresses_OnlyRoutableSlugs(t *testing.T) {
	a := newApp(t)
	alice := a.as("Alice", "alice@example.com")
	for _, slug := range []string{"acme-", "a--b"} {
		if code := create(alice, "X", slug).Expect(http.StatusBadRequest).ErrorCode(); code != organization.ErrBadSlug.Code {
			t.Fatalf("create %q: %s", slug, code)
		}
	}
	create(alice, "Acme", "acme-co").Expect(http.StatusOK)
}

// TestAddresses_OldLinksFollowARename: after a rename an old link is sent
// on to the new address with its path and query, nobody else can take the
// old slug, and the page itself still answers only members.
func TestAddresses_OldLinksFollowARename(t *testing.T) {
	a := newApp(t)
	alice := a.as("Alice", "alice@example.com")
	bob := a.as("Bob", "bob@example.com")
	var acme organization.Org
	create(alice, "Acme", "acme").Expect(http.StatusOK).Decode(&acme)
	alice.Get("/acme/reports").Expect(http.StatusOK)

	alice.Post(authPrefix+"/organization/update", map[string]any{"orgId": acme.ID, "data": map[string]string{"slug": "acme-co"}}).Expect(http.StatusOK)
	res := bob.Get("/acme/reports?year=2026").Expect(http.StatusPermanentRedirect)
	if got := res.Header.Get("Location"); got != "/acme-co/reports?year=2026" {
		t.Fatalf("old link sent to %q", got)
	}
	var page orgAnswer
	alice.Get("/acme-co/reports").Expect(http.StatusOK).Decode(&page)
	if page.Slug != "acme-co" || page.Path != "/reports" {
		t.Fatalf("page = %+v", page)
	}
	bob.Get("/acme-co/reports").Expect(http.StatusNotFound)

	if code := create(bob, "Not Acme", "acme").Expect(http.StatusConflict).ErrorCode(); code != organization.ErrSlugTaken.Code {
		t.Fatalf("a stranger took the old slug: %s", code)
	}
}
