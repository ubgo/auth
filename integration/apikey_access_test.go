package integration

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/apikey"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/password"
)

// keyRequest is a request signed in with an API key sent as a Bearer token.
func keyRequest(a *auth.Auth, secret string) context.Context {
	return a.WithRequest(context.Background(), auth.Request{
		Transport: auth.TransportHTTP, Client: auth.Client{IP: "203.0.113.9", UserAgent: "acme-cli"},
		Credential: auth.CredentialBearer, Token: auth.Token(secret),
	})
}

// TestAPIKeyAccess_OffByDefault: without WithAPIKeyAccess a key is refused
// every SignedIn operation of a plugin, as before.
func TestAPIKeyAccess_OffByDefault(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw := e.emailPlugin(), e.passwordPlugin()
		ak := apikey.New(apikey.Scopes("cli"))
		org := organization.New()
		a := e.newAuth(t, nil, em, pw, ak, org)
		up := signUpVerified(t, e, a, pw, em)
		made := must[apikey.CreateResult](t)(ak.Create(request(a, up.Token), apikey.CreateRequest{Name: "laptop", Scopes: []string{"cli"}}))
		if _, err := org.List(keyRequest(a, made.Secret)); !errors.Is(err, auth.ErrAPIKeyRefused) {
			t.Fatalf("organization list with a key, no option: %v", err)
		}
		if a.APIKeyMayRun(organization.EndpointList) {
			t.Fatal("APIKeyMayRun without the option")
		}
	})
}

// TestAPIKeyAccess_Lifecycle walks a command-line tool's key: made after a
// sign-in, it does the person's workspace work (list, create, members,
// invite, rename), never their account security (sessions, keys, password),
// a key without the rule's scope is refused, and a revoked key is signed
// out.
func TestAPIKeyAccess_Lifecycle(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw := e.emailPlugin(), e.passwordPlugin()
		ak := apikey.New(apikey.Scopes("cli", "reports"))
		org := organization.New()
		a := e.newAuth(t, []auth.Option{auth.WithAPIKeyAccess(auth.APIKeyAccess{Plugins: []string{organization.PluginName}, Scope: "cli"})}, em, pw, ak, org)
		up := signUpVerified(t, e, a, pw, em)
		browser := request(a, up.Token)

		cli := must[apikey.CreateResult](t)(ak.Create(browser, apikey.CreateRequest{Name: "laptop", Scopes: []string{"cli"}}))
		other := must[apikey.CreateResult](t)(ak.Create(browser, apikey.CreateRequest{Name: "reports", Scopes: []string{"reports"}}))
		kctx := keyRequest(a, cli.Secret)

		// What the person's dashboard does with workspaces works with the key.
		made := must[organization.Org](t)(org.Create(kctx, organization.CreateRequest{Name: "Widgets", Slug: "widgets"}))
		list := must[[]organization.OrgWithRole](t)(org.List(kctx))
		if len(list) != 1 || list[0].ID != made.ID {
			t.Fatalf("list with the key = %+v", list)
		}
		members := must[[]organization.MemberView](t)(org.Members(kctx, made.ID))
		if len(members) != 1 || members[0].User.ID != up.User.ID {
			t.Fatalf("members with the key = %+v", members)
		}
		if err := org.Invite(kctx, organization.InviteRequest{OrgID: made.ID, Email: "bob@example.com", Role: organization.RoleMember}); err != nil {
			t.Fatalf("invite with the key: %v", err)
		}
		name := "Widgets Inc"
		if _, err := org.Update(kctx, organization.UpdateRequest{OrgID: made.ID, Data: organization.OrgUpdate{Name: &name}}); err != nil {
			t.Fatalf("update with the key: %v", err)
		}
		if !a.APIKeyMayRun(organization.EndpointList) || a.APIKeyMayRun(auth.EndpointSignOutAll) {
			t.Fatal("APIKeyMayRun")
		}
		// The active organization lives on a session row; a key has none.
		if _, err := org.SetActive(kctx, organization.SetActiveRequest{OrgID: made.ID}); !errors.Is(err, auth.ErrSessionDataUnavailable) {
			t.Fatalf("set-active with the key: %v", err)
		}

		// Account security stays refused.
		refused := map[string]error{}
		refused["sign-out-all"] = a.SignOutAll(kctx)
		_, refused["sessions"] = a.ListSessions(kctx)
		_, refused["apikey list"] = ak.List(kctx)
		refused["apikey revoke"] = ak.Revoke(kctx, other.Key.ID)
		refused["password change"] = pw.Change(kctx, password.ChangeRequest{Current: "x", New: "stolen by a script"})
		for what, err := range refused {
			if !errors.Is(err, auth.ErrAPIKeyRefused) {
				t.Errorf("%s with the key: %v, want auth.api_key_refused", what, err)
			}
		}

		// Another person's key gets only what that person may do: bob is
		// no member of widgets.
		bob := must[auth.User](t)(a.CreateUser(context.Background(), auth.NewUser{Name: "bob"}))
		bobKey := must[apikey.CreateResult](t)(ak.CreateFor(context.Background(), bob.ID, apikey.CreateRequest{Name: "bob", Scopes: []string{"cli"}}, apikey.Limits{}))
		if _, err := org.Members(keyRequest(a, bobKey.Secret), made.ID); err == nil {
			t.Fatal("bob's key read the members of an organization bob is not in")
		}
		if l := must[[]organization.OrgWithRole](t)(org.List(keyRequest(a, bobKey.Secret))); len(l) != 0 {
			t.Fatalf("bob's key lists %+v", l)
		}

		// A key without the rule's scope is refused as before.
		if _, err := org.List(keyRequest(a, other.Secret)); !errors.Is(err, auth.ErrAPIKeyRefused) {
			t.Fatalf("list with a key without the scope: %v", err)
		}

		// Revoked from the browser, the key is signed out.
		if err := ak.Revoke(browser, cli.Key.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := org.List(keyRequest(a, cli.Secret)); !errors.Is(err, auth.ErrSignedOut) {
			t.Fatalf("list with a revoked key: %v", err)
		}
	})
}

// TestAPIKeyAccess_Operations: a rule naming single operations allows those
// and no other of the plugin.
func TestAPIKeyAccess_Operations(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw := e.emailPlugin(), e.passwordPlugin()
		ak := apikey.New(apikey.Scopes("cli"))
		org := organization.New()
		a := e.newAuth(t, []auth.Option{auth.WithAPIKeyAccess(auth.APIKeyAccess{Operations: []auth.EndpointID{organization.EndpointList}})}, em, pw, ak, org)
		up := signUpVerified(t, e, a, pw, em)
		made := must[apikey.CreateResult](t)(ak.Create(request(a, up.Token), apikey.CreateRequest{Name: "laptop", Scopes: []string{"cli"}}))
		kctx := keyRequest(a, made.Secret)
		if _, err := org.List(kctx); err != nil {
			t.Fatalf("list, named: %v", err)
		}
		if _, err := org.Create(kctx, organization.CreateRequest{Name: "Widgets", Slug: "widgets"}); !errors.Is(err, auth.ErrAPIKeyRefused) {
			t.Fatalf("create, not named: %v", err)
		}
	})
}

// TestAPIKeyAccess_Wiring: New refuses a rule that names nothing, a plugin
// or an operation nothing registered, and an operation a key never runs.
func TestAPIKeyAccess_Wiring(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		cases := []struct {
			name string
			rule auth.APIKeyAccess
			want string
		}{
			{"empty", auth.APIKeyAccess{Scope: "cli"}, "names no plugin and no operation"},
			{"unknown plugin", auth.APIKeyAccess{Plugins: []string{"organisation"}}, `plugin "organisation"`},
			{"unknown operation", auth.APIKeyAccess{Operations: []auth.EndpointID{"organization.lst"}}, `"organization.lst"`},
			{"fresh", auth.APIKeyAccess{Operations: []auth.EndpointID{apikey.EndpointCreate}}, "never runs"},
			{"no api key", auth.APIKeyAccess{Operations: []auth.EndpointID{auth.EndpointSignOutAll}}, "never runs"},
			{"no api key, apikey plugin", auth.APIKeyAccess{Operations: []auth.EndpointID{apikey.EndpointList}}, "NoAPIKey"},
		}
		for _, c := range cases {
			_, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL),
				auth.WithPlugins(e.emailPlugin(), e.passwordPlugin(), apikey.New(apikey.Scopes("cli")), organization.New()),
				auth.WithAPIKeyAccess(c.rule))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %v, want an error naming %s", c.name, err, c.want)
			}
		}
		// A whole plugin skips what a key never runs, and "core" is a plugin.
		a, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL),
			auth.WithPlugins(e.emailPlugin(), e.passwordPlugin(), apikey.New(apikey.Scopes("cli"))),
			auth.WithAPIKeyAccess(auth.APIKeyAccess{Plugins: []string{auth.CorePluginName, apikey.PluginName}}))
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []auth.EndpointID{auth.EndpointSignOut, auth.EndpointSignOutAll, auth.EndpointSessions, auth.EndpointRevokeSession, auth.EndpointDeleteAccount, apikey.EndpointList, apikey.EndpointRevoke, apikey.EndpointGet} {
			if a.APIKeyMayRun(id) {
				t.Errorf("a key may run %s", id)
			}
		}
		if !a.APIKeyMayRun(auth.EndpointSession) || !a.APIKeyMayRun(auth.EndpointProfile) {
			t.Error("core.session and core.profile are allowed by naming core")
		}
	})
}
