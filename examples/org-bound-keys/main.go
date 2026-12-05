// Command org-bound-keys shows API keys bound to one of the app's own
// records through their metadata, and deleted with it: each member of the
// acme organization gets a key carrying {"org":"<id>"}, and when the
// organization is deleted, its AfterDeleteOrg hook deletes every key bound
// to it, the keys of people who already left included, in the same
// transaction as the organization's own rows.
//
//	go run ./org-bound-keys
//
// It prints each step and exits; the database is in memory.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/apikey"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/sqlb"
	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver
)

const (
	// memoryDSN is a private in-memory SQLite database; one connection keeps
	// it alive for the whole run.
	memoryDSN = "file::memory:"
	// baseURL is required by auth.New; nothing is served here.
	baseURL = "http://localhost:8081"
	// scopeReportsRead is the only thing the keys may do.
	scopeReportsRead = "reports:read"
	// orgMember is the metadata member that binds a key to its organization.
	orgMember = "org"
)

// newAuth wires API keys and organizations. The organization's delete hook
// deletes every key bound to it with the hook's ctx, so the keys' delete
// joins the organization delete's transaction: if anything later in that
// delete fails, the keys stay with the organization.
//
//ds:def id=orgboundkeys-newauth-5tq8wm3k owner=@khanakia stability=stable
func newAuth(db *sql.DB) (*auth.Auth, *apikey.Plugin, *organization.Plugin, error) {
	ak := apikey.New(apikey.Scopes(scopeReportsRead))
	org := organization.New(organization.WithHooks(organization.Hooks{
		AfterDeleteOrg: func(ctx context.Context, o organization.Org) error {
			_, err := ak.DeleteKeysByMetadata(ctx, map[string]string{orgMember: o.ID})
			return err
		},
	}))
	a, err := auth.New(auth.WithDB(db, sqlb.SQLiteDialect{}), auth.WithBaseURL(baseURL),
		auth.WithPlugins(email.New(email.Login(), email.NoMail()), password.New(password.WithoutRecovery()), ak, org))
	return a, ak, org, err
}

// keyFor makes userID a key bound to orgID through its metadata. CreateFor
// takes metadata without apikey.AllowMetadata, because the caller is the
// app; json.Marshal keeps an id with any character a valid JSON string.
//
//ds:def id=orgboundkeys-keyfor-8nw2xq6r owner=@khanakia stability=stable
func keyFor(ctx context.Context, ak *apikey.Plugin, userID, orgID string) (apikey.CreateResult, error) {
	meta, err := json.Marshal(map[string]string{orgMember: orgID})
	if err != nil {
		return apikey.CreateResult{}, err
	}
	return ak.CreateFor(ctx, userID, apikey.CreateRequest{Name: "reports", Scopes: []string{scopeReportsRead}, Metadata: meta}, apikey.Limits{})
}

// world is what run sets up: two organizations, alice and bob in acme with
// a key each bound to it, and carol's key bound to widgets.
type world struct {
	ak                     *apikey.Plugin
	org                    *organization.Plugin
	acme, widgets          organization.Org
	alice, bob, carol      string
	aliceKey, bobKey, cKey apikey.CreateResult
}

// setup builds the world on a, ready for run and the tests.
func setup(ctx context.Context, a *auth.Auth, ak *apikey.Plugin, org *organization.Plugin) (w world, err error) {
	w.ak, w.org = ak, org
	for _, u := range []struct {
		id   *string
		name string
	}{{&w.alice, "alice"}, {&w.bob, "bob"}, {&w.carol, "carol"}} {
		user, err := a.CreateUser(ctx, auth.NewUser{Name: u.name})
		if err != nil {
			return w, err
		}
		*u.id = user.ID
	}
	if w.acme, err = org.CreateFor(ctx, w.alice, organization.CreateRequest{Name: "Acme", Slug: "acme"}); err != nil {
		return w, err
	}
	if w.widgets, err = org.CreateFor(ctx, w.carol, organization.CreateRequest{Name: "Widgets", Slug: "widgets"}); err != nil {
		return w, err
	}
	if err := org.AddMember(ctx, w.acme.ID, w.bob, organization.RoleMember); err != nil {
		return w, err
	}
	if w.aliceKey, err = keyFor(ctx, ak, w.alice, w.acme.ID); err != nil {
		return w, err
	}
	if w.bobKey, err = keyFor(ctx, ak, w.bob, w.acme.ID); err != nil {
		return w, err
	}
	w.cKey, err = keyFor(ctx, ak, w.carol, w.widgets.ID)
	return w, err
}

// valid reports whether secret still verifies.
func (w world) valid(ctx context.Context, secret string) (bool, error) {
	v, err := w.ak.Verify(ctx, secret, scopeReportsRead)
	return v.Valid, err
}

// report prints whether each key verifies.
func (w world) report(ctx context.Context, out io.Writer, when string) error {
	for _, k := range []struct {
		who    string
		secret string
	}{{"alice@acme", w.aliceKey.Secret}, {"bob (left acme)", w.bobKey.Secret}, {"carol@widgets", w.cKey.Secret}} {
		ok, err := w.valid(ctx, k.secret)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "%s: %s key valid=%v\n", when, k.who, ok)
	}
	return nil
}

// run walks the whole story and prints each step to out.
func run(ctx context.Context, out io.Writer) error {
	db, err := sql.Open("sqlite", memoryDSN)
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	a, ak, org, err := newAuth(db)
	if err != nil {
		return err
	}
	defer a.Close()
	if _, err := a.Migrate(ctx); err != nil {
		return err
	}
	w, err := setup(ctx, a, ak, org)
	if err != nil {
		return err
	}
	// bob leaves; his key stays bound to acme through its metadata.
	if err := org.RemoveMemberFor(ctx, w.acme.ID, w.bob); err != nil {
		return err
	}
	if err := w.report(ctx, out, "before"); err != nil {
		return err
	}
	if err := org.DeleteFor(ctx, w.acme.ID); err != nil {
		return err
	}
	fmt.Fprintln(out, "deleted organization acme")
	return w.report(ctx, out, "after")
}

func main() {
	log.SetFlags(0)
	if err := run(context.Background(), os.Stdout); err != nil {
		log.Fatal(err)
	}
}
