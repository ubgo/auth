// Command cli-keys shows an app's own command-line tool acting as the
// person with an API key: the key carries the "cli" scope, and
// auth.WithAPIKeyAccess lets such keys run the organization plugin's
// operations, so the tool lists, creates and renames the person's
// organizations exactly as the dashboard does. The person's account
// security stays out of reach: the key cannot sign the person out
// everywhere or list their keys, and a key without the scope is refused.
//
//	go run ./cli-keys
//
// It prints each step and exits; the database is in memory.
package main

import (
	"context"
	"database/sql"
	"errors"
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
	// scopeCLI is the scope of the tool's keys: what lets a key act as the
	// person in the organization plugin.
	scopeCLI = "cli"
	// scopeReports is another kind of key, for a report script.
	scopeReports = "reports:read"
)

// newAuth wires API keys and organizations, and lets a key with the cli
// scope run every organization operation as its user.
//
//ds:def id=clikeys-newauth-7wq3mz5k owner=@khanakia stability=stable
func newAuth(db *sql.DB) (*auth.Auth, *apikey.Plugin, *organization.Plugin, error) {
	ak := apikey.New(apikey.Scopes(scopeCLI, scopeReports))
	org := organization.New()
	a, err := auth.New(auth.WithDB(db, sqlb.SQLiteDialect{}), auth.WithBaseURL(baseURL),
		auth.WithPlugins(email.New(email.Login(), email.NoMail()), password.New(password.WithoutRecovery()), ak, org),
		auth.WithAPIKeyAccess(auth.APIKeyAccess{Plugins: []string{organization.PluginName}, Scope: scopeCLI}))
	return a, ak, org, err
}

// withKey is a request signed in with secret, as the tool sends it:
// Authorization: Bearer <secret>.
func withKey(a *auth.Auth, secret string) context.Context {
	return a.WithRequest(context.Background(), auth.Request{Transport: auth.TransportHTTP, Credential: auth.CredentialBearer, Token: auth.Token(secret)})
}

// answer is what a step printed: "ok" or the error's code.
func answer(err error) string {
	if err == nil {
		return "ok"
	}
	var e *auth.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return err.Error()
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
	alice, err := a.CreateUser(ctx, auth.NewUser{Name: "alice"})
	if err != nil {
		return err
	}
	// The tool's key, made once the person approved the tool's sign-in.
	cli, err := ak.CreateFor(ctx, alice.ID, apikey.CreateRequest{Name: "laptop", Scopes: []string{scopeCLI}}, apikey.Limits{})
	if err != nil {
		return err
	}
	reports, err := ak.CreateFor(ctx, alice.ID, apikey.CreateRequest{Name: "reports", Scopes: []string{scopeReports}}, apikey.Limits{})
	if err != nil {
		return err
	}
	kctx := withKey(a, cli.Secret)

	made, err := org.Create(kctx, organization.CreateRequest{Name: "Acme", Slug: "acme"})
	fmt.Fprintf(out, "cli key: create acme: %s\n", answer(err))
	if err != nil {
		return err
	}
	name := "Acme Inc"
	_, err = org.Update(kctx, organization.UpdateRequest{OrgID: made.ID, Data: organization.OrgUpdate{Name: &name}})
	fmt.Fprintf(out, "cli key: rename acme: %s\n", answer(err))
	list, err := org.List(kctx)
	fmt.Fprintf(out, "cli key: list: %s, %d organization(s)\n", answer(err), len(list))

	fmt.Fprintf(out, "cli key: sign out everywhere: %s\n", answer(a.SignOutAll(kctx)))
	_, err = ak.List(kctx)
	fmt.Fprintf(out, "cli key: list keys: %s\n", answer(err))
	_, err = org.List(withKey(a, reports.Secret))
	fmt.Fprintf(out, "reports key: list: %s\n", answer(err))
	return nil
}

func main() {
	log.SetFlags(0)
	if err := run(context.Background(), os.Stdout); err != nil {
		log.Fatal(err)
	}
}
