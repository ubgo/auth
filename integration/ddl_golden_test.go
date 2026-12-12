package integration

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/agentauth"
	"github.com/ubgo/auth/plugin/apikey"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/deviceauth"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/emailchallenge"
	"github.com/ubgo/auth/plugin/invite"
	"github.com/ubgo/auth/plugin/jwt"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/passkey"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/auth/plugin/referral"
	"github.com/ubgo/auth/plugin/scim"
	"github.com/ubgo/auth/plugin/sessiondata"
	"github.com/ubgo/auth/plugin/sso"
	"github.com/ubgo/auth/plugin/terms"
	"github.com/ubgo/auth/plugin/twofactor"
	"github.com/ubgo/sqlb"
	"github.com/ubgo/sqlb/contrib/migrate/migratetest"
)

// envUpdateDDL rewrites the golden DDL files instead of comparing with them.
const envUpdateDDL = "AUTH_UPDATE_DDL"

// ddlDialects are the three engines the golden files cover.
var ddlDialects = map[string]sqlb.Dialect{
	auth.EnginePostgres: sqlb.PostgresDialect{},
	auth.EngineMySQL:    sqlb.MySQLDialect{},
	auth.EngineSQLite:   sqlb.SQLiteDialect{},
}

// ddlApp wires the core with every built-in plugin that owns tables, each
// with the options that add tables or columns, so its MigrationSQL is the whole schema
// the library can create on an engine.
func ddlApp(t *testing.T, d sqlb.Dialect, opts ...auth.Option) *auth.Auth {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	jw := jwt.New(jwt.WithSigningKey(key), jwt.Issuer(testBaseURL), jwt.SignOnly())
	plugins := []auth.Plugin{
		email.New(email.Login(), email.Recover(), email.WithMailer(&mailbox{})), password.New(password.History(3)),
		organization.New(organization.Teams(organization.TeamsConfig{}), organization.DynamicRoles(organization.DynamicRolesConfig{}), organization.RestoreActiveOnSignIn()),
		apikey.New(apikey.Scopes("s")), twofactor.New(twofactor.WithEncryptionKey(twoFactorKey)),
		oauth.New(oauth.WithProviders(oauth.GitHub("cid", "secret")), oauth.StoreTokens()),
		passkey.New(), audit.New(), emailchallenge.New(), invite.New(), referral.New(), terms.New(terms.Current("v1")), sessiondata.New(),
		deviceauth.New(), sso.New(), scim.New(scim.Connections(scim.Connection{ID: "acme", Credentials: []scim.Credential{{ID: "k", Token: scimToken}}})), jw, oauthprovider.New(jw, oauthprovider.Issuer(testBaseURL), oauthprovider.LoginPage("/login")),
		agentauth.New(agentauth.Capabilities(agentauth.Capability{Name: aaRead})),
	}
	// The handle is never used: MigrationSQL only renders. WithDBRateStore and
	// the outbox need one to add their tables.
	db, _ := openSQLite(t)
	all := append([]auth.Option{
		auth.WithDB(db, d), auth.WithBaseURL(testBaseURL), auth.WithSecret(parityAppSecret),
		auth.WithDBRateStore(), auth.WithDeliveryOutbox(), auth.WithPlugins(plugins...),
	}, opts...)
	a, err := auth.New(all...)
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	return a
}

// TestDDL_DefaultIsByteIdentical pins, on each engine, for the core and
// every table-owning built-in plugin, two scripts against golden files:
//
//   - the frozen history (Migrations) against testdata/ddl/<engine>.sql, the
//     files the numbered releases rendered (first before SQLTypes.ID existed,
//     last by the final numbered release). Adoption checks every old ledger
//     row against this history, so one changed byte here would refuse every
//     install that release made; these files are never rewritten.
//   - the declared tables as auto mode creates them on an empty database
//     (MigrationSQL) against testdata/ddl/auto/<engine>.sql, rewritten with
//     AUTH_UPDATE_DDL=1 and reviewed like code.
func TestDDL_DefaultIsByteIdentical(t *testing.T) {
	for engine, d := range ddlDialects {
		a := ddlApp(t, d)
		hist, err := a.Migrations()
		if err != nil {
			t.Fatalf("%s: %v", engine, err)
		}
		legacyPath := filepath.Join("testdata", "ddl", engine+".sql")
		want, err := os.ReadFile(legacyPath)
		if err != nil {
			t.Fatal(err)
		}
		// ddlApp never set WithSweepSchedule when these files were
		// rendered, so the last numbered release made no 0010_sweep_run for
		// it; the history lists it for every configuration.
		hist = slices.DeleteFunc(hist, func(m auth.Migration) bool { return m.Owner == auth.CorePluginName && m.Name == "0010_sweep_run" })
		if got := numberedSQL(hist); got != string(want) {
			t.Errorf("%s: the frozen history drifted from %s at %s", engine, legacyPath, firstDiff(got, string(want)))
		}

		got, err := a.MigrationSQL()
		if err != nil {
			t.Fatalf("%s: %v", engine, err)
		}
		path := filepath.Join("testdata", "ddl", "auto", engine+".sql")
		if os.Getenv(envUpdateDDL) != "" {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("%s: the declared DDL drifted from %s at %s", engine, path, firstDiff(got, string(want)))
		}
	}
}

// numberedSQL renders numbered migrations the way every numbered release's
// MigrationSQL did: "-- <owner> <name>", each statement and ";", a blank
// line.
func numberedSQL(ms []auth.Migration) string {
	var b strings.Builder
	for _, m := range ms {
		fmt.Fprintf(&b, "-- %s %s\n", m.Owner, m.Name)
		for _, st := range m.Statements {
			b.WriteString(st)
			b.WriteString(";\n")
		}
		b.WriteString("\n")
	}
	return b.String()
}

// TestDDL_GenerationsAreRaisedWithEveryChange holds every owner auth
// contributes, the core and each table-owning plugin with the options that
// add tables, to contrib/migrate's generation rule on each engine: a
// declaration that changes without its Generation raised fails here, not in
// a rolling deploy. testdata/generations.txt is rewritten with
// SQLB_UPDATE_GENERATIONS=1 and reviewed like code.
func TestDDL_GenerationsAreRaisedWithEveryChange(t *testing.T) {
	for _, engine := range []string{auth.EnginePostgres, auth.EngineMySQL, auth.EngineSQLite} {
		d := ddlDialects[engine]
		cs, err := ddlApp(t, d).Contributions()
		if err != nil {
			t.Fatalf("%s: %v", engine, err)
		}
		migratetest.Generations(t, filepath.Join("testdata", "generations.txt"), d, cs...)
	}
}

// firstDiff names the first line where got and want differ.
func firstDiff(got, want string) string {
	g, w := strings.Split(got, "\n"), strings.Split(want, "\n")
	for i := 0; i < len(g) || i < len(w); i++ {
		var gl, wl string
		if i < len(g) {
			gl = g[i]
		}
		if i < len(w) {
			wl = w[i]
		}
		if gl != wl {
			return fmt.Sprintf("line %d:\n got %s\nwant %s", i+1, gl, wl)
		}
	}
	return "no line (length only)"
}
