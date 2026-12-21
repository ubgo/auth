package integration

import (
	"compress/gzip"
	"context"
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/apikey"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/referral"
	"github.com/ubgo/sqlb"
)

// The upgrade to the convention's names from a database auto mode made. Every release
// from v0.1.17 to v0.1.24 created and migrated auth's tables in auto mode
// under their singular names (auth_user, auth_session, <table>_user_idx),
// with the owners' state rows in the central ledger. testdata/upgrade/v0.1.24
// holds such a database for each engine, plain and under the t_ prefix, as
// v0.1.24 left it for switchApp's configuration with two users and their
// email identities: the schema and every row, the ledger's included, dumped
// with pg_dump, mysqldump and SQLite's own quote(), each gzipped.

// loadUpgradeFixture runs the fixture of engine and tag (plain or t) on db.
func loadUpgradeFixture(t *testing.T, ctx context.Context, eng string, db *sql.DB, tag string) {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "upgrade", "v0.1.24", eng+"-"+tag+".sql.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	script, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	if eng == auth.EngineMySQL {
		// One script of many statements needs multiStatements on MySQL.
		cfg, err := mysql.ParseDSN(os.Getenv(EnvMySQLDSN))
		if err != nil {
			t.Fatal(err)
		}
		cfg.MultiStatements, cfg.ParseTime, cfg.Loc = true, true, time.UTC
		conn, err := mysql.NewConnector(cfg)
		if err != nil {
			t.Fatal(err)
		}
		multi := sql.OpenDB(conn)
		defer multi.Close()
		db = multi
	}
	if _, err := db.ExecContext(ctx, string(script)); err != nil {
		t.Fatalf("loading the v0.1.24 fixture: %v", err)
	}
}

// fixtureTables are the tables the fixture holds rows in, by the label each
// had in v0.1.24 and its label now: the two users, their email identities,
// their referral codes and the registration lock's row.
var fixtureTables = [][2]string{
	{"auth_user", auth.TableNameUser},
	{"auth_identity", auth.TableNameIdentity},
	{"auth_referral_code", referral.TableNameCode},
	{"auth_oauth_lock", oauthprovider.TableNameLock},
}

// fixtureRows is the row count of each fixture table on db under the table
// prefix, by its v0.1.24 label (before) or its label now (after).
func fixtureRows(t *testing.T, ctx context.Context, db *sql.DB, d sqlb.Dialect, prefix string, after bool) []int {
	t.Helper()
	var out []int
	for _, pair := range fixtureTables {
		name := prefix + pair[0]
		if after {
			name = prefix + pair[1]
		}
		var c int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM "+d.QuoteIdent(name)).Scan(&c); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out = append(out, c)
	}
	return out
}

// addedSinceFixture are the schema changes declared after v0.1.24 by an
// option switchApp turns on, each "<owner>: <object>" as migrate.Change names
// it: the organization member's last_active_at (RestoreActiveOnSignIn,
// organization generation 3), the API key's allowed_cidrs and
// last_used_ip (apikey generation 3) and the audit event's actor_name
// (audit generation 3). The upgrade adds them beside the renames.
func addedSinceFixture(a *auth.Auth) []string {
	return []string{
		a.PluginOwnerName(organization.PluginName) + `: table "` + a.TableName(organization.TableMember) + `" column "` + organization.ColMemberLastActiveAt + `"`,
		a.PluginOwnerName(apikey.PluginName) + `: table "` + a.TableName(apikey.TableKey) + `" column "` + apikey.ColAllowedCIDRs + `"`,
		a.PluginOwnerName(apikey.PluginName) + `: table "` + a.TableName(apikey.TableKey) + `" column "` + apikey.ColLastUsedIP + `"`,
		a.PluginOwnerName(audit.PluginName) + `: table "` + a.TableName(audit.TableEvent) + `" column "` + audit.ColActorName + `"`,
	}
}

// TestUpgrade_AutoModeSingularNamesAreRenamedInPlace is the next start of
// this release on a database v0.1.24 made, on every engine, plain and
// prefixed: it renames every table, index and unique constraint in place
// and changes nothing else (every applied change is a rename, an owner's
// state row or a change declared since, addedSinceFixture), keeps every row, leaves the database exactly as a fresh
// install of this release makes it (schemaOf: tables, columns, keys,
// indexes and constraints under the same names), and a second start writes
// nothing.
func TestUpgrade_AutoModeSingularNamesAreRenamedInPlace(t *testing.T) {
	for _, prefix := range []string{"", "t_"} {
		tag := strings.TrimSuffix(prefix, "_")
		if tag == "" {
			tag = "plain"
		}
		for _, eng := range engines(t) {
			t.Run(eng.name+"/"+tag, func(t *testing.T) {
				ctx := context.Background()
				db, d := eng.open(t)
				loadUpgradeFixture(t, ctx, eng.name, db, tag)
				rows := fixtureRows(t, ctx, db, d, prefix, false)
				if slices.Contains(rows, 0) {
					t.Fatalf("a fixture table holds no row: %v", rows)
				}
				a := switchApp(t, db, d, prefix)
				renames := conventionRenames(t, ctx, db, a)

				res, err := autoRun(t, ctx, db, a)
				if err != nil {
					t.Fatalf("the upgrade: %v", err)
				}
				added := addedSinceFixture(a)
				for _, c := range res.Applied {
					if !isRename(c, renames) && !isRename(c, added) && (c.Script != nil || !strings.HasPrefix(c.Object, "state")) {
						t.Errorf("the upgrade changed more than names: %s: %s", c.Owner, c.Object)
					}
				}
				if len(res.Findings) != 0 {
					t.Errorf("the upgrade reported %d findings:\n%v", len(res.Findings), res.Findings)
				}
				if got := fixtureRows(t, ctx, db, d, prefix, true); !slices.Equal(got, rows) || got[0] != 2 {
					t.Errorf("rows after the upgrade %v, before %v (users first, want 2)", got, rows)
				}
				again, err := autoRun(t, ctx, db, a)
				if err != nil || len(again.Applied) != 0 {
					t.Fatalf("a second start applied\n%s: %v", again.Applied.Text(), err)
				}
				sameAsFresh(t, ctx, eng, prefix, schemaOf(t, ctx, db, d))
			})
		}
	}
}
