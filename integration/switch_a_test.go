package integration

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/ldap"
	"github.com/ubgo/auth/plugin/metadata"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/sqlb"
)

// The switch to auto mode for the table-owning plugins ddlApp does not wire,
// and for the options that change what a wired one declares: metadata,
// ldap, password without History (no history table) and audit writing to a
// sink (no table at all). The same two checks as switch_test.go: an install
// of the last numbered release is adopted with no change and no finding, and
// a fresh install is created once and then silent.

// switchAppA is the core with those plugins on db, under prefix.
func switchAppA(t *testing.T, db *sql.DB, d sqlb.Dialect, prefix string) *auth.Auth {
	t.Helper()
	nobody := ldap.DirectoryFunc(func(context.Context, string, string) (ldap.Entry, error) {
		return ldap.Entry{}, ldap.ErrInvalidCredentials
	})
	sink := audit.SinkFunc(func(context.Context, audit.Event) error { return nil })
	a, err := auth.New(
		auth.WithDB(db, d), auth.WithBaseURL(testBaseURL), auth.WithSecret(parityAppSecret), auth.WithTablePrefix(prefix),
		auth.WithPlugins(
			email.New(email.Login(), email.Recover(), email.WithMailer(&mailbox{})), password.New(),
			metadata.New(), ldap.New(ldap.WithDirectory(nobody)), audit.New(audit.To(sink)),
		),
	)
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	return a
}

// TestSwitchA_AnInstallOfTheLastNumberedReleaseIsAdoptedUnchanged is the
// switch for switchAppA on every engine, plain and prefixed.
func TestSwitchA_AnInstallOfTheLastNumberedReleaseIsAdoptedUnchanged(t *testing.T) {
	for _, prefix := range []string{"", "t_"} {
		for _, eng := range engines(t) {
			t.Run(eng.name+"/"+prefix, func(t *testing.T) {
				ctx := context.Background()
				db, d := eng.open(t)
				a := switchAppA(t, db, d, prefix)
				ms := legacyInstall(t, ctx, db, a)
				// Nothing pending before the first start (the status gate) but
				// the renames to the convention's names.
				renames := conventionRenames(t, ctx, db, a)
				st, err := a.MigrationStatus(ctx)
				if err != nil {
					t.Fatalf("status before the switch: %v", err)
				}
				statusIsRenames(t, st, renames)

				res, err := autoRun(t, ctx, db, a)
				if err != nil {
					t.Fatalf("switch: %v", err)
				}
				if len(res.Adopted) != len(ms) {
					t.Errorf("adopted %d rows, the old ledger has %d", len(res.Adopted), len(ms))
				}
				for _, c := range res.Applied {
					if !isRename(c, renames) && (c.Script != nil || !strings.HasPrefix(c.Object, "state")) {
						t.Errorf("the switch changed the schema: %s: %s", c.Owner, c.Object)
					}
				}
				if len(res.Findings) != 0 {
					t.Errorf("the switch reported %d findings:\n%v", len(res.Findings), res.Findings)
				}
				again, err := autoRun(t, ctx, db, a)
				if err != nil || len(again.Applied) != 0 || len(again.Adopted) != 0 {
					t.Fatalf("a second start adopted %d and applied\n%s: %v", len(again.Adopted), again.Applied.Text(), err)
				}
				if done, err := a.Migrate(ctx); err != nil || len(done) != 0 {
					t.Fatalf("Migrate after the switch: %v, %v", done, err)
				}
			})
		}
	}
}

// TestSwitchA_AFreshInstallIsCreatedOnceAndThenSilent is a database no
// release migrated, for switchAppA.
func TestSwitchA_AFreshInstallIsCreatedOnceAndThenSilent(t *testing.T) {
	for _, prefix := range []string{"", "t_"} {
		for _, eng := range engines(t) {
			t.Run(eng.name+"/"+prefix, func(t *testing.T) {
				ctx := context.Background()
				db, d := eng.open(t)
				a := switchAppA(t, db, d, prefix)
				first, err := a.Migrate(ctx)
				if err != nil || len(first) == 0 {
					t.Fatalf("fresh Migrate applied %d changes: %v", len(first), err)
				}
				again, err := a.Migrate(ctx)
				if err != nil || len(again) != 0 {
					t.Fatalf("a second Migrate applied %v: %v", again, err)
				}
				st, err := a.MigrationStatus(ctx)
				if err != nil || len(st) != 0 {
					t.Fatalf("status after Migrate: %v, %v", st, err)
				}
			})
		}
	}
}
