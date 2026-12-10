package integration

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/siwe"
	"github.com/ubgo/auth/plugin/webhook"
	"github.com/ubgo/sqlb"
)

// The switch for what ddlApp does not wire: siwe, webhook, and the
// organization options whose tables and columns exist only when they are on
// (Domains, FirstOwners, KeepFormerSlugs, WithFields), each declared table
// required to match what its numbered migrations made, and organization
// with no option, whose optional tables are then neither declared nor in
// the history.

// switchBFields is one WithFields column of every portable type a field
// migration wrote, with and without a default, on every table that takes
// fields.
var switchBFields = organization.FieldsConfig{
	Org: []organization.Field{
		{Name: "plan", Type: auth.ColumnText, Nullable: true},
		{Name: "seats", Type: auth.ColumnInt, Default: "5"},
		{Name: "trial", Type: auth.ColumnBool, Default: "false"},
		{Name: "renews_at", Type: auth.ColumnTimestamp, Nullable: true},
	},
	Member:     []organization.Field{{Name: "title", Type: auth.ColumnText, Default: "''"}},
	Invitation: []organization.Field{{Name: "note", Type: auth.ColumnText, Nullable: true}},
	Team:       []organization.Field{{Name: "color", Type: auth.ColumnText, Default: "'grey'", Required: true}},
	Role:       []organization.Field{{Name: "level", Type: auth.ColumnInt, Nullable: true}},
}

// switchBConfigs are the organization configurations the switch is checked
// for: every option that adds a table or a column, and none.
var switchBConfigs = map[string][]organization.Option{
	"all": {
		organization.Teams(organization.TeamsConfig{}), organization.DynamicRoles(organization.DynamicRolesConfig{}),
		organization.Domains(organization.DomainsConfig{}), organization.FirstOwners(), organization.KeepFormerSlugs(),
		organization.WithFields(switchBFields),
	},
	"plain": nil,
}

// switchBApp wires siwe, webhook and organization with orgOpts on db, under
// prefix.
func switchBApp(t *testing.T, db *sql.DB, d sqlb.Dialect, prefix string, orgOpts []organization.Option) *auth.Auth {
	t.Helper()
	a, err := auth.New(
		auth.WithDB(db, d), auth.WithBaseURL(testBaseURL), auth.WithSecret(parityAppSecret), auth.WithTablePrefix(prefix),
		auth.WithPlugins(email.New(email.Login(), email.WithMailer(&mailbox{})), organization.New(orgOpts...), siwe.New(), webhook.New()),
	)
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	return a
}

// TestSwitchB_AnInstallOfTheLastNumberedReleaseIsAdoptedUnchanged is
// TestSwitch_AnInstallOfTheLastNumberedReleaseIsAdoptedUnchanged for
// switchBApp: every old ledger row adopted, nothing applied or reported,
// and a second start silent. On MySQL the last numbered release could not
// create webhook's endpoint table (its row passed MySQL's row-size limit),
// so that install has no webhook tables and the switch creates them.
func TestSwitchB_AnInstallOfTheLastNumberedReleaseIsAdoptedUnchanged(t *testing.T) {
	for cfg, orgOpts := range switchBConfigs {
		for _, prefix := range []string{"", "t_"} {
			for _, eng := range engines(t) {
				t.Run(cfg+"/"+eng.name+"/"+prefix, func(t *testing.T) {
					ctx := context.Background()
					db, d := eng.open(t)
					a := switchBApp(t, db, d, prefix, orgOpts)
					noWebhook := func(m auth.Migration) bool { return eng.name == auth.EngineMySQL && m.Owner == webhook.PluginName }
					ms := legacyInstall(t, ctx, db, a, noWebhook)
					created := eng.name == auth.EngineMySQL
					// Nothing pending before the first start (the status gate)
					// but the renames to the convention's names, and on MySQL the webhook
					// tables that release could not make.
					renames := conventionRenames(t, ctx, db, a)
					st, err := a.MigrationStatus(ctx)
					if err != nil {
						t.Fatalf("status before the switch: %v", err)
					}
					if !created {
						statusIsRenames(t, st, renames)
					}

					res, err := autoRun(t, ctx, db, a)
					if err != nil {
						t.Fatalf("switch: %v", err)
					}
					if len(res.Adopted) != len(ms) {
						t.Errorf("adopted %d rows, the old ledger has %d", len(res.Adopted), len(ms))
					}
					webhookOwner, made := a.PluginOwnerName(webhook.PluginName), 0
					for _, c := range res.Applied {
						switch {
						case created && c.Owner == webhookOwner && strings.HasPrefix(c.Object, "table") && c.Script != nil:
							made++
						case isRename(c, renames):
						case c.Script != nil || !strings.HasPrefix(c.Object, "state"):
							t.Errorf("the switch changed the schema: %s: %s", c.Owner, c.Object)
						}
					}
					if created && made != 2 {
						t.Errorf("the switch created %d webhook tables on MySQL, want 2", made)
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
}

// TestSwitchB_AFreshInstallIsCreatedOnceAndThenSilent is
// TestSwitch_AFreshInstallIsCreatedOnceAndThenSilent for switchBApp.
func TestSwitchB_AFreshInstallIsCreatedOnceAndThenSilent(t *testing.T) {
	for cfg, orgOpts := range switchBConfigs {
		for _, prefix := range []string{"", "t_"} {
			for _, eng := range engines(t) {
				t.Run(cfg+"/"+eng.name+"/"+prefix, func(t *testing.T) {
					ctx := context.Background()
					db, d := eng.open(t)
					a := switchBApp(t, db, d, prefix, orgOpts)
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
}
