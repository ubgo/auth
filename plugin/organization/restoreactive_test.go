package organization_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/organization"
)

// memberColumns is the declared columns of auth_org_members for opts.
func memberColumns(t *testing.T, opts ...organization.Option) []string {
	t.Helper()
	p := organization.New(opts...)
	if _, err := auth.New(auth.WithBaseURL("https://app.example.com"), auth.WithPlugins(signIn{}, email.New(email.WithMailer(noMail)), p)); err != nil {
		t.Fatal(err)
	}
	s, err := p.Schema(auth.EngineSQLite, auth.TypesFor(auth.EngineSQLite))
	if err != nil {
		t.Fatal(err)
	}
	for _, tb := range s.Tables {
		if tb.Table == organization.TableMember {
			var cols []string
			for _, c := range tb.Columns {
				cols = append(cols, c.Name)
			}
			return cols
		}
	}
	t.Fatal("no member table")
	return nil
}

// TestRestoreActiveOnSignIn_ColumnOnlyWithTheOption: an app without the
// option keeps auth_org_members as it was; with it the membership gains the
// nullable last_active_at the restore reads.
func TestRestoreActiveOnSignIn_ColumnOnlyWithTheOption(t *testing.T) {
	if cols := memberColumns(t); slices.Contains(cols, organization.ColMemberLastActiveAt) {
		t.Fatalf("last_active_at declared without RestoreActiveOnSignIn: %v", cols)
	}
	if cols := memberColumns(t, organization.RestoreActiveOnSignIn()); !slices.Contains(cols, organization.ColMemberLastActiveAt) {
		t.Fatalf("last_active_at missing with RestoreActiveOnSignIn: %v", cols)
	}
}

// TestRestoreActiveOnSignIn_FieldMayNotShadowTheColumn: a WithFields member
// field named last_active_at is refused beside the option, as any other own
// column is, and allowed without it.
func TestRestoreActiveOnSignIn_FieldMayNotShadowTheColumn(t *testing.T) {
	field := organization.WithFields(organization.FieldsConfig{Member: []organization.Field{{Name: organization.ColMemberLastActiveAt, Type: auth.ColumnTimestamp, Nullable: true}}})
	_, err := auth.New(auth.WithBaseURL("https://app.example.com"),
		auth.WithPlugins(signIn{}, email.New(email.WithMailer(noMail)), organization.New(field, organization.RestoreActiveOnSignIn())))
	if err == nil || !strings.Contains(err.Error(), "already a column") {
		t.Fatalf("auth.New = %v, want the field refused", err)
	}
	memberColumns(t, field)
}
