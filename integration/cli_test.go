package integration

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authcli"
)

func TestCLI_StatusDryRunMigrate(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		note := tbl("app_cli_note")
		app := func(stmt string) *auth.Auth {
			a, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithRateStore(auth.NewMemoryRateStore(e.clock.Now)),
				auth.WithPlugins(e.emailPlugin(), e.passwordPlugin(), &changedNotes{stmt: stmt}))
			if err != nil {
				t.Fatal(err)
			}
			return a
		}
		a := app("CREATE TABLE " + note + " (id TEXT)")
		run := func(a *auth.Auth, args ...string) (int, string) {
			var out, errb bytes.Buffer
			code := authcli.Main(context.Background(), a, args, &out, &errb)
			return code, out.String() + errb.String()
		}
		code, out := run(a, "migrate", "--dry-run")
		if code != authcli.ExitOK || !hasLine(out, "pending", a.CoreOwnerName(), `table "`+tbl(auth.TableNameUser)+`"`) || strings.Contains(out, "applied") {
			t.Fatalf("dry run: %d\n%s", code, out)
		}
		if n := countTable(t, e, auth.TableNameUser); n != -1 {
			t.Fatalf("the dry run created auth_users")
		}
		code, out = run(a, "migrate")
		if code != authcli.ExitOK || !strings.Contains(out, "applied "+a.CoreOwnerName()+`: table "`+tbl(auth.TableNameUser)+`"`) {
			t.Fatalf("migrate: %d\n%s", code, out)
		}
		code, out = run(a, "migrate", "status")
		if code != authcli.ExitOK || !strings.Contains(out, "0 pending, 0 changed") {
			t.Fatalf("status: %d\n%s", code, out)
		}
		code, out = run(a, "migrate")
		if code != authcli.ExitOK || !strings.Contains(out, "nothing to apply") {
			t.Fatalf("second migrate: %d\n%s", code, out)
		}
		// The next release changed the plugin's hand-written migration.
		b := app("CREATE TABLE " + note + " (id TEXT, body TEXT)")
		if code, out = run(b, "migrate", "status"); code != authcli.ExitFailed || !hasLine(out, "CHANGED", b.PluginOwnerName("changednotes"), "0001_notes") {
			t.Fatalf("status after the change: %d\n%s", code, out)
		}
	})
}

// hasLine reports whether out has a line whose whitespace-separated fields
// start with fields, as the status table prints them.
func hasLine(out string, fields ...string) bool {
	want := strings.Fields(strings.Join(fields, " "))
	for _, l := range strings.Split(out, "\n") {
		if got := strings.Fields(l); len(got) >= len(want) && slices.Equal(got[:len(want)], want) {
			return true
		}
	}
	return false
}

// countTable returns the row count, or -1 when the table does not exist.
func countTable(t *testing.T, e *env, table string) int {
	table = tbl(table)
	t.Helper()
	var n int
	if err := e.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil {
		return -1
	}
	return n
}
