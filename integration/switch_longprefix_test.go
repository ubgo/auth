package integration

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/ubgo/auth"
)

// indexNamePattern finds the name of every index and named constraint in a
// MigrationSQL script, quoted "x" (Postgres, SQLite) or `x` (MySQL).
var indexNamePattern = regexp.MustCompile("(?:INDEX|CONSTRAINT) [\"`]([^\"`]+)[\"`]")

// longestIndexName is the longest index or constraint name in a's script.
func longestIndexName(t *testing.T, a *auth.Auth) string {
	t.Helper()
	script, err := a.MigrationSQL()
	if err != nil {
		t.Fatal(err)
	}
	longest := ""
	for _, m := range indexNamePattern.FindAllStringSubmatch(script, -1) {
		if len(m[1]) > len(longest) {
			longest = m[1]
		}
	}
	if longest == "" {
		t.Fatal("the script names no index")
	}
	return longest
}

// TestSwitch_AnIndexNameAtTheEngineLimit: every auth index name grows with
// the application's table prefix, so a long prefix brings the longest one to
// 63 bytes, the most Postgres keeps (MySQL keeps 64). Under such a prefix an
// install of the last numbered release is adopted with no change but those
// declared since (laterChanges) and no finding, a second start is silent, and a fresh install is created once,
// on every engine.
func TestSwitch_AnIndexNameAtTheEngineLimit(t *testing.T) {
	for _, eng := range engines(t) {
		t.Run(eng.name, func(t *testing.T) {
			ctx := context.Background()
			probe, d := eng.open(t)
			base := longestIndexName(t, switchApp(t, probe, d, ""))
			// "t_" first: the harness resets every table starting with it
			// between subtests, on a database the engines share.
			prefix := "t_" + strings.Repeat("w", maxIndexName-len(base)-3) + "_"
			db, d := eng.open(t)
			a := switchApp(t, db, d, prefix)
			if got := longestIndexName(t, a); len(got) != maxIndexName {
				t.Fatalf("the longest index name under %q is %q, %d bytes; want %d", prefix, got, len(got), maxIndexName)
			}

			ms := legacyInstall(t, ctx, db, a)
			st, err := a.MigrationStatus(ctx)
			if err != nil {
				t.Fatalf("status before the switch: %v", err)
			}
			renames := conventionRenames(t, ctx, db, a)
			checkSwitchStatus(t, a, st, renames)
			res, err := autoRun(t, ctx, db, a)
			if err != nil {
				t.Fatalf("switch: %v", err)
			}
			if len(res.Adopted) != len(ms) {
				t.Errorf("adopted %d rows, the old ledger has %d", len(res.Adopted), len(ms))
			}
			checkSwitchChanges(t, a, res.Applied, renames)
			if len(res.Findings) != 0 {
				t.Errorf("the switch reported %d findings:\n%v", len(res.Findings), res.Findings)
			}
			if done, err := a.Migrate(ctx); err != nil || len(done) != 0 {
				t.Fatalf("a second start: %v, %v", done, err)
			}

			fdb, fd := eng.open(t)
			fresh := switchApp(t, fdb, fd, prefix)
			if first, err := fresh.Migrate(ctx); err != nil || len(first) == 0 {
				t.Fatalf("a fresh install: %d changes, %v", len(first), err)
			}
			if again, err := fresh.Migrate(ctx); err != nil || len(again) != 0 {
				t.Fatalf("a fresh install's second start: %v, %v", again, err)
			}
		})
	}
}

// maxIndexName is the longest identifier Postgres keeps; past it the engine
// cuts the name without an error.
const maxIndexName = 63
