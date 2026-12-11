package authbrick

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/auth/plugin/organization"
)

// Every text a component reads ($t.<key> after texts() of its group) has an
// English default, so no label renders blank, and no default goes unused.
func TestTexts_EveryKeyHasADefault(t *testing.T) {
	groupRe := regexp.MustCompile(`ubauth\.texts\("([a-zA-Z]+)"\)`)
	keyRe := regexp.MustCompile(`\$t\.([a-zA-Z]+)|t\["([a-zA-Z]+)"\]|ubauth\.texts\("([a-zA-Z]+)"\)\["([a-zA-Z]+)"\]`)
	used := map[string]bool{}
	err := fs.WalkDir(FS(), "components", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".brick") {
			return err
		}
		b, _ := fs.ReadFile(FS(), path)
		src := string(b)
		g := groupRe.FindStringSubmatch(src)
		if g == nil {
			return nil
		}
		for _, m := range keyRe.FindAllStringSubmatch(src, -1) {
			key := textPrefix + g[1] + "." + m[1] + m[2]
			if m[3] != "" {
				// ubauth.texts("group")["key"] names its own group.
				key = textPrefix + m[3] + "." + m[4]
			}
			used[key] = true
			if _, ok := english[key]; !ok {
				t.Errorf("%s reads %s, which has no English text", path, key)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Read by value (index $t .): the plugin's role names and domain
	// enrollment modes, taken from its own constants, so a value the plugin
	// renames fails here instead of showing raw.
	for _, r := range builtInRoles {
		used[textPrefix+"roles."+string(r)] = true
	}
	for _, m := range []organization.EnrollmentMode{organization.EnrollManual, organization.EnrollInvitation, organization.EnrollSuggestion, organization.EnrollJoin} {
		used[textPrefix+"domains."+string(m)] = true
	}
	// Read from Go: a full key written out, an admin notice by its key
	// (adminDone), and two families read by a computed key, each key of
	// which must name a real event type or a scope the provider offers.
	goKeyRe := regexp.MustCompile(`"(authbrick\.[a-zA-Z.]+[a-zA-Z])"|adminDone\(ctx, "([a-zA-Z]+)"\)|, "([a-zA-Z]+Done)"`)
	srcs, _ := filepath.Glob("*.go")
	for _, f := range srcs {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		for _, m := range goKeyRe.FindAllStringSubmatch(string(b), -1) {
			switch {
			case m[1] != "":
				used[m[1]] = true
			default:
				used[textPrefix+"adminUser."+m[2]+m[3]] = true
			}
		}
	}
	for k := range english {
		if t, isType := strings.CutPrefix(k, textPrefix+"audit.type."); isType {
			used[k] = len(audit.OpsOf(audit.EventType(t))) > 0
		}
		if sc, isScope := strings.CutPrefix(k, textPrefix+"consent.scope."); isScope {
			used[k] = slices.Contains(oauthprovider.DefaultScopes, sc)
		}
	}
	for k := range english {
		if !used[k] && !strings.HasPrefix(k, textPrefix+"notice.") && !otherUse[k] {
			t.Errorf("text %s is never read", k)
		}
	}
}

// otherUse lists texts read from Go or by another component's call.
var otherUse = map[string]bool{
	TextProfileSaved:                 true,
	TextPasswordChanged:              true,
	textPrefix + "userButton.signIn": true, // AccountSettings, signed out
}
