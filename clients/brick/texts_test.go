package authbrick

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// Every text a component reads ($t.<key> after texts() of its group) has an
// English default, so no label renders blank, and no default goes unused.
func TestTexts_EveryKeyHasADefault(t *testing.T) {
	groupRe := regexp.MustCompile(`ubauth\.texts\("([a-zA-Z]+)"\)`)
	keyRe := regexp.MustCompile(`\$t\.([a-zA-Z]+)`)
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
			key := textPrefix + g[1] + "." + m[1]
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
