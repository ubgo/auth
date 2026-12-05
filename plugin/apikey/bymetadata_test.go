package apikey

import "testing"

// TestMetadataMatches pins DeleteKeysByMetadata's matching rules on the
// stored text: top-level members only, JSON strings only, exact after
// decoding, every named member required.
func TestMetadataMatches(t *testing.T) {
	ws := map[string]string{"workspace": "ws_1"}
	for _, c := range []struct {
		stored string
		match  map[string]string
		want   bool
	}{
		{`{"workspace":"ws_1"}`, ws, true},
		{`{"env":"prod","workspace":"ws_1"}`, ws, true},
		{`{"env":"prod","workspace":"ws_1"}`, map[string]string{"workspace": "ws_1", "env": "prod"}, true},
		{`{"env":"dev","workspace":"ws_1"}`, map[string]string{"workspace": "ws_1", "env": "prod"}, false},
		{`{"workspace":"ws_10"}`, ws, false},
		{`{"workspace":"WS_1"}`, ws, false},
		{`{"workspace":"ws_1 "}`, ws, false},
		{`{"Workspace":"ws_1"}`, ws, false},
		{`{"workspace":["ws_1"]}`, ws, false},
		{`{"other":{"workspace":"ws_1"}}`, ws, false},
		{`{"workspace":1}`, map[string]string{"workspace": "1"}, false},
		{`{"workspace":null}`, map[string]string{"workspace": ""}, false},
		{`{"workspace":""}`, map[string]string{"workspace": ""}, true},
		{`{"workspace":"<ws>"}`, map[string]string{"workspace": "<ws>"}, true},
		{`{"workspace":"a\/b"}`, map[string]string{"workspace": "a/b"}, true},
		{`{"workspace":"ws_1"`, ws, false},
		{`null`, ws, false},
		{`["workspace"]`, ws, false},
	} {
		if got := metadataMatches(c.stored, c.match); got != c.want {
			t.Errorf("metadataMatches(%s, %v) = %v, want %v", c.stored, c.match, got, c.want)
		}
	}
}
