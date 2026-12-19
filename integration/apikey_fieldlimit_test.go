package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/apikey"
)

// fieldLimitKey is a character every generated scope and action is padded
// with: four bytes in UTF-8, so a value at the limit holds four times as
// many bytes as characters and the test shows the limit counts characters,
// as a MySQL VARCHAR does.
const fieldLimitKey = "\U0001F511"

// scopesOfLength returns distinct scopes, in their stored (sorted) order,
// whose space-joined column takes exactly n characters.
func scopesOfLength(n int) []string {
	const each, count = 100, 40 // 40 scopes of 100 characters and 39 spaces: 4039
	out := make([]string, count)
	for i := range out {
		out[i] = fmt.Sprintf("s%02d-", i) + strings.Repeat(fieldLimitKey, each-4)
	}
	out[count-1] += strings.Repeat(fieldLimitKey, n-(count*each+count-1))
	return out
}

// permissionsOfLength returns permissions whose stored JSON takes exactly n
// characters: one resource "r" with one action, {"r":["…"]}.
func permissionsOfLength(n int) apikey.Permissions {
	return apikey.Permissions{"r": {strings.Repeat(fieldLimitKey, n-len(`{"r":[""]}`))}}
}

// metadataOfLength returns a JSON object of exactly n bytes.
func metadataOfLength(n int) json.RawMessage {
	return json.RawMessage(`{"k":"` + strings.Repeat("m", n-len(`{"k":""}`)) + `"}`)
}

// isFieldTooLong reports whether err is the apikey field-length refusal
// naming field.
func isFieldTooLong(err error, field string) bool {
	var ae *auth.Error
	return errors.Is(err, apikey.ErrFieldTooLong) && errors.As(err, &ae) && ae.Status == http.StatusBadRequest && strings.Contains(ae.Message, " "+field+" ")
}

// TestAPIKey_FieldLimit: a key's scopes, permissions and metadata each hold
// at most apikey.MaxFieldLength (4096) characters on every engine, the most
// the VARCHAR(4096) columns hold on MySQL. At the limit a value is stored and read back
// whole; one character over is refused before the write, on create and on
// update, with apikey.field_too_long naming the field (metadata keeps its
// own apikey.bad_metadata, counted in bytes since it was added). Up to
// v0.1.35 Postgres and SQLite stored any length and MySQL failed with a raw
// "Data too long" error (a 500 over HTTP). Proven by breaking: without the
// checks the over-the-limit cases are stored on SQLite and Postgres and
// fail with MySQL's Error 1406.
func TestAPIKey_FieldLimit(t *testing.T) {
	const limit = apikey.MaxFieldLength
	atScopes, overScopes := scopesOfLength(limit), scopesOfLength(limit+1)
	declared := append(append([]string{}, atScopes...), overScopes[len(overScopes)-1])
	atPerms, overPerms := permissionsOfLength(limit), permissionsOfLength(limit+1)
	vocab := apikey.Vocabulary{"r": {atPerms["r"][0], overPerms["r"][0]}}
	for what, n := range map[string]int{
		"at scopes": utf8.RuneCountInString(strings.Join(atScopes, " ")), "over scopes": utf8.RuneCountInString(strings.Join(overScopes, " ")) - 1,
		"at permissions": utf8.RuneCountInString(string(must[[]byte](t)(json.Marshal(atPerms)))), "over permissions": utf8.RuneCountInString(string(must[[]byte](t)(json.Marshal(overPerms)))) - 1,
		"at metadata": len(metadataOfLength(limit)), "over metadata": len(metadataOfLength(limit+1)) - 1,
	} {
		if n != limit {
			t.Fatalf("%s: %d characters, want the limit %d (over: one more)", what, n, limit)
		}
	}

	eachEngine(t, func(t *testing.T, e *env) {
		a, ak, up := r6Keyed(t, e, apikey.Scopes(declared...), apikey.WithPermissions(vocab), apikey.AllowMetadata())
		bg := context.Background()
		base := apikey.CreateRequest{Name: "limit", Scopes: []string{atScopes[0]}}

		t.Run("create", func(t *testing.T) {
			for _, c := range []struct {
				name, field string
				over        bool
				edit        func(*apikey.CreateRequest)
			}{
				{"scopes at the limit", "scopes", false, func(r *apikey.CreateRequest) { r.Scopes = atScopes }},
				{"scopes over the limit", "scopes", true, func(r *apikey.CreateRequest) { r.Scopes = overScopes }},
				{"permissions at the limit", "permissions", false, func(r *apikey.CreateRequest) { r.Permissions = atPerms }},
				{"permissions over the limit", "permissions", true, func(r *apikey.CreateRequest) { r.Permissions = overPerms }},
				{"metadata at the limit", "metadata", false, func(r *apikey.CreateRequest) { r.Metadata = metadataOfLength(limit) }},
				{"metadata over the limit", "metadata", true, func(r *apikey.CreateRequest) { r.Metadata = metadataOfLength(limit + 1) }},
			} {
				t.Run(c.name, func(t *testing.T) {
					in := base
					c.edit(&in)
					made, err := ak.CreateFor(bg, up.User.ID, in, apikey.Limits{})
					checkFieldLimit(t, ak, up.User.ID, c.field, c.over, err, made.Key.ID, in.Scopes, in.Permissions, in.Metadata)
				})
			}
		})

		t.Run("update", func(t *testing.T) {
			for _, c := range []struct {
				name, field string
				over        bool
			}{
				{"scopes at the limit", "scopes", false}, {"scopes over the limit", "scopes", true},
				{"permissions at the limit", "permissions", false}, {"permissions over the limit", "permissions", true},
				{"metadata at the limit", "metadata", false}, {"metadata over the limit", "metadata", true},
			} {
				t.Run(c.name, func(t *testing.T) {
					made := must[apikey.CreateResult](t)(ak.CreateFor(bg, up.User.ID, base, apikey.Limits{}))
					want := apikey.CreateRequest{Scopes: base.Scopes}
					var err error
					switch c.field {
					case "scopes":
						want.Scopes = map[bool][]string{false: atScopes, true: overScopes}[c.over]
						_, err = ak.UpdateFor(bg, up.User.ID, apikey.UpdateRequest{ID: made.Key.ID, Scopes: want.Scopes})
					case "permissions":
						want.Permissions = map[bool]apikey.Permissions{false: atPerms, true: overPerms}[c.over]
						err = ak.SetPermissions(bg, made.Key.ID, want.Permissions)
					case "metadata":
						want.Metadata = metadataOfLength(limit + map[bool]int{false: 0, true: 1}[c.over])
						_, err = ak.UpdateFor(bg, up.User.ID, apikey.UpdateRequest{ID: made.Key.ID, Metadata: want.Metadata})
					}
					checkFieldLimit(t, ak, up.User.ID, c.field, c.over, err, made.Key.ID, want.Scopes, want.Permissions, want.Metadata)
					if c.over {
						// The refused update wrote nothing: the key is as created.
						got := must[apikey.Key](t)(ak.GetFor(bg, up.User.ID, made.Key.ID))
						if len(got.Scopes) != 1 || got.Permissions != nil || got.Metadata != nil {
							t.Errorf("a refused update changed the key: %d scopes, permissions %v, metadata %d bytes", len(got.Scopes), got.Permissions != nil, len(got.Metadata))
						}
					}
				})
			}
		})

		// The HTTP routes answer the same refusal as a 400 with its code.
		t.Run("http", func(t *testing.T) {
			h := authhttp.Handler(a, authhttp.Prefix("/auth"))
			post := func(path string, body any) (int, string) {
				b := must[[]byte](t)(json.Marshal(body))
				r := httptest.NewRequest(http.MethodPost, "/auth/"+apikey.PluginName+path, bytes.NewReader(b))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Origin", testBaseURL)
				r.Header.Set("Authorization", "Bearer "+string(up.Token))
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, r)
				var out struct {
					Error struct{ Code, Message string } `json:"error"`
				}
				_ = json.Unmarshal(rec.Body.Bytes(), &out)
				return rec.Code, out.Error.Code + " " + out.Error.Message
			}
			if code, got := post("/create", map[string]any{"name": "http", "scopes": overScopes}); code != http.StatusBadRequest || !strings.HasPrefix(got, "apikey.field_too_long ") || !strings.Contains(got, "scopes") {
				t.Errorf("create over the limit = %d %q", code, got)
			}
			if code, got := post("/create", map[string]any{"name": "http", "scopes": atScopes}); code != http.StatusOK {
				t.Errorf("create at the limit = %d %q", code, got)
			}
			made := must[apikey.CreateResult](t)(ak.CreateFor(bg, up.User.ID, base, apikey.Limits{}))
			if code, got := post("/update", map[string]any{"id": made.Key.ID, "scopes": overScopes}); code != http.StatusBadRequest || !strings.HasPrefix(got, "apikey.field_too_long ") {
				t.Errorf("update over the limit = %d %q", code, got)
			}
		})
	})
}

// checkFieldLimit checks one write of a value at or over the limit: over is
// refused with the field's error before anything is stored; at the limit
// the key reads back with the value whole.
func checkFieldLimit(t *testing.T, ak *apikey.Plugin, userID, field string, over bool, err error, id string, scopes []string, perms apikey.Permissions, meta json.RawMessage) {
	t.Helper()
	if over {
		switch {
		case field == "metadata" && errors.Is(err, apikey.ErrBadMetadata):
		case field != "metadata" && isFieldTooLong(err, field):
		default:
			t.Fatalf("%s over the limit: err = %v, want the field's refusal", field, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("%s at the limit: %v", field, err)
	}
	got := must[apikey.Key](t)(ak.GetFor(context.Background(), userID, id))
	switch field {
	case "scopes":
		if strings.Join(got.Scopes, " ") != strings.Join(scopes, " ") {
			t.Errorf("scopes: %d stored, want %d", len(got.Scopes), len(scopes))
		}
	case "permissions":
		if len(got.Permissions["r"]) != 1 || got.Permissions["r"][0] != perms["r"][0] {
			t.Errorf("permissions not stored whole: %d actions", len(got.Permissions["r"]))
		}
	case "metadata":
		if string(got.Metadata) != string(meta) {
			t.Errorf("metadata: %d bytes stored, want %d", len(got.Metadata), len(meta))
		}
	}
}
