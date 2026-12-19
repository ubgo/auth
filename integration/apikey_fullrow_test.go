package integration

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/ubgo/auth/plugin/apikey"
	"github.com/ubgo/sqlb"
)

// mysqlRowLimit is the most bytes MySQL lets the declared columns of one
// row take, counting each TEXT or BLOB column by its pointer only.
const mysqlRowLimit = 65535

// mysqlCreateTable finds each CREATE TABLE of a MySQL script: the table and
// its column list.
var mysqlCreateTable = regexp.MustCompile("(?m)^CREATE TABLE `([^`]+)` \\((.*)\\) ENGINE=")

// mysqlColumnType is a column definition's type and its length, if any.
var mysqlColumnType = regexp.MustCompile("^`[^`]+` ([A-Z]+)(?:\\((\\d+)\\))?")

// mysqlRowBytes is the row size MySQL charges for the declared columns of
// one CREATE TABLE body under utf8mb4: four bytes per VARCHAR character
// plus its length bytes, VARBINARY by bytes, 12 for a TEXT or BLOB column
// (its in-row pointer at most), the fixed types by their width, and one
// bit per nullable column. An unknown type is an error, so the sum never
// silently undercounts.
func mysqlRowBytes(body string) (int, error) {
	var items []string
	depth, start := 0, 0
	for i, r := range body {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				items = append(items, strings.TrimSpace(body[start:i]))
				start = i + 1
			}
		}
	}
	items = append(items, strings.TrimSpace(body[start:]))
	total, nullable := 0, 0
	for _, it := range items {
		m := mysqlColumnType.FindStringSubmatch(it)
		if m == nil {
			continue // a key or constraint, not a column
		}
		n, _ := strconv.Atoi(m[2])
		lenBytes := func(b int) int {
			if b > 255 {
				return 2
			}
			return 1
		}
		switch m[1] {
		case "VARCHAR":
			total += 4*n + lenBytes(4*n)
		case "VARBINARY":
			total += n + lenBytes(n)
		case "TEXT", "MEDIUMTEXT", "LONGTEXT", "BLOB", "MEDIUMBLOB", "LONGBLOB", "JSON":
			total += 12
		case "BIGINT", "DOUBLE", "DATETIME":
			total += 8
		case "INT":
			total += 4
		case "BOOLEAN", "TINYINT":
			total++
		default:
			return 0, fmt.Errorf("column %q: type %s is not counted; add it to mysqlRowBytes", it, m[1])
		}
		if !strings.Contains(it, "NOT NULL") {
			nullable++
		}
	}
	return total + (nullable+7)/8, nil
}

// TestDDL_MySQLRowsFitTheRowLimit renders every table the core and the
// table-owning built-in plugins declare (ddlApp) for MySQL and fails when
// one's declared columns pass MySQL's 65535-byte row limit, which MySQL
// refuses at CREATE TABLE (Error 1118). It needs no MySQL, so a column that
// grows a table past the limit fails here, not only in the MySQL leg.
//
// Proven by breaking: auth_api_keys with scopes, metadata, permissions and
// allowed_cidrs back on ColumnLong (VARCHAR(4096) each) is 72323 bytes and
// fails here, as it failed on MySQL in v0.1.34.
func TestDDL_MySQLRowsFitTheRowLimit(t *testing.T) {
	script, err := ddlApp(t, sqlb.MySQLDialect{}).MigrationSQL()
	if err != nil {
		t.Fatal(err)
	}
	tables := mysqlCreateTable.FindAllStringSubmatch(script, -1)
	if len(tables) == 0 {
		t.Fatal("no CREATE TABLE in the MySQL script")
	}
	for _, m := range tables {
		n, err := mysqlRowBytes(m[2])
		if err != nil {
			t.Errorf("%s: %v", m[1], err)
			continue
		}
		if n > mysqlRowLimit {
			t.Errorf("%s: declared row is %d bytes on MySQL, over its %d-byte limit; make the long unindexed columns ColumnDoc", m[1], n, mysqlRowLimit)
		}
	}
}

// TestAPIKey_EveryColumnFull creates, on every engine, a key whose every
// text column holds about the most it may: a name of 64 four-byte
// characters, scopes, permissions and metadata each just under the 4096
// characters their Long columns hold on MySQL, 100 IPv6 ranges in their
// longest written form (over 4096 characters, so allowed_cidrs is a Doc
// column) and an IPv6 last-use address. Reading it back gives every value
// unchanged. On MySQL the table could not be created at all in v0.1.34.
func TestAPIKey_EveryColumnFull(t *testing.T) {
	scopes := make([]string, 60)
	for i := range scopes {
		scopes[i] = fmt.Sprintf("scope%02d_%s", i, strings.Repeat("s", 58))
	}
	vocab := apikey.Vocabulary{}
	perms := apikey.Permissions{}
	for i := range 17 {
		res := fmt.Sprintf("resource%02d_%s", i, strings.Repeat("r", 40))
		acts := []string{"create_" + strings.Repeat("a", 30), "delete_" + strings.Repeat("a", 30), "read_" + strings.Repeat("a", 30), "update_" + strings.Repeat("a", 30)}
		vocab[res], perms[res] = acts, acts
	}
	// Near the limit, not past it: the Long columns hold 4096 characters on
	// MySQL, where a longer value is refused.
	permsJSON, _ := json.Marshal(perms)
	for what, n := range map[string]int{"scopes": len(strings.Join(scopes, " ")), "permissions": len(permsJSON)} {
		if n < 3600 || n > 4096 {
			t.Fatalf("%s take %d characters; the test wants 3600 to 4096", what, n)
		}
	}
	cidrs := make([]string, apikey.MaxAllowedCIDRs)
	for i := range cidrs {
		cidrs[i] = fmt.Sprintf("2001:db8:%04x:ffff:ffff:ffff:ffff:ffff/128", 0xa000+i)
	}
	if n := len(strings.Join(cidrs, " ")); n <= 4096 {
		t.Fatalf("the ranges take %d characters; the test wants more than a VARCHAR(4096) holds", n)
	}
	// A JSON object of exactly the metadata limit.
	meta := `{"k":"` + strings.Repeat("m", 4096-len(`{"k":""}`)) + `"}`
	name := strings.Repeat("\U0001F511", 64)
	usedFrom := "2001:db8:a063:ffff:ffff:ffff:ffff:ffff"

	eachEngine(t, func(t *testing.T, e *env) {
		a, ak, up := r6Keyed(t, e, apikey.Scopes(scopes...), apikey.WithPermissions(vocab), apikey.AllowMetadata())
		bg := context.Background()
		made := must[apikey.CreateResult](t)(ak.CreateFor(bg, up.User.ID, apikey.CreateRequest{
			Name: name, Scopes: scopes, Metadata: json.RawMessage(meta), Permissions: perms, AllowedCIDRs: cidrs,
		}, apikey.Limits{}))
		if v := must[apikey.Verification](t)(ak.Verify(ipAt(a, usedFrom), made.Secret)); !v.Valid {
			t.Fatalf("verify from %s inside the list: %+v", usedFrom, v)
		}
		got := must[apikey.Key](t)(ak.GetFor(bg, up.User.ID, made.Key.ID))
		if got.Name != name {
			t.Errorf("name = %q", got.Name)
		}
		if !slices.Equal(got.Scopes, scopes) {
			t.Errorf("scopes: %d stored, want %d", len(got.Scopes), len(scopes))
		}
		if string(got.Metadata) != meta {
			t.Errorf("metadata: %d bytes stored, want %d", len(got.Metadata), len(meta))
		}
		if len(got.Permissions) != len(perms) {
			t.Errorf("permissions: %d resources stored, want %d", len(got.Permissions), len(perms))
		}
		for res, acts := range perms {
			if !slices.Equal(got.Permissions[res], acts) {
				t.Errorf("permissions[%s] = %v, want %v", res, got.Permissions[res], acts)
			}
		}
		if !slices.Equal(got.AllowedCIDRs, cidrs) {
			t.Errorf("allowed CIDRs: %d stored, want %d", len(got.AllowedCIDRs), len(cidrs))
		}
		if got.LastUsedIP != usedFrom {
			t.Errorf("last used IP = %q, want %q", got.LastUsedIP, usedFrom)
		}
	})
}
