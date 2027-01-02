package organization

import (
	"errors"
	"strings"
	"testing"

	"github.com/ubgo/sqlb"
)

// TestShareRow_RendersPerDialect: shareRow renders each engine's shared lock
// last, and fails the statement on SQLite instead of rendering a lock SQLite
// does not take.
func TestShareRow_RendersPerDialect(t *testing.T) {
	read := func(d sqlb.Dialect) (sqlb.Query, error) {
		var id string
		return sqlb.NewSelect(d).Columns(sqlb.Bind(OrgID, &id)).From(TableOrg).Where(sqlb.Eq(OrgID, "o")).Clause(shareRow{}).Build()
	}
	for _, c := range []struct {
		d    sqlb.Dialect
		want string
	}{{sqlb.PostgresDialect{}, kwForKeyShare}, {sqlb.MySQLDialect{}, kwLockInShareMode}} {
		q, err := read(c.d)
		if err != nil {
			t.Fatalf("%s: %v", sqlb.DialectName(c.d), err)
		}
		if !strings.HasSuffix(q.SQL, " "+c.want) {
			t.Errorf("%s: %q does not end with %s", sqlb.DialectName(c.d), q.SQL, c.want)
		}
	}
	if _, err := read(sqlb.SQLiteDialect{}); !errors.Is(err, sqlb.ErrUnsupportedDialect) {
		t.Errorf("sqlite: %v, want ErrUnsupportedDialect", err)
	}
}
