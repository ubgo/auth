package password

import "github.com/ubgo/sqlb"

// Former table labels: the singular label each table had before the naming convention
// (auth.TableSchema.Was). The frozen history writes the names under them,
// and Migrate renames each table from that name in place.
const (
	formerTableNamePassword        = "auth_password"
	formerTableNamePasswordHistory = "auth_password_history"
)

// formerLabels is every former label by today's label.
var formerLabels = map[string]string{
	TableNamePassword:        formerTableNamePassword,
	TableNamePasswordHistory: formerTableNamePasswordHistory,
}

// formerName is the real name table t had under its former label, under
// the app's prefix or RenameTable: what the frozen history writes. A table
// that kept its label keeps its name.
func (p *Plugin) formerName(t sqlb.Table) string {
	if label, ok := formerLabels[t.Name]; ok {
		return p.core.TableNameAs(t, label)
	}
	return p.core.TableName(t)
}
