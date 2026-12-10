package password

import (
	"strings"

	"github.com/ubgo/auth"
)

// passwordHistoryTable is auth_password_histories, declared under History(n):
// one row is one password a user replaced, as its hash, numbered by seq so
// the n most recent are the ones a new password may not repeat.
func passwordHistoryTable() auth.TableSchema {
	return auth.TableSchema{
		Table: TablePasswordHistory,
		Type:  "AuthPasswordHistory",
		Was:   formerTableNamePasswordHistory,
		ID:    ColHistoryID,
		Columns: []auth.SchemaColumn{
			{Name: ColHistoryUserID, Type: auth.ColumnID},
			{Name: ColHistoryHash, Type: auth.ColumnShortText},
			{Name: ColHistorySeq, Type: auth.ColumnInt},
			{Name: ColHistoryCreatedAt, Type: auth.ColumnTimestamp},
		},
		Indexes: []auth.SchemaIndex{
			// A user's replaced passwords (the reuse check, trimming to n).
			{Name: strings.TrimPrefix(historyIndexSuffix, "_"), Columns: []string{ColHistoryUserID}},
		},
	}
}
