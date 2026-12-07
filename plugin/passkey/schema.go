package passkey

import (
	"strings"

	"github.com/ubgo/auth"
	"github.com/ubgo/sqlb"
)

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema.
const Generation = 1

// Schema declares auth_passkey and auth_passkey_security_key, the same shape,
// as the two numbered migrations made them, for contrib/migrate's auto mode;
// History is the frozen legacyMigrations, so a database those releases
// migrated is adopted as it is. The credential id keeps the unnamed UNIQUE
// constraint each migration wrote.
func (p *Plugin) Schema(engine string, t auth.SQLTypes) (auth.PluginSchema, error) {
	history, err := p.legacyMigrations(engine, t)
	if err != nil {
		return auth.PluginSchema{}, err
	}
	credentials := func(table sqlb.Table, indexSuffix string) auth.TableSchema {
		return auth.TableSchema{
			Table: table,
			ID:    ColID,
			Columns: []auth.SchemaColumn{
				{Name: ColUserID, Type: auth.ColumnID},
				{Name: ColCredentialID, Type: auth.ColumnBytes},
				{Name: ColCredential, Type: auth.ColumnDoc},
				{Name: ColName, Type: auth.ColumnShortText},
				{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
				{Name: ColLastUsedAt, Type: auth.ColumnTimestamp, Nullable: true},
			},
			Indexes: []auth.SchemaIndex{{Name: strings.TrimPrefix(indexSuffix, "_"), Columns: []string{ColUserID}}},
			Uniques: []auth.SchemaUnique{{Columns: []string{ColCredentialID}}},
		}
	}
	return auth.PluginSchema{
		Generation: Generation,
		Tables:     []auth.TableSchema{credentials(TablePasskey, indexUserSuffix), credentials(TableSecurityKey, indexSecurityKeyUserSuffix)},
		History:    history,
	}, nil
}
