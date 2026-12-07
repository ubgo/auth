package twofactor

import (
	"strings"

	"github.com/ubgo/auth"
)

// Generation numbers the plugin's declared schema (PluginSchema.Generation).
// Raise it with every change to Schema.
const Generation = 1

// Schema declares the plugin's four tables as its six numbered migrations
// left them (columns added by later ones after the first ones, in migration
// order), for contrib/migrate's auto mode; History is the frozen
// legacyMigrations, so a database those releases migrated is adopted as it
// is. two_factor_enabled on auth_user stays a ColumnExtension (Columns),
// which the core hands to auto mode as this plugin's extension of that table.
func (p *Plugin) Schema(engine string, t auth.SQLTypes) (auth.PluginSchema, error) {
	history, err := p.legacyMigrations(engine, t)
	if err != nil {
		return auth.PluginSchema{}, err
	}
	return auth.PluginSchema{
		Generation: Generation,
		Tables: []auth.TableSchema{{
			Table:      TableFactor,
			PrimaryKey: []string{ColUserID},
			Columns: []auth.SchemaColumn{
				{Name: ColUserID, Type: auth.ColumnID},
				{Name: ColSecret, Type: auth.ColumnShortText},
				{Name: ColConfirmedAt, Type: auth.ColumnTimestamp, Nullable: true},
				{Name: ColLastStep, Type: auth.ColumnInt, Default: "0"},
				{Name: ColFailures, Type: auth.ColumnInt, Default: "0"},
				{Name: ColLockedUntil, Type: auth.ColumnTimestamp, Nullable: true},
				{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
				{Name: ColMethod, Type: auth.ColumnShortText, Default: "'totp'"},
				{Name: ColIssuer, Type: auth.ColumnShortText, Default: "''"},
			},
		}, {
			Table: TableRecovery,
			ID:    ColRecoveryID,
			Columns: []auth.SchemaColumn{
				{Name: ColRecoveryUser, Type: auth.ColumnID},
				{Name: ColRecoveryHash, Type: auth.ColumnHash},
				{Name: ColRecoveryUsed, Type: auth.ColumnTimestamp, Nullable: true},
				{Name: ColRecoverySealed, Type: auth.ColumnLong, Default: "''"},
				{Name: ColRecoverySeq, Type: auth.ColumnInt, Default: "0"},
			},
			Uniques: []auth.SchemaUnique{{Columns: []string{ColRecoveryHash}}},
		}, {
			Table: TableDevice,
			ID:    ColDeviceID,
			Columns: []auth.SchemaColumn{
				{Name: ColDeviceUser, Type: auth.ColumnID},
				{Name: ColDeviceTokenHash, Type: auth.ColumnHash},
				{Name: ColDeviceUserAgent, Type: auth.ColumnShortText},
				{Name: ColDeviceCreatedAt, Type: auth.ColumnTimestamp},
				{Name: ColDeviceExpiresAt, Type: auth.ColumnTimestamp},
				{Name: ColDeviceLastUsed, Type: auth.ColumnTimestamp, Nullable: true},
			},
			Indexes: []auth.SchemaIndex{{Name: strings.TrimPrefix(indexDeviceUserSuffix, "_"), Columns: []string{ColDeviceUser}}},
			Uniques: []auth.SchemaUnique{{Columns: []string{ColDeviceTokenHash}}},
		}, {
			Table:      TableMethod,
			PrimaryKey: []string{ColUserID, ColMethod},
			Columns: []auth.SchemaColumn{
				{Name: ColUserID, Type: auth.ColumnID},
				{Name: ColMethod, Type: auth.ColumnKey},
				{Name: ColSecret, Type: auth.ColumnShortText},
				{Name: ColIssuer, Type: auth.ColumnShortText},
				{Name: ColLastStep, Type: auth.ColumnInt, Default: "0"},
				{Name: ColConfirmedAt, Type: auth.ColumnTimestamp, Nullable: true},
				{Name: ColCreatedAt, Type: auth.ColumnTimestamp},
			},
		}},
		History: history,
	}, nil
}
