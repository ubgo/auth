package auth

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
)

// Migration names derived from configuration rather than from a release:
// an identity index per unique identifier kind and mode, and a column per
// column extension. Which ones a ledger holds depends on how the app was
// configured when it migrated, not on which release did it, so
// UnknownMigrations never judges them.
const (
	identityIndexMigrationPrefix = "0000_identity_unique_"
	columnMigrationPrefix        = "0000_column_"
)

// UnknownMigrations returns the ledger rows a newer release of this library,
// or of a configured plugin, wrote and this release does not know, as
// "owner/name", sorted. It changes nothing: no lock, and a missing ledger
// table is an empty list, not a table created.
//
// Why it exists: Migrate skips rows it was not given and says nothing, so a
// service rolled back after an upgrade cannot tell that the database holds
// changes its code was never written for. A caller that runs its older
// release on a newer database on purpose (because every change only adds)
// needs to know that this is the case and what was added, to log and report
// it, and to choose not to apply anything to such a ledger.
//
// What counts as unknown, so that a change of configuration is never taken
// for a newer release:
//   - only rows of the core and of the plugins configured now are judged; a
//     plugin taken out of the configuration is not a newer release;
//   - the core's optional migrations (the database rate limit store, the
//     delivery outbox, the sweep schedule) are known whether or not they are switched on;
//   - migrations derived from configuration (identity indexes, column
//     extensions) are never judged;
//   - every other row of a judged owner whose name the current
//     configuration does not produce is unknown.
//
//ds:def id=core-unknownmigrations-fd9xwjf6 owner=@khanakia stability=api
func (a *Auth) UnknownMigrations(ctx context.Context) ([]string, error) {
	if a.db == nil {
		return nil, ErrNoDatabase
	}
	ms, err := a.Migrations()
	if err != nil {
		return nil, err
	}
	known := map[string]bool{
		CorePluginName + "/" + rateLimitMigrationName: true,
		CorePluginName + "/" + outboxMigrationName:    true,
		CorePluginName + "/" + sweepRunMigrationName:  true,
	}
	owners := map[string]bool{CorePluginName: true}
	for _, p := range a.plugins {
		owners[p.Name()] = true
	}
	for _, m := range ms {
		known[m.Owner+"/"+m.Name] = true
		owners[m.Owner] = true
	}
	conn, err := a.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	recorded, err := readLedgerReadOnly(ctx, conn, a.Engine(), a.TableName(TableMigrations))
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, r := range recorded {
		if !owners[r[0]] || known[r[0]+"/"+r[1]] {
			continue
		}
		if strings.HasPrefix(r[1], identityIndexMigrationPrefix) || strings.HasPrefix(r[1], columnMigrationPrefix) {
			continue
		}
		out = append(out, r[0]+"/"+r[1])
	}
	sort.Strings(out)
	return out, nil
}

// readLedgerReadOnly returns every ledger row as (owner, name), without
// creating the ledger: a database nobody migrated has none, and that is an
// empty list. The table's existence is read from the engine's catalogue,
// so a failure that is not a missing table is still returned. ledger is the
// ledger table's real name.
func readLedgerReadOnly(ctx context.Context, conn *sql.Conn, engine, ledger string) ([][2]string, error) {
	var found bool
	var err error
	switch engine {
	case EnginePostgres:
		err = conn.QueryRowContext(ctx, "SELECT to_regclass($1) IS NOT NULL", ledger).Scan(&found)
	case EngineMySQL:
		err = conn.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?)", ledger).Scan(&found)
	default:
		err = conn.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?)", ledger).Scan(&found)
	}
	if err != nil {
		return nil, fmt.Errorf("auth: does the ledger %s exist: %w", ledger, err)
	}
	if !found {
		return nil, nil
	}
	rows, err := conn.QueryContext(ctx, "SELECT owner, name FROM "+ledger)
	if err != nil {
		return nil, fmt.Errorf("auth: read ledger: %w", err)
	}
	defer rows.Close()
	var out [][2]string
	for rows.Next() {
		var owner, name string
		if err := rows.Scan(&owner, &name); err != nil {
			return nil, err
		}
		out = append(out, [2]string{owner, name})
	}
	return out, rows.Err()
}
