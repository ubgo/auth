package auth

import (
	"context"
	"sort"
	"strconv"

	"github.com/ubgo/sqlb/contrib/migrate"
)

// Migration names derived from configuration rather than from a release:
// an identity index per unique identifier kind and mode, and a column per
// column extension. Which ones the old ledger holds depends on how the app
// was configured when it migrated, not on which release did it, so adoption
// leaves a row of a former configuration unadopted rather than judging it.
const (
	// unknownGenerationPrefix starts the name UnknownMigrations gives a
	// newer generation: "owner/generation N".
	unknownGenerationPrefix = "generation "

	identityIndexMigrationPrefix = "0000_identity_unique_"
	columnMigrationPrefix        = "0000_column_"
)

// UnknownMigrations returns what a newer release of this library, or of a
// configured plugin, recorded and this release does not know, as
// "owner/name", sorted: for each owner of this configuration, every
// migration a ledger records that this release does not list (a numbered
// migration in the old ledger that the frozen history does not name, a
// hand-written migration of a plugin still on Migrator), and
// "owner/generation N" when the central ledger records generation N, above
// this release's (contrib/migrate's Inspect). Rows of a configuration the app
// no longer has (an identity index of a mode it changed, a plugin it removed)
// are not a newer release's and are never listed. It changes nothing: no
// lock, no ledger created.
//
// Why it exists: a service rolled back after an upgrade must be able to
// tell that the database holds changes its code was never written for, to
// log and report it. Migrate itself refuses an unknown migration with
// contrib/migrate's ErrUnknownMigration, and for a newer generation changes
// nothing for the owner and starts when every newer change is additive (its
// NewerPolicy).
//
//ds:def id=core-unknownmigrations-fd9xwjf6 owner=@khanakia stability=api
func (a *Auth) UnknownMigrations(ctx context.Context) ([]string, error) {
	cfg, cs, err := a.autoArgs()
	if err != nil {
		return nil, err
	}
	sts, err := migrate.Inspect(ctx, a.db, cfg, cs...)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, st := range sts {
		for _, m := range st.Unknown {
			out = append(out, st.Owner+"/"+m.Name)
		}
		if st.Recorded > int64(st.Generation) {
			out = append(out, st.Owner+"/"+unknownGenerationPrefix+strconv.FormatInt(st.Recorded, 10))
		}
	}
	sort.Strings(out)
	return out, nil
}
