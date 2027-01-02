package organization

import (
	"context"
	"errors"
	"strings"

	"github.com/ubgo/auth"
	"github.com/ubgo/sqlb"
)

// A membership and the deletion of its organization are written by different
// transactions, and no foreign key ties the rows (ADR-0002). Without a lock
// an addition that read the organization before the deletion committed could
// insert its row after the deletion had removed the members, and leave a
// membership of an organization that does not exist. So whoever adds a
// member shares the organization's row until their transaction ends, and the
// deletion has the row alone: one waits for the other, and an addition that
// comes second finds no organization.
//
// Both locks are taken right after the app's Before hook and before the
// first row is written, so an app whose hooks take locks of their own gets
// one order in both directions: the app's locks, then the organization's
// row, then every row under it.

// Shared-lock suffixes. Additions to one organization must not wait for each
// other, so they share the row instead of taking auth.LockedRead's
// FOR UPDATE, which the deletion uses.
const (
	// kwForKeyShare is Postgres's weakest row lock, the one a foreign key
	// takes: it holds off a DELETE and a change of a unique column (the
	// slug), and no other update of the organization.
	kwForKeyShare = "FOR KEY SHARE"
	// kwLockInShareMode is the spelling every MySQL and MariaDB version
	// reads (FOR SHARE is MySQL 8 only).
	kwLockInShareMode = "LOCK IN SHARE MODE"
)

// shareRowConstruct names shareRow in sqlb's unsupported-dialect error.
const shareRowConstruct = "organization.shareRow"

// shareRow is the shared row lock at the end of a SELECT. Under a dialect
// without one it fails the statement at Build (sqlb.ErrUnsupportedDialect)
// rather than rendering a lock the engine does not take.
type shareRow struct{}

// Slot puts the clause last, where both engines expect a locking clause.
func (shareRow) Slot() sqlb.Slot { return sqlb.SlotTail }

// ClauseOf types the clause to a SELECT on the runtime dialect.
func (shareRow) ClauseOf(sqlb.Dialect, sqlb.SelectKind) {}

// WriteSQL renders the engine's shared lock, or records the dialect as
// unsupported.
func (shareRow) WriteSQL(b *strings.Builder, a *sqlb.Args) {
	switch sqlb.DialectName(a.Dialect()) {
	case sqlb.DialectPostgres:
		b.WriteString(kwForKeyShare)
	case sqlb.DialectMySQL:
		b.WriteString(kwLockInShareMode)
	default:
		a.Unsupported(shareRowConstruct)
	}
}

// keepOrg shares orgID's row until ctx's transaction ends, so the
// organization cannot be deleted before a membership written after it is
// committed. It waits for a deletion that is already running, and answers
// ErrOrgGone when that deletion went through. SQLite gets a plain read: it
// has one writer, and a transaction that read before another one committed
// fails its first write (SQLITE_BUSY).
func (p *Plugin) keepOrg(ctx context.Context, orgID string) error {
	return p.lockOrg(ctx, orgID, func(q *sqlb.AnySelect) *sqlb.AnySelect {
		if p.core.Engine() == auth.EngineSQLite {
			return q
		}
		return q.Clause(shareRow{})
	})
}

// holdOrg takes orgID's row for a deletion alone until ctx's transaction
// ends. It waits for every addition that shares the row, so the deletion
// then sees and removes what they wrote. ErrOrgGone when another deletion
// was first.
func (p *Plugin) holdOrg(ctx context.Context, orgID string) error {
	return p.lockOrg(ctx, orgID, p.core.LockedRead)
}

// lockOrg reads orgID's row through lock, past the per-request read cache:
// only the database knows whether the row is still there.
func (p *Plugin) lockOrg(ctx context.Context, orgID string, lock func(*sqlb.AnySelect) *sqlb.AnySelect) error {
	var id string
	q := lock(p.core.Select().Columns(sqlb.Bind(OrgID, &id)).From(TableOrg).Where(sqlb.Eq(OrgID, orgID)))
	err := p.core.One(ctx, q)
	if errors.Is(err, sqlb.ErrNoRows) {
		return ErrOrgGone
	}
	return err
}
