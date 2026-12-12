package organization

import (
	"context"
	"errors"

	"github.com/ubgo/auth"
	"github.com/ubgo/sqlb"
)

// restorePending is RestoreActiveOnSignIn: the Session AfterCreate hook that
// makes the user's last-used organization, or their only one, the new
// session's active organization when it has none. It skips the sessions
// JoinOnSignIn skips: one that signs nobody in yet (the session that
// replaces it comes through here) and an impersonation.
func (p *Plugin) restorePending(ctx context.Context, _ sqlb.DBTX, s *auth.Session) error {
	if s.SecondFactorPending || len(s.Tasks) > 0 || s.ImpersonatedBy != nil || s.APIKeyID != "" {
		return nil
	}
	org, team, err := p.readActive(ctx, *s)
	if err != nil || org != nil || team != nil {
		return err
	}
	id, err := p.lastUsedOrg(ctx, s.UserID)
	if err != nil || id == "" {
		return err
	}
	return p.writeActive(ctx, *s, &id, nil)
}

// lastUsedOrg is the organization userID last made active, by
// last_active_at, the latest first and the id breaking a tie; with none
// recorded, their only organization when they belong to exactly one; ""
// otherwise. Both read the memberships, so an organization the user left or
// that was deleted is never chosen. IS NOT NULL keeps the order the same on
// every engine (Postgres sorts nulls first in a descending order).
func (p *Plugin) lastUsedOrg(ctx context.Context, userID string) (string, error) {
	var id string
	q := p.core.Select().Columns(sqlb.Bind(MemberOrgID, &id)).From(TableMember).
		Where(sqlb.Eq(MemberUserID, userID), sqlb.IsNotNull(MemberLastActiveAt)).
		Order(sqlb.OrderBy(MemberLastActiveAt, sqlb.SortDesc), sqlb.OrderBy(MemberOrgID, sqlb.SortAsc)).Limit(1)
	switch err := p.core.One(ctx, q); {
	case err == nil:
		return id, nil
	case !errors.Is(err, sqlb.ErrNoRows):
		return "", err
	}
	var row string
	var ids []string
	q = p.core.Select().Columns(sqlb.Bind(MemberOrgID, &row)).From(TableMember).
		Where(sqlb.Eq(MemberUserID, userID)).Order(sqlb.OrderBy(MemberOrgID, sqlb.SortAsc)).Limit(2)
	if err := p.core.Each(ctx, q, func() error { ids = append(ids, row); return nil }); err != nil {
		return "", err
	}
	if len(ids) == 1 {
		return ids[0], nil
	}
	return "", nil
}

// rememberActive writes on s's user's membership of orgID that it is now the
// active organization, the memory restorePending reads. Only with
// RestoreActiveOnSignIn (the column exists only then), and never for an
// impersonation: an admin's choice is not the user's.
func (p *Plugin) rememberActive(ctx context.Context, s auth.Session, orgID string) error {
	if !p.restoreActive || s.ImpersonatedBy != nil {
		return nil
	}
	now := p.core.Now()
	_, err := p.core.Exec(ctx, sqlb.NewUpdate(p.core.Dialect()).Table(TableMember).
		Set(sqlb.Set(MemberLastActiveAt, &now)).
		Where(sqlb.Eq(MemberOrgID, orgID), sqlb.Eq(MemberUserID, s.UserID)))
	return err
}
