package organization

import (
	"context"
	"errors"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/sqlb"
)

// eventRecorder is what JoinOnSignIn needs from an audit log to record a
// membership no accept call made: the method *audit.Plugin already has.
// Found through auth.PluginOf at Init, so any audit implementation with this
// method is used, and an app without one records nothing.
type eventRecorder interface {
	auth.Plugin
	Record(ctx context.Context, e audit.Event) error
}

// Savepoint statements, the same text on SQLite, Postgres and MySQL. One
// name is enough: each invitation's savepoint is released before the next
// one is set.
const (
	savepointJoin         = "SAVEPOINT organization_join_on_sign_in"
	savepointJoinRelease  = "RELEASE SAVEPOINT organization_join_on_sign_in"
	savepointJoinRollback = "ROLLBACK TO SAVEPOINT organization_join_on_sign_in"
)

// joinPending is JoinOnSignIn: the Session AfterCreate hook that accepts
// every invitation accept would take for the session's user. It skips a
// session that signs nobody in yet (second factor pending, tasks left; the
// session that replaces it comes through here) and an impersonation.
//
// Each invitation is accepted inside a savepoint of the sign-in's
// transaction, because a refusal can come after writes (an After hook, the
// member cap after the status changed): rolling back to the savepoint leaves
// that invitation and everything its hooks wrote exactly as before, and the
// sign-in goes on. Only a refusal (an *auth.Error, a rule saying no) is
// stepped over; any other error is the database's or the app's and fails
// the sign-in, as it would fail accept.
func (p *Plugin) joinPending(ctx context.Context, tx sqlb.DBTX, s *auth.Session) error {
	if s.SecondFactorPending || len(s.Tasks) > 0 || s.ImpersonatedBy != nil {
		return nil
	}
	list, err := p.pending(ctx, s.UserID)
	if err != nil || len(list) == 0 {
		return err
	}
	user, err := p.core.User(ctx, s.UserID)
	if err != nil {
		return err
	}
	for _, inv := range list {
		if _, err := tx.ExecContext(ctx, savepointJoin); err != nil {
			return err
		}
		err := p.acceptInvitation(ctx, inv, user)
		if err == nil {
			err = p.recordJoin(ctx, inv, *s)
		}
		var refusal *auth.Error
		switch {
		case err == nil:
		case errors.As(err, &refusal):
			if _, rerr := tx.ExecContext(ctx, savepointJoinRollback); rerr != nil {
				return rerr
			}
			p.core.Logger().InfoContext(ctx, "organization: join on sign-in skipped", "invitation", inv.ID, "org", inv.OrgID, "user", s.UserID, "code", refusal.Code)
		default:
			return err
		}
		if _, err := tx.ExecContext(ctx, savepointJoinRelease); err != nil {
			return err
		}
	}
	return nil
}

// recordJoin writes the audit record accept would have produced: the user
// as the actor, the session they signed in with, the organization. Nothing
// without a registered audit log.
func (p *Plugin) recordJoin(ctx context.Context, inv Invite, s auth.Session) error {
	if p.recorder == nil {
		return nil
	}
	return p.recorder.Record(ctx, audit.Event{Op: EndpointAccept, Plugin: PluginName, OK: true,
		ActorID: s.UserID, SessionID: s.ID, OrgID: inv.OrgID, IP: s.IP, UserAgent: s.UserAgent})
}
