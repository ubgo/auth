package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/ubgo/sqlb"
)

// ErrUserRefused is CheckedUser for a user who exists but whom a
// SessionChecker refuses: banned by the admin plugin, or refused by an app's
// own check. It is not an answer for a client: a caller maps it to its own
// refusal (an OAuth provider answers invalid_grant).
var ErrUserRefused = errors.New("auth: the user exists but a session check refuses them (banned or deactivated)")

// CheckedUser loads a user with every SessionChecker condition applied, the
// way a session lookup applies them, for a plugin that acts for a user
// without a session: an OAuth provider redeeming a refresh token, a token
// issued to a background job. A user the conditions refuse (an admin ban)
// is ErrUserRefused, an unknown one ErrUserNotFound. The session table is
// joined on a condition no row meets, so a check that reads a session column
// sees NULL and fails closed. It reads through the transaction in ctx when
// there is one.
//
//ds:def id=core-checkeduser-5mq8vx2r owner=@khanakia stability=stable
func (a *Auth) CheckedUser(ctx context.Context, userID string) (User, error) {
	var u User
	q := a.Select().Columns(UserBindings(&u)...).From(TableUser).
		Join(sqlb.Join{Type: sqlb.JoinLeft, Table: TableSession, On: []sqlb.Predicate{sqlb.EqExpr(SessionUserID, UserID), sqlb.Eq(SessionID, "")}}).
		Where(append([]sqlb.Predicate{sqlb.Eq(UserID, userID)}, a.sessionPredicates()...)...).Limit(1)
	err := a.One(ctx, q)
	if err == nil {
		return u, nil
	}
	if !errors.Is(err, sqlb.ErrNoRows) {
		return User{}, fmt.Errorf("auth: look up user: %w", err)
	}
	var n int64
	if err := a.One(ctx, a.Select().Columns(sqlb.Bind(sqlb.Count(), &n)).From(TableUser).Where(sqlb.Eq(UserID, userID))); err != nil {
		return User{}, fmt.Errorf("auth: look up user: %w", err)
	}
	if n == 0 {
		return User{}, ErrUserNotFound
	}
	return User{}, ErrUserRefused
}
