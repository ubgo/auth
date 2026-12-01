package oauthprovider

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/ubgo/auth"
)

// The operator's revoke for one resource: end what one person holds for one
// resource across every client, beside RevokeUserForClient (one person, one
// client). With self-registered clients (each person's MCP client is a new
// client) the operator knows the person and the API, not the client, so an
// access change on a resource needs this to take effect now: AccessRule
// already refuses the next refresh and every introspection, but a JWT access
// token a resource server verifies by signature alone lives until it
// expires, and only a revoked row also stops it at the provider's own
// checks when no rule is set.

// RevokeResourceRequest names the person and the resource whose tokens
// RevokeUserForResource ends. Both are exact: the user's id and the
// resource's RFC 8707 identifier.
type RevokeResourceRequest struct {
	// UserID is the person; it must exist, so a mistyped id is an error
	// rather than a silent "nothing to revoke".
	UserID string
	// Resource is the resource identifier, as a token request names it.
	// It need not be registered any more: a deleted resource's tokens are
	// already inactive, and revoking them changes nothing a caller sees.
	Resource string
}

// ErrNoResource is a RevokeUserForResource call without a resource, refused
// because an empty identifier would match no token and read as success.
var ErrNoResource = errors.New("oauthprovider: RevokeUserForResource needs a Resource")

// RevokeUserForResource revokes, in one transaction, every token row of the
// person that was issued for the resource, at any client: the access token
// and its refresh token, so the family cannot be refreshed again. A token
// issued for several resources at once is revoked whole (a token cannot
// lose one audience). It returns the number of rows revoked; a second call
// returns 0. Codes and consents are left alone: a code still unredeemed is
// refused at its exchange by AccessRule once the rule no longer allows the
// person, and a consent says what the person agreed to, not what they may
// reach. Change the rule first, then revoke.
//
// A plain Go method for the operator's own tooling, like RevokeUserForClient,
// never mounted on a route. An unknown user is auth.ErrUserNotFound; any
// database error rolls the whole revoke back.
func (p *Plugin) RevokeUserForResource(ctx context.Context, in RevokeResourceRequest) (int64, error) {
	if in.Resource == "" {
		return 0, ErrNoResource
	}
	if in.UserID == "" {
		return 0, auth.ErrUserNotFound
	}
	var revoked int64
	err := p.core.Tx(ctx, func(ctx context.Context, _ *sql.Tx) error {
		if _, err := p.core.User(ctx, in.UserID); err != nil {
			return err
		}
		toks, err := p.store.Tokens(ctx, TokenFilter{UserID: in.UserID, OnlyUnrevoked: true})
		if err != nil {
			return err
		}
		now := p.core.Now()
		for _, t := range toks {
			if !slices.Contains(splitResources(deref(t.Resource)), in.Resource) {
				continue
			}
			// By id, so each row is counted once even when a concurrent
			// revoke reached it first (RevokeTokens changes unrevoked rows
			// only).
			n, err := p.store.RevokeTokens(ctx, TokenFilter{ID: t.ID}, now)
			if err != nil {
				return err
			}
			if n > 0 {
				revoked += n
				p.emitToken(ctx, TokenEvent{Kind: TokenEventRevoked, Reason: RevokeReasonAdmin, ClientID: t.ClientID, UserID: in.UserID,
					SessionID: deref(t.SessionID), Family: t.Family, TokenID: t.ID, Resource: deref(t.Resource)})
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return revoked, nil
}
