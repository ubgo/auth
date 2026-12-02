package email

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/sqlb"
)

// Go-only helpers for an app's own screens and seeds: which address to show
// for a person, and the user behind an address. Neither is an operation:
// there is no caller to authorize, the app's own code decided that already.

// PrimaryOf returns the address to show for each of userIDs, in one query:
// the user's primary email identity, else their earliest verified one, else
// their earliest created one, so a person whose only address is unverified
// still has one and an unverified address is never shown where a verified
// one exists. It is the one rule of the library: the admin plugin's user
// list and the organization plugin's MemberEmails show this address. The map
// is keyed by user id; a user with no email identity, or an id no user has,
// is not in it, and no ids give an empty map. It reads through a, so it
// joins the transaction in ctx and needs no email plugin instance.
//
// A primary address is always verified, and the email plugin makes the first
// address a user verifies their primary, so the middle step only matters
// when other code removed a primary without choosing the next.
//
// The address is for display: only a verified one stands for the person
// (auth.VerifiedIdentities).
//
//ds:def id=email-primaryof-6q3wk8tn owner=@khanakia stability=stable
func PrimaryOf(ctx context.Context, a *auth.Auth, userIDs ...string) (map[string]string, error) {
	out := map[string]string{}
	if len(userIDs) == 0 {
		return out, nil
	}
	type pick struct {
		rank    int
		created time.Time
		id      string
	}
	best := map[string]pick{}
	var (
		userID, value, id string
		primary           bool
		verified          *time.Time
		created           time.Time
	)
	q := a.Select().Columns(sqlb.Bind(auth.IdentityUserID, &userID), sqlb.Bind(auth.IdentityValue, &value),
		sqlb.Bind(auth.IdentityIsPrimary, &primary), sqlb.Bind(auth.IdentityVerifiedAt, &verified),
		sqlb.Bind(auth.IdentityCreatedAt, &created), sqlb.Bind(auth.IdentityID, &id)).
		From(auth.TableIdentity).Where(sqlb.Eq(auth.IdentityKind, KindEmail), sqlb.In(auth.IdentityUserID, userIDs...))
	err := a.Each(ctx, q, func() error {
		rank := rankUnverified
		switch {
		case primary:
			rank = rankPrimary
		case verified != nil:
			rank = rankVerified
		}
		cur, ok := best[userID]
		// The id breaks a tie of two addresses created in the same instant,
		// so the answer does not depend on the order the engine returns rows.
		earlier := created.Before(cur.created) || (created.Equal(cur.created) && id < cur.id)
		if !ok || rank > cur.rank || (rank == cur.rank && earlier) {
			best[userID] = pick{rank: rank, created: created, id: id}
			out[userID] = value
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// The order PrimaryOf prefers addresses in, highest first.
const (
	rankUnverified = iota
	rankVerified
	rankPrimary
)

// EnsureUser returns the user who holds address verified, making one when
// nobody does: a new user named after the address's local part, with the
// address as a verified, primary email identity. created reports that it
// was made now. The address is normalized by the email kind first; a
// malformed one is auth.ErrIdentifierInvalid. It runs in one transaction, or
// joins the one in ctx.
//
// It is how an app brings a person in by address without a sign-up: an
// operator's first owners, a member an owner adds (the organization plugin's
// AddByAddress). The address is taken on the caller's word and stored as
// verified, so whoever can sign in as that address afterwards (a provider
// that vouches for it, a sign-in link sent to it) is that user: call it only
// with an address someone trusted entered, and say so on the form. An
// address that only an unverified identity holds is treated as nobody's, as
// everywhere in the library: the unverified claim grants nothing, and a new
// user is made.
//
// Not an operation: there is no caller to authorize here; the code that
// calls it has done that.
//
//ds:def id=email-ensureuser-9m2xq4vk owner=@khanakia stability=stable
func EnsureUser(ctx context.Context, a *auth.Auth, address string) (userID string, created bool, err error) {
	err = a.Tx(ctx, func(ctx context.Context, _ *sql.Tx) error {
		value, err := a.Normalize(KindEmail, address)
		if err != nil {
			return err
		}
		idn, err := a.FindIdentity(ctx, KindEmail, value, true)
		switch {
		case err == nil:
			userID = idn.UserID
			return nil
		case !errors.Is(err, auth.ErrIdentityNotFound):
			return err
		}
		name := value
		if at := strings.LastIndexByte(value, '@'); at > 0 {
			name = value[:at]
		}
		u, err := a.CreateUser(ctx, auth.NewUser{Name: name})
		if err != nil {
			return err
		}
		if _, err := a.CreateIdentity(ctx, auth.NewIdentity{UserID: u.ID, Kind: KindEmail, Raw: value, Verified: true, Primary: true}); err != nil {
			return err
		}
		userID, created = u.ID, true
		return nil
	})
	if err != nil {
		return "", false, err
	}
	return userID, created, nil
}
