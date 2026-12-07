package oauthprovider

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Clients stored before the origin was recorded. A database moved from an
// older provider, or kept from a release before the origin column, holds
// clients whose origin reads ClientOriginUnknown: the sweep, the
// registration budgets and the self-registered filters never touch them,
// so the AI tools that registered themselves there look like the
// operator's own apps. Whoever moves the data usually knows better (the
// old service's own tables say which clients registered themselves and
// when each last got a token), and AdoptClient records it, once.

// ClientAdoption is what AdoptClient records about a client stored before
// the origin was recorded.
type ClientAdoption struct {
	// Origin is how the client came to be: any ClientOriginValues entry
	// but ClientOriginUnknown. Required.
	Origin ClientOrigin
	// LastUsedAt is when a token was last issued to the client, known from
	// elsewhere (the old service's tokens or logs). Optional: nil, or a
	// zero time, leaves the stored last use as it is. It is written only
	// when it is later than the stored one, so it never hides a token the
	// provider issued since; a time after now is written as now.
	LastUsedAt *time.Time
}

// ErrClientOriginSet is AdoptClient for a client whose origin is already
// recorded as another one. Nothing is written.
//
//ds:def id=oauthprovider-errclientoriginset-7wn3kq8d owner=@khanakia stability=stable
var ErrClientOriginSet = errors.New("oauthprovider: the client's origin is already recorded")

// AdoptClient records how client clientID came to be, for a client stored
// before the origin was recorded (ClientOriginUnknown): typically right
// after moving a database whose AI tools registered themselves, so they
// join the sweep, the registration budgets and the self-registered filters
// of ListClients. It is a Go method for the operator's own tooling, never a
// route, like DeleteClient and ListClients.
//
// A client of unknown origin gets a.Origin and, when given, a.LastUsedAt.
// A client that already has a.Origin keeps it, and only a.LastUsedAt may
// be written, so running a move twice changes nothing the second time. A
// client with another origin is ErrClientOriginSet: an origin, once
// recorded, never changes. The last use is written only when it is later
// than the stored one, at the database's precision (microseconds), and a
// time after now is written as now. changed reports whether anything was
// written.
//
// The client is read and written in one transaction under a lock on its
// row (Postgres, MySQL; SQLite has one writer). ErrBadClientOrigin for an
// a.Origin outside ClientOriginValues, ClientOriginUnknown or "";
// ErrClientNotFound for an unknown client; ErrForbidden for a trusted
// client, which is not stored. A store of the app's own must be a
// ClientUseStore (ErrClientUseStore otherwise) whose UpdateClient writes
// ClientFieldOrigin; one written before that field is ErrBadClientField,
// and nothing is written.
//
//ds:def id=oauthprovider-adoptclient-4nq7kw2v owner=@khanakia stability=stable
func (p *Plugin) AdoptClient(ctx context.Context, clientID string, a ClientAdoption) (changed bool, err error) {
	if a.Origin == ClientOriginUnknown || !slices.Contains(ClientOriginValues, a.Origin) {
		return false, fmt.Errorf("%w: %q cannot be adopted; give one of the recorded origins", ErrBadClientOrigin, a.Origin)
	}
	if err := p.refuseTrusted(clientID); err != nil {
		return false, err
	}
	if _, ok := p.store.(ClientUseStore); !ok {
		return false, fmt.Errorf("%w: AdoptClient writes the origin and the last use", ErrClientUseStore)
	}
	var last *time.Time
	if a.LastUsedAt != nil && !a.LastUsedAt.IsZero() {
		// The databases keep microseconds: a finer time would read back
		// as earlier and be written again on every run.
		t := a.LastUsedAt.UTC()
		if now := p.core.Now(); t.After(now) {
			t = now
		}
		t = t.Truncate(time.Microsecond)
		last = &t
	}
	err = p.core.Tx(ctx, func(ctx context.Context, _ *sql.Tx) error {
		rec, err := p.lockedClient(ctx, clientID)
		if errors.Is(err, ErrRecordNotFound) {
			return ErrClientNotFound
		}
		if err != nil {
			return err
		}
		u := ClientUpdate{ID: clientID}
		switch stored := rec.Origin.orUnknown(); stored {
		case ClientOriginUnknown:
			u.Record.Origin = a.Origin
			u.Fields = append(u.Fields, ClientFieldOrigin)
		case a.Origin:
		default:
			return fmt.Errorf("%w: client %q is %q, not %q", ErrClientOriginSet, clientID, stored, a.Origin)
		}
		if last != nil && (rec.LastUsedAt == nil || last.After(*rec.LastUsedAt)) {
			u.Record.LastUsedAt = last
			u.Fields = append(u.Fields, ClientFieldLastUsedAt)
		}
		if len(u.Fields) == 0 {
			return nil
		}
		found, err := p.store.UpdateClient(ctx, u)
		if errors.Is(err, ErrBadClientField) {
			return fmt.Errorf("oauthprovider: AdoptClient: the store does not write %v: %w", u.Fields, err)
		}
		if err != nil {
			return err
		}
		if !found {
			return ErrClientNotFound
		}
		changed = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return changed, nil
}
