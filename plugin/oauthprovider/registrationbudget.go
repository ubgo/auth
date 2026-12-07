package oauthprovider

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/sqlb"
)

// Registration budgets: how many self-registered clients may wait for their
// first token at once. Anonymous dynamic registration (MCP()) lets anyone
// add a client; a per-address rate limit slows one caller down but lets the
// table grow without end across hours and instances. The budgets are
// counted in the database, under a lock every instance takes, so they hold
// across instances; at a budget the oldest client that never got a token
// makes room, the registering address's own first, so a caller that floods
// mostly evicts itself.

// Defaults and names of the registration budgets.
const (
	// LockRegistration is the TableNameLock row a budgeted registration
	// takes: every such registration, on every instance, waits for the one
	// before it to commit, so two never count the same room.
	LockRegistration = "registration"
	// keyLabelRegistrationSource derives the key that tags a registering
	// address (auth.Config.DeriveKeys).
	keyLabelRegistrationSource = "oauthprovider-registration-source"
	// registrationSourceBytes is how much of the HMAC a tag keeps.
	registrationSourceBytes = 16
	// maxEvictionsPerRegistration bounds the clients one registration
	// deletes to get under a budget (more only after a budget was lowered):
	// past it the registration is refused and the sweep or later
	// registrations catch up.
	maxEvictionsPerRegistration = 16
)

// ClientSweepEvicted is the rule of a client a registration deleted to make
// room under MaxUnusedRegistrations or MaxUnusedRegistrationsPerSource;
// OnClientSwept hears it like a swept one.
const ClientSweepEvicted ClientSweepRule = "evicted"

// Errors of the registration budgets.
var (
	// ErrRegistrationLimit is a registration at a budget with no client to
	// evict: every client counted against it is in the middle of a sign-in
	// (an unspent code or a live token). The RFC answer is
	// temporarily_unavailable (HTTP 429); the client may try again later.
	//ds:def id=oauthprovider-errregistrationlimit-6qw2nk8v owner=@khanakia stability=stable
	ErrRegistrationLimit = auth.NewError("oauthprovider.registration_limit", http.StatusTooManyRequests, "Too many clients are waiting for their first sign-in. Try again later.")
	// ErrRegistrationBudgetStore is a registration budget with a store of
	// the app's own (WithStore): the count and the eviction are one
	// transaction under a database lock, on the plugin's own tables.
	ErrRegistrationBudgetStore = errors.New("oauthprovider: MaxUnusedRegistrations and MaxUnusedRegistrationsPerSource need the SQL store, not WithStore")
	// ErrBadRegistrationBudget is a negative budget.
	ErrBadRegistrationBudget = errors.New("oauthprovider: a registration budget is 0 (off) or positive")
)

// MaxUnusedRegistrations caps the self-registered clients nobody owns that
// never got a token, across every instance: an anonymous registration
// (dynamic registration with no session and no initial access token) at the
// cap first deletes the oldest such client that has no unspent code or live
// token, the registering address's own first, and is refused with
// ErrRegistrationLimit only when none can go. Clients the operator made,
// owned clients and clients that were used never count and are never
// deleted. 0, the default, is no cap.
//
//ds:def id=oauthprovider-maxunusedregistrations-3nv8kq2w owner=@khanakia stability=stable
func MaxUnusedRegistrations(n int) Option { return func(p *Plugin) { p.budgetTotal = n } }

// MaxNewRegistrations caps the self-registered clients nobody owns that
// were registered within the last window and are still stored, used or
// not, across every instance: a daily total of new clients, say, with
// MaxNewRegistrations(500, 24*time.Hour). An anonymous registration at the
// cap first deletes the oldest never-used client registered within the
// window that has no unspent code or live token, the registering address's
// own first (with MaxUnusedRegistrationsPerSource set), and is refused with
// ErrRegistrationLimit only when every client of the window is used or in
// use. A client deleted (by a sweep, an eviction or the operator) no longer
// counts. 0, the default, is no cap; a positive n needs a positive window
// (ErrBadRegistrationBudget otherwise).
//
//ds:def id=oauthprovider-maxnewregistrations-8rk3vq5m owner=@khanakia stability=stable
func MaxNewRegistrations(n int, window time.Duration) Option {
	return func(p *Plugin) { p.budgetNew, p.budgetWindow = n, window }
}

// MaxUnusedRegistrationsPerSource is MaxUnusedRegistrations for one
// registering address (grouped as the app's auth.ByIP rules group it,
// auth.Auth.RateAddressKey: an IPv6 address by its /64 unless
// auth.WithIPv6Prefix says otherwise): at the cap the
// address's own oldest never-used client makes room. The address is kept
// only as a keyed tag (HMAC-SHA256 under a key derived from auth.WithSecret,
// which it needs: ErrNoSecret otherwise), stored on the client and never
// returned by any API; a registration with no address (a Go call) is not
// counted per source. 0, the default, is no cap.
//
//ds:def id=oauthprovider-maxunusedregistrationspersource-7kd2wm5q owner=@khanakia stability=stable
func MaxUnusedRegistrationsPerSource(n int) Option {
	return func(p *Plugin) { p.budgetPerSource = n }
}

// budgetOn reports whether a registration budget is set.
func (p *Plugin) budgetOn() bool {
	return p.budgetTotal > 0 || p.budgetPerSource > 0 || p.budgetNew > 0
}

// validateRegistrationBudget refuses a negative budget, and a per-source
// one without a secret to key the tag with.
func (p *Plugin) validateRegistrationBudget() error {
	if p.budgetTotal < 0 || p.budgetPerSource < 0 {
		return fmt.Errorf("%w: MaxUnusedRegistrations(%d), MaxUnusedRegistrationsPerSource(%d)", ErrBadRegistrationBudget, p.budgetTotal, p.budgetPerSource)
	}
	if p.budgetNew < 0 || (p.budgetNew > 0 && p.budgetWindow <= 0) {
		return fmt.Errorf("%w: MaxNewRegistrations(%d, %s)", ErrBadRegistrationBudget, p.budgetNew, p.budgetWindow)
	}
	if p.budgetPerSource > 0 && !p.hasSecret {
		return fmt.Errorf("%w: MaxUnusedRegistrationsPerSource keys the registering address's tag", ErrNoSecret)
	}
	return nil
}

// initRegistrationBudget refuses a budget with a store of the app's own.
func (p *Plugin) initRegistrationBudget() error {
	if p.budgetOn() && p.customStore {
		return ErrRegistrationBudgetStore
	}
	return nil
}

// budgeted reports whether spec, a registration's client, counts against
// the budgets: one nobody owns (anonymous, no initial access token).
func (p *Plugin) budgeted(spec ClientSpec) bool {
	return p.budgetOn() && spec.OwnerID == "" && spec.ReferenceID == "" && spec.origin == ClientOriginRegistration
}

// registerWithinBudget stores spec under the budgets: in the request's
// transaction, under the registration lock, it counts the never-used
// self-registered clients nobody owns (the source's, then all), then those
// registered within MaxNewRegistrations' window, evicts the oldest it may
// until there is room, and inserts the client with its source tag. The counts and the candidates are read as last committed
// (latestRead), never from a snapshot older than the lock.
func (p *Plugin) registerWithinBudget(ctx context.Context, c *auth.Call, spec ClientSpec) (Registration, error) {
	tags, err := p.sourceTags(c)
	if err != nil {
		return Registration{}, err
	}
	var reg Registration
	err = p.core.Tx(ctx, func(ctx context.Context, _ *sql.Tx) error {
		if err := p.takeLock(ctx, LockRegistration); err != nil {
			return err
		}
		now := p.core.Now()
		waiting := ClientFilter{Origins: SelfRegisteredOrigins, Unowned: true, NeverUsed: true}
		// ownFirst is pool with the registering source's clients ahead.
		ownFirst := func(pool ClientFilter) []ClientFilter {
			if len(tags) == 0 {
				return []ClientFilter{pool}
			}
			own := pool
			own.Sources = tags
			return []ClientFilter{own, pool}
		}
		if p.budgetPerSource > 0 && len(tags) > 0 {
			own := waiting
			own.Sources = tags
			if err := p.makeRoom(ctx, own, []ClientFilter{own}, p.budgetPerSource, now); err != nil {
				return err
			}
		}
		if p.budgetTotal > 0 {
			if err := p.makeRoom(ctx, waiting, ownFirst(waiting), p.budgetTotal, now); err != nil {
				return err
			}
		}
		if p.budgetNew > 0 {
			since := now.Add(-p.budgetWindow)
			recent := ClientFilter{Origins: SelfRegisteredOrigins, Unowned: true, CreatedSince: &since}
			unused := recent
			unused.NeverUsed = true
			if err := p.makeRoom(ctx, recent, ownFirst(unused), p.budgetNew, now); err != nil {
				return err
			}
		}
		if len(tags) > 0 {
			spec.source = &tags[0]
		}
		reg, err = p.insertClient(ctx, spec)
		return err
	})
	return reg, err
}

// makeRoom evicts clients until fewer than limit of those counted by f
// remain, the oldest first, from each pool in turn (the registering
// source's before the rest); every pool selects a subset of f, so each
// eviction lowers f's count. A client with an unspent code or a live token
// is skipped; when nothing can go, the registration is ErrRegistrationLimit.
func (p *Plugin) makeRoom(ctx context.Context, f ClientFilter, pools []ClientFilter, limit int, now time.Time) error {
	n, err := p.store.(sqlStore).countLatest(ctx, f)
	if err != nil {
		return err
	}
	over := n - int64(limit) + 1
	if over <= 0 {
		return nil
	}
	if over > maxEvictionsPerRegistration {
		return ErrRegistrationLimit
	}
	for _, pool := range pools {
		k, err := p.evict(ctx, pool, over, now)
		if err != nil {
			return err
		}
		if over -= k; over == 0 {
			return nil
		}
	}
	return ErrRegistrationLimit
}

// evict deletes up to want clients from pool, oldest first, each judged on
// its record and through ClientInUse as the sweep judges one, and reports
// how many went. Each deletion goes through DeleteClient, inside the
// registration's transaction, and OnClientSwept hears it after the commit.
func (p *Plugin) evict(ctx context.Context, pool ClientFilter, want int64, now time.Time) (int64, error) {
	var done int64
	offset := 0
	for done < want {
		pool.Limit, pool.Offset = clientSweepBatch, offset
		recs, err := p.store.(sqlStore).clients(ctx, pool, true)
		if err != nil {
			return done, err
		}
		for _, rec := range recs {
			if done == want {
				break
			}
			if !evictable(rec) {
				offset++
				continue
			}
			inUse, err := p.store.(ClientUseStore).ClientInUse(ctx, rec.ID, now)
			if err != nil {
				return done, err
			}
			if inUse {
				offset++
				continue
			}
			if err := p.DeleteClient(ctx, rec.ID); err != nil {
				return done, err
			}
			done++
			if p.onSwept != nil {
				sc := SweptClient{ClientID: rec.ID, Name: rec.Name, Origin: rec.Origin.orUnknown(), Rule: ClientSweepEvicted, CreatedAt: rec.CreatedAt}
				p.core.AfterCommit(ctx, func(ctx context.Context) {
					p.safeHook("OnClientSwept", func() { p.onSwept(ctx, sc) })
				})
			}
		}
		if len(recs) < clientSweepBatch {
			break
		}
	}
	return done, nil
}

// evictable is the eviction rule on the record itself: a self-registered
// client nobody owns that never got a token. Only such a client may make
// room, whatever the filter returned.
func evictable(r ClientRecord) bool {
	return r.Origin.SelfRegistered() && r.OwnerID == nil && r.ReferenceID == nil && r.LastUsedAt == nil
}

// takeLock takes lock row name for the rest of the transaction in ctx: an
// UPDATE of the row, which Postgres and MySQL hold until the commit and
// which makes SQLite's transaction the writer. The row is made on first
// use; of two transactions that make it at once, the second fails on its
// key and the request is answered temporarily_unavailable, once in the life
// of the database.
func (p *Plugin) takeLock(ctx context.Context, name string) error {
	now := p.core.Now()
	n, err := p.core.Exec(ctx, sqlb.NewUpdate(p.core.Dialect()).Table(TableLock).Set(sqlb.Set(LockTakenAt, &now)).Where(sqlb.Eq(LockID, name)))
	if err != nil || n > 0 {
		return err
	}
	_, err = p.core.Exec(ctx, sqlb.NewInsert(p.core.Dialect()).Into(TableLock).Row(sqlb.Set(LockID, name), sqlb.Set(LockTakenAt, &now)))
	if err != nil && auth.IsUniqueViolation(err) {
		return ErrRegistrationLimit
	}
	return err
}

// sourceTags are the registering address's tags under every secret's key,
// current first: a client tagged before a secret rotation still counts for
// its address. None for a call with no address.
func (p *Plugin) sourceTags(c *auth.Call) ([]string, error) {
	if p.budgetPerSource == 0 || c == nil || c.Client.IP == "" {
		return nil, nil
	}
	keys, err := p.core.Config().DeriveKeys(keyLabelRegistrationSource)
	if err != nil {
		return nil, err
	}
	addr := p.core.RateAddressKey(c.Client.IP)
	tags := make([]string, 0, len(keys))
	for _, k := range keys {
		m := hmac.New(sha256.New, k)
		m.Write([]byte(addr))
		tags = append(tags, hex.EncodeToString(m.Sum(nil)[:registrationSourceBytes]))
	}
	return tags, nil
}
