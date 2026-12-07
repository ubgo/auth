package oauthprovider

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ubgo/sqlb"
)

// Where a client came from, when it was last used, and the clean-up of
// clients that registered themselves. A provider that lets AI tools and
// other software register themselves (dynamic registration, client ID
// metadata documents) collects clients nobody looks after: a tool that
// registered once and never signed anyone in, or one that stopped being
// used. The origin tells them apart from the clients the operator made, the
// last use tells which ones still matter, and the sweep removes the rest
// with the delete path every other removal uses.

// ClientOrigin is how a client came to be. It is written once, when the
// client is stored, and never changes, except that AdoptClient records it
// for a client stored before it was (ClientOriginUnknown).
type ClientOrigin string

// The origins a client can have.
const (
	// ClientOriginOperator is a client the app or its operator made:
	// CreateClient, the create-client operation, `auth oauth-client
	// create`, a trusted client.
	//ds:def id=oauthprovider-clientoriginoperator-5qw8nv2k owner=@khanakia stability=stable
	ClientOriginOperator ClientOrigin = "operator"
	// ClientOriginRegistration is a client made by dynamic registration
	// (RFC 7591, /oauth2/register and Register), whoever called it.
	//ds:def id=oauthprovider-clientoriginregistration-8kd3mw7x owner=@khanakia stability=stable
	ClientOriginRegistration ClientOrigin = "registration"
	// ClientOriginDocument is a client stored from its client ID metadata
	// document (ClientIDMetadataDocuments).
	//ds:def id=oauthprovider-clientorigindocument-2vn6qk9d owner=@khanakia stability=stable
	ClientOriginDocument ClientOrigin = "cimd"
	// ClientOriginDiscovered is a client an extension's ClientDiscoverer
	// resolved: the app's own source of clients.
	ClientOriginDiscovered ClientOrigin = "discovered"
	// ClientOriginUnknown is a client stored before the origin was
	// recorded, or by a release that does not record it (the column's
	// default). It is never swept and never counted as self-registered.
	//ds:def id=oauthprovider-clientoriginunknown-7hx4pd3w owner=@khanakia stability=stable
	ClientOriginUnknown ClientOrigin = "unknown"
)

// ClientOriginValues is every ClientOrigin.
var ClientOriginValues = []ClientOrigin{ClientOriginOperator, ClientOriginRegistration, ClientOriginDocument, ClientOriginDiscovered, ClientOriginUnknown}

// SelfRegisteredOrigins are the origins of a client that registered
// itself: the ones the clean-up may delete.
var SelfRegisteredOrigins = []ClientOrigin{ClientOriginRegistration, ClientOriginDocument}

// SelfRegistered reports whether o is the origin of a client that
// registered itself (SelfRegisteredOrigins).
func (o ClientOrigin) SelfRegistered() bool { return slices.Contains(SelfRegisteredOrigins, o) }

// orUnknown is o, or ClientOriginUnknown for "" (a store that predates the
// field).
func (o ClientOrigin) orUnknown() ClientOrigin {
	if o == "" {
		return ClientOriginUnknown
	}
	return o
}

// Defaults and limits of the client-use options.
const (
	// DefaultClientLastUsedWriteInterval spaces the writes of a client's
	// last use, so a busy client does not write its row on every token.
	//ds:def id=oauthprovider-defaultclientlastusedwriteinterval-4mv9kq2t owner=@khanakia stability=stable
	DefaultClientLastUsedWriteInterval = 5 * time.Minute
	// MinClientSweepTTL is the shortest SweepNeverUsedClients and
	// SweepIdleClients accept: a client registers some minutes before its
	// first token (the person still has to sign in and approve), and a
	// shorter TTL could delete it in between.
	//ds:def id=oauthprovider-minclientsweepttl-9wd2kv6n owner=@khanakia stability=stable
	MinClientSweepTTL = time.Hour
	// DefaultClientPageSize and MaxClientPageSize bound a ListClients page.
	DefaultClientPageSize = 50
	MaxClientPageSize     = 500
	// clientSweepBatch is how many candidates the sweep reads at a time.
	clientSweepBatch = 100
)

// Errors of the client-use options and methods.
var (
	// ErrClientSweepOff is SweepClients without SweepNeverUsedClients or
	// SweepIdleClients: there is no rule to apply.
	ErrClientSweepOff = errors.New("oauthprovider: no client sweep rule is set; pass SweepNeverUsedClients or SweepIdleClients")
	// ErrClientUseStore is a client-use option with a WithStore store that
	// is not a ClientUseStore.
	ErrClientUseStore = errors.New("oauthprovider: the store is not a ClientUseStore, so it cannot tell whether a client is in use")
	// ErrBadClientOrigin is a ListClients query naming an origin outside
	// ClientOriginValues, or an AdoptClient origin outside it, unknown or
	// "".
	ErrBadClientOrigin = errors.New("oauthprovider: unknown client origin")
)

// ClientLastUsedWriteInterval overrides DefaultClientLastUsedWriteInterval:
// a client's last use is written when a token is issued to it and the
// stored one is older than d. Zero writes on every issuance; a negative d
// is ErrBadTTL. The write is part of the token request's transaction.
//
//ds:def id=oauthprovider-clientlastusedwriteinterval-6tq3vn8w owner=@khanakia stability=stable
func ClientLastUsedWriteInterval(d time.Duration) Option {
	return func(p *Plugin) { p.lastUsedEvery = d }
}

// SweepNeverUsedClients deletes, from Sweep and SweepClients, a client
// that registered itself (SelfRegisteredOrigins) and has no owner, that
// got no token in ttl since it was stored, and that has no live token or
// unspent code. Off (0) by default; at least MinClientSweepTTL otherwise
// (ErrBadTTL). Clients the operator made, and clients stored before the
// origin was recorded, are never deleted.
//
//ds:def id=oauthprovider-sweepneverusedclients-3kx7wq5m owner=@khanakia stability=stable
func SweepNeverUsedClients(ttl time.Duration) Option {
	return func(p *Plugin) { p.sweepNeverUsed = ttl }
}

// SweepIdleClients deletes, from Sweep and SweepClients, a client that
// registered itself and has no owner, whose last token is older than ttl,
// and that has no live token or unspent code. A dormancy guard holds the
// rule back when no such client got a token within ttl, or when that check
// fails: a service that was off for longer than ttl comes back without
// deleting every client. Off (0) by default; at least MinClientSweepTTL and
// longer than ClientLastUsedWriteInterval otherwise (ErrBadTTL).
//
//ds:def id=oauthprovider-sweepidleclients-8nv4kd2q owner=@khanakia stability=stable
func SweepIdleClients(ttl time.Duration) Option {
	return func(p *Plugin) { p.sweepIdle = ttl }
}

// ClientSweepRule is the rule that deleted a client.
type ClientSweepRule string

// The sweep's rules.
const (
	// ClientSweepNeverUsed is SweepNeverUsedClients.
	ClientSweepNeverUsed ClientSweepRule = "never_used"
	// ClientSweepIdle is SweepIdleClients.
	ClientSweepIdle ClientSweepRule = "idle"
)

// ClientSweepRuleValues is every ClientSweepRule.
var ClientSweepRuleValues = []ClientSweepRule{ClientSweepNeverUsed, ClientSweepIdle}

// SweptClient is a client the sweep deleted, or would delete in a dry run,
// as it was just before.
type SweptClient struct {
	ClientID   string          `json:"client_id"`
	Name       string          `json:"client_name"`
	Origin     ClientOrigin    `json:"origin"`
	Rule       ClientSweepRule `json:"rule"`
	CreatedAt  time.Time       `json:"created_at"`
	LastUsedAt *time.Time      `json:"last_used_at,omitempty"`
}

// ClientSweptFunc is told about each client the sweep deleted, once its
// deletion committed: the hook for an app that audits it.
type ClientSweptFunc func(ctx context.Context, c SweptClient)

// OnClientSwept installs a ClientSweptFunc. It runs after each deletion
// commits, on the sweep's goroutine, never in a dry run; a panic in it is
// recovered and logged.
//
//ds:def id=oauthprovider-onclientswept-5pw2mx8k owner=@khanakia stability=stable
func OnClientSwept(fn ClientSweptFunc) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauthprovider.OnClientSwept", fn) {
			return
		}
		p.onSwept = fn
	}
}

// ClientSweepOptions are what one SweepClients run is asked to do.
type ClientSweepOptions struct {
	// DryRun reports what the run would delete without deleting anything.
	DryRun bool
}

// ClientSweepResult is what one SweepClients run did.
type ClientSweepResult struct {
	// Deleted are the clients deleted (or, in a dry run, that would be),
	// in the order the rules met them.
	Deleted []SweptClient `json:"deleted"`
	// KeptInUse counts the clients a rule selected that still had a live
	// token or an unspent code, and so stayed.
	KeptInUse int64 `json:"kept_in_use"`
	// IdleHeld is true when the dormancy guard held SweepIdleClients back.
	IdleHeld bool `json:"idle_held"`
}

// recordClientUse writes the client's last use at now, within the token
// request's transaction, when the stored one is older than
// ClientLastUsedWriteInterval. A client that is gone by then (a sweep
// deleted it a moment ago) fails the request, so no token outlives its
// client. A store of the app's own that does not know the field
// (ErrBadClientField) keeps no last use, and the token is issued.
func (p *Plugin) recordClientUse(ctx context.Context, r clientRow, now time.Time) error {
	id := r.c.ClientID
	if _, trusted := p.trustedClient(id); trusted {
		return nil
	}
	if last := r.c.LastUsedAt; last != nil && now.Sub(*last) < p.lastUsedEvery {
		return nil
	}
	found, err := p.store.UpdateClient(ctx, ClientUpdate{ID: id, Record: ClientRecord{LastUsedAt: &now}, Fields: []ClientField{ClientFieldLastUsedAt}})
	if p.customStore && errors.Is(err, ErrBadClientField) {
		p.noLastUseOnce.Do(func() {
			p.core.Logger().Warn("oauthprovider: the store does not keep a client's last use (ClientFieldLastUsedAt), so ListClients shows none")
		})
		return nil
	}
	if err != nil {
		return err
	}
	if !found {
		return ErrInvalidClient
	}
	return nil
}

// ClientQuery narrows ListClients. Every field is optional; Page starts at
// 1, Limit defaults to auth.WithDefaultPageSize, else DefaultClientPageSize,
// and is clamped to MaxClientPageSize.
type ClientQuery struct {
	// Origins keeps the clients of these origins; empty keeps every one.
	Origins []ClientOrigin
	// NeverUsed keeps the clients that never got a token since their last
	// use was first recorded.
	NeverUsed bool
	Page      int
	Limit     int
}

// ClientPage is one page of clients, oldest first, with the total for a
// pager and the page and limit actually used.
type ClientPage struct {
	Clients []Client `json:"clients"`
	Total   int64    `json:"total"`
	Page    int      `json:"page"`
	Limit   int      `json:"limit"`
}

// ListClients lists stored clients for the operator, with their origin and
// last use: every client whoever owns it, so it is a Go method for the
// operator's own tooling and `auth oauth-client list`, never a route, like
// DeleteClient. Trusted clients are not stored and are not listed. A store
// of the app's own must be a ClientUseStore (ErrClientUseStore otherwise).
//
//ds:def id=oauthprovider-listclients-7vk2nq4w owner=@khanakia stability=stable
func (p *Plugin) ListClients(ctx context.Context, q ClientQuery) (ClientPage, error) {
	if _, ok := p.store.(ClientUseStore); !ok {
		return ClientPage{}, fmt.Errorf("%w: ListClients filters by origin and use", ErrClientUseStore)
	}
	for _, o := range q.Origins {
		if !slices.Contains(ClientOriginValues, o) {
			return ClientPage{}, fmt.Errorf("%w: %q", ErrBadClientOrigin, o)
		}
	}
	limit := p.core.Config().PageSize(q.Limit, DefaultClientPageSize, MaxClientPageSize)
	page := max(q.Page, 1)
	out := ClientPage{Clients: []Client{}, Page: page, Limit: limit}
	f := ClientFilter{Origins: q.Origins, NeverUsed: q.NeverUsed}
	n, err := p.store.CountClients(ctx, f)
	if err != nil {
		return ClientPage{}, err
	}
	out.Total = n
	f.Limit, f.Offset = limit, (page-1)*limit
	recs, err := p.store.Clients(ctx, f)
	if err != nil {
		return ClientPage{}, err
	}
	for _, rec := range recs {
		r := clientRowOf(rec)
		out.Clients = append(out.Clients, r.client())
	}
	return out, nil
}

// clientSweepOn reports whether a sweep rule is set.
func (p *Plugin) clientSweepOn() bool { return p.sweepNeverUsed > 0 || p.sweepIdle > 0 }

// validateClientUse refuses the client-use options' values under each
// option's name.
func (p *Plugin) validateClientUse() error {
	if p.lastUsedEvery < 0 {
		return fmt.Errorf("%w: oauthprovider.ClientLastUsedWriteInterval(%v)", ErrBadTTL, p.lastUsedEvery)
	}
	for _, s := range []struct {
		option string
		ttl    time.Duration
	}{{"oauthprovider.SweepNeverUsedClients", p.sweepNeverUsed}, {"oauthprovider.SweepIdleClients", p.sweepIdle}} {
		if s.ttl < 0 || (s.ttl > 0 && s.ttl < MinClientSweepTTL) {
			return fmt.Errorf("%w: %s(%v) is under MinClientSweepTTL (%v)", ErrBadTTL, s.option, s.ttl, MinClientSweepTTL)
		}
	}
	if p.sweepIdle > 0 && p.sweepIdle <= p.lastUsedEvery {
		// A client in use could look idle for up to the write interval.
		return fmt.Errorf("%w: oauthprovider.SweepIdleClients(%v) is not longer than ClientLastUsedWriteInterval (%v)", ErrBadTTL, p.sweepIdle, p.lastUsedEvery)
	}
	return nil
}

// initClientUse refuses a sweep rule with a store that cannot say whether
// a client is in use.
func (p *Plugin) initClientUse() error {
	if !p.clientSweepOn() {
		return nil
	}
	if _, ok := p.store.(ClientUseStore); !ok {
		return fmt.Errorf("%w: SweepNeverUsedClients and SweepIdleClients need one", ErrClientUseStore)
	}
	return nil
}

// SweepClients applies SweepNeverUsedClients and SweepIdleClients once: the
// one code path behind Sweep, this operator method and `auth oauth-client
// sweep`. Each client is judged again and deleted in a transaction of its
// own, through DeleteClient, so its codes, tokens, consents and resource
// links go with it, and OnClientSwept hears of it once that commits. A
// failing read or deletion stops the run and is returned with what was done
// so far; a failing dormancy check holds the idle rule back and is
// returned too. ErrClientSweepOff when neither rule is set.
//
//ds:def id=oauthprovider-sweepclients-2qm8wk5v owner=@khanakia stability=stable
func (p *Plugin) SweepClients(ctx context.Context, o ClientSweepOptions) (ClientSweepResult, error) {
	res := ClientSweepResult{Deleted: []SweptClient{}}
	if !p.clientSweepOn() {
		return res, ErrClientSweepOff
	}
	now := p.core.Now()
	if p.sweepNeverUsed > 0 {
		cutoff := now.Add(-p.sweepNeverUsed)
		f := ClientFilter{Origins: SelfRegisteredOrigins, Unowned: true, NeverUsed: true, CreatedBefore: &cutoff}
		if err := p.sweepRule(ctx, f, ClientSweepNeverUsed, cutoff, now, o, &res); err != nil {
			return res, err
		}
	}
	if p.sweepIdle > 0 {
		cutoff := now.Add(-p.sweepIdle)
		// The dormancy guard: when no self-registered client got a token
		// within the idle TTL, the service itself was idle (off, or cut
		// off from its users), and every client would look idle.
		recent, err := p.store.CountClients(ctx, ClientFilter{Origins: SelfRegisteredOrigins, Unowned: true, UsedSince: &cutoff})
		if err != nil {
			res.IdleHeld = true
			return res, fmt.Errorf("oauthprovider: client sweep: dormancy check, idle rule held: %w", err)
		}
		if recent == 0 {
			res.IdleHeld = true
			return res, nil
		}
		f := ClientFilter{Origins: SelfRegisteredOrigins, Unowned: true, UsedBefore: &cutoff}
		if err := p.sweepRule(ctx, f, ClientSweepIdle, cutoff, now, o, &res); err != nil {
			return res, err
		}
	}
	return res, nil
}

// sweepRule pages through the clients f selects and deletes each one that
// still meets the rule. A client kept stays in the result set, so the next
// page starts after the clients kept so far.
func (p *Plugin) sweepRule(ctx context.Context, f ClientFilter, rule ClientSweepRule, cutoff, now time.Time, o ClientSweepOptions, res *ClientSweepResult) error {
	kept := 0
	for {
		f.Limit, f.Offset = clientSweepBatch, kept
		recs, err := p.store.Clients(ctx, f)
		if err != nil {
			return err
		}
		for _, rec := range recs {
			swept, inUse, gone, err := p.sweepOne(ctx, rec.ID, rule, cutoff, now, o.DryRun)
			if err != nil {
				return err
			}
			if inUse {
				res.KeptInUse++
			}
			if !gone && (swept == nil || o.DryRun) {
				kept++
			}
			if swept != nil {
				res.Deleted = append(res.Deleted, *swept)
			}
		}
		if len(recs) < clientSweepBatch {
			return nil
		}
	}
}

// sweepOne judges client id again in a transaction of its own, under a lock
// on its row (Postgres, MySQL; SQLite has one writer), and deletes it when
// it still meets the rule and nothing of it is in use. A token request for
// the client that commits first changes its last use, so the judgement
// fails; one that comes after finds no client and fails (recordClientUse).
// It returns the deleted client (nil when it stayed), whether it stayed
// because it was in use, and whether it was gone already.
func (p *Plugin) sweepOne(ctx context.Context, id string, rule ClientSweepRule, cutoff, now time.Time, dryRun bool) (*SweptClient, bool, bool, error) {
	var swept *SweptClient
	var inUse, gone bool
	err := p.core.Tx(ctx, func(ctx context.Context, _ *sql.Tx) error {
		rec, err := p.lockedClient(ctx, id)
		if errors.Is(err, ErrRecordNotFound) {
			gone = true
			return nil
		}
		if err != nil {
			return err
		}
		if !sweepable(rec, rule, cutoff) {
			return nil
		}
		if inUse, err = p.store.(ClientUseStore).ClientInUse(ctx, id, now); err != nil || inUse {
			return err
		}
		sc := SweptClient{ClientID: rec.ID, Name: rec.Name, Origin: rec.Origin.orUnknown(), Rule: rule, CreatedAt: rec.CreatedAt, LastUsedAt: rec.LastUsedAt}
		if dryRun {
			swept = &sc
			return nil
		}
		if err := p.DeleteClient(ctx, id); err != nil {
			return err
		}
		swept = &sc
		if p.onSwept != nil {
			p.core.AfterCommit(ctx, func(ctx context.Context) {
				p.safeHook("OnClientSwept", func() { p.onSwept(ctx, sc) })
			})
		}
		return nil
	})
	if err != nil {
		return nil, false, false, err
	}
	return swept, inUse, gone, nil
}

// sweepable is the rule judged on the record itself, whatever the store's
// filter returned: a self-registered client nobody owns, never used and
// created before cutoff (ClientSweepNeverUsed), or last used before cutoff
// (ClientSweepIdle).
func sweepable(r ClientRecord, rule ClientSweepRule, cutoff time.Time) bool {
	if !r.Origin.SelfRegistered() || r.OwnerID != nil || r.ReferenceID != nil {
		return false
	}
	switch rule {
	case ClientSweepNeverUsed:
		return r.LastUsedAt == nil && r.CreatedAt.Before(cutoff)
	case ClientSweepIdle:
		return r.LastUsedAt != nil && r.LastUsedAt.Before(cutoff)
	}
	return false
}

// lockedClient reads client id for a decision the transaction then acts
// on: a locking read on the SQL store (lockedRead), the store's own read
// otherwise.
func (p *Plugin) lockedClient(ctx context.Context, id string) (ClientRecord, error) {
	if _, own := p.store.(sqlStore); !own {
		return p.store.Client(ctx, id)
	}
	var r ClientRecord
	err := p.core.One(ctx, p.lockedRead(p.core.Select().Columns(clientBindings(&r)...).From(TableClient).Where(sqlb.Eq(ClientIDCol, id))))
	return r, notFound(err)
}
