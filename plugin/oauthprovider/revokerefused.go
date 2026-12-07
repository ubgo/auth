package oauthprovider

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// The operator's re-check: ask the access decision again about every live
// token and revoke the ones it now refuses. RevokeUserForResource and
// RevokeUserForClient need the operator to know whom a change affects; an
// app whose rules live in its own tables (a list per resource, a ban, a
// client turned off) often does not, and a token the provider refuses at a
// check still lives at a resource server that verifies signatures alone, and
// comes back to life when the rule lets its person in again. RevokeRefused
// is the one call that closes both, run on a schedule (a revoke loop) and
// right before any change that lets people back in (the stale-token guard).

// DefaultRevokeRefusedBatch is how many tokens one RevokeRefused
// transaction reads and decides when RevokeRefusedRequest.BatchSize is 0.
// ds:def id=defaultrevokerefusedbatch-j63zvmb8 owner=@khanakia stability=stable
const DefaultRevokeRefusedBatch = 500

// ErrNoAccessDecision is a RevokeRefused call on a provider with neither
// ClientAccess nor AccessRule set: nothing could refuse a token, so the
// call would read every live token and report success.
var ErrNoAccessDecision = errors.New("oauthprovider: RevokeRefused needs ClientAccess or AccessRule")

// ErrUndecided is what a ClientAccessFunc or AccessRuleFunc returns, or
// wraps, when it could not decide: a lookup of its own failed (a service it
// asks is down, a read error), so it can say neither yes nor no. Wherever the
// provider decides a request or checks a token, it refuses on it, as on any
// error a rule returns, so a rule that cannot decide never lets anyone in.
// RevokeRefused never revokes on it: the batch being decided is rolled back,
// nothing in it is revoked, and the call returns an error wrapping
// ErrUndecided, with the result counting the batches committed before it.
// Only ErrNoAccess revokes there, so a transient failure in a revoke loop
// cannot revoke every token it was asked about. RevokeRefused treats any
// other error a rule returns the same way, wrapping both it and ErrUndecided.
//
//ds:def id=errundecided-oauthprovider-8wn3kq5v owner=@khanakia stability=stable
var ErrUndecided = errors.New("oauthprovider: the access decision could not decide")

// RevokeOnRuleError restores, in RevokeRefused, the reading of a rule's
// error from before ErrUndecided existed: a plain error a ClientAccess or
// AccessRule function returns (neither ErrNoAccess nor ErrUndecided, nor an
// error wrapping either) counts as a refusal and revokes the token. It is
// for an app whose rule refuses with errors of its own and that cannot
// change them to ErrNoAccess yet. ErrUndecided still rolls the batch back
// and revokes nothing. The risk it brings back: a rule that passes a
// transient failure on as it came (a read error, a timeout) revokes every
// token of the batch it was deciding, so return ErrUndecided for those. Off
// by default: only ErrNoAccess revokes. Token checks are unchanged either
// way (any error refuses).
//
//ds:def id=oauthprovider-revokeonruleerror-5nw8kq3d owner=@khanakia stability=stable
func RevokeOnRuleError() Option { return func(p *Plugin) { p.revokeOnRuleError = true } }

// ErrLiveTokensUnsupported is a RevokeRefused call on a custom store
// without the LiveTokenLister method.
var ErrLiveTokensUnsupported = errors.New("oauthprovider: the store cannot list live tokens (LiveTokenLister)")

// RevokeRefusedRequest selects the live tokens RevokeRefused asks about.
// Every field is optional and the set ones must all match; an empty request
// asks about every live token that acts for a person.
// ds:def id=revokerefusedrequest-u4nzxb9q owner=@khanakia stability=stable
type RevokeRefusedRequest struct {
	// Resource keeps the tokens issued for this resource (one of their
	// audiences, as a token request names it); "" keeps every token, those
	// issued for no resource included.
	Resource string
	// ClientID keeps the tokens of one client.
	ClientID string
	// UserID keeps the tokens of one person: the stale-token guard before
	// that person is let back in.
	UserID string
	// BatchSize is how many tokens one transaction reads and decides; 0 is
	// DefaultRevokeRefusedBatch. Each batch commits on its own, so a large
	// table never holds one long transaction.
	BatchSize int
}

// RevokeRefusedResult is what RevokeRefused asked about and revoked, for an
// app's audit log. A second run with nothing changed revokes nothing.
// ds:def id=revokerefusedresult-udzykv39 owner=@khanakia stability=stable
type RevokeRefusedResult struct {
	// Checked is the number of live tokens the decision was asked about.
	Checked int64 `json:"checked"`
	// Revoked is the number of token rows revoked. One row is one issuance:
	// an access token and, with offline_access, its refresh token.
	Revoked int64 `json:"revoked"`
	// ByResource counts the revoked rows per resource identifier; a token
	// for several resources counts under each, one for none under "".
	ByResource map[string]int64 `json:"by_resource,omitempty"`
	// ByClient counts the revoked rows per client id.
	ByClient map[string]int64 `json:"by_client,omitempty"`
	// Grants lists each person and client with a token revoked, in the
	// order first met: who lost what, for an audit row per person.
	Grants []RevokedGrant `json:"grants,omitempty"`
}

// RevokedGrant is one person's revoked tokens at one client.
type RevokedGrant struct {
	UserID   string `json:"user_id"`
	ClientID string `json:"client_id"`
	// Resources are the resources the revoked tokens were issued for,
	// sorted; empty when they named none.
	Resources []string `json:"resources,omitempty"`
	// Tokens is the number of rows revoked.
	Tokens int64 `json:"tokens"`
}

// RevokeRefused asks the access decision again about every live token the
// request selects and revokes the ones it now refuses. Live is not revoked,
// with an access token or a refresh token that has not expired; a token
// that acts for no person (client_credentials) is never asked about, as at
// every other check. The decision is the one a refresh of the token gets:
// ClientAccess, then AccessRule, asked with AccessStageTokenCheck, the
// token's client, its person, its resources and its scopes, inside the
// library's transaction (a rule reads through auth.Conn(ctx), as
// everywhere). A person who no longer exists, or a client that does not,
// is refused, as at a token check.
//
// Only a definite refusal revokes: a rule returning ErrNoAccess (or an error
// wrapping it; ResourceAllowList and AllowListAccess do). A rule that
// returns ErrUndecided, or any other error, could not decide, and a
// transient failure must not revoke every token of a batch: the batch is
// rolled back, nothing in it is revoked, and the call stops with an error
// wrapping ErrUndecided and the rule's error, the result counting the
// batches already committed. Unlike a token check, where any error a rule
// returns refuses, a rule used with RevokeRefused returns ErrNoAccess for a
// refusal; RevokeOnRuleError makes a plain error a refusal again, as before,
// for a rule that refuses with errors of its own (ErrUndecided still rolls
// back). A rule that keeps failing (or keeps answering ErrUndecided) for
// one token stops its batch and every later batch on every run, so the
// definite refusals after it are not revoked until the rule is fixed (token
// checks still refuse that token meanwhile): the error names the client and
// the user, so fix the rule or have it return ErrNoAccess for that person to
// let the loop past it.
//
// A refused row is revoked as RevokeUserForResource revokes it, by id: its
// access token stops at every check the provider makes and its refresh
// token is refused (invalid_grant), so its family cannot be refreshed again;
// each revoke is a TokenEventRevoked with RevokeReasonAdmin. Codes and
// consents are left alone: an unredeemed code is refused at its exchange
// while the decision refuses its person.
//
// The tokens are read in pages of BatchSize, ordered by id, each page
// decided and revoked in a transaction of its own; a decision is asked
// once per client, person, resources and scopes in one call and reused for
// every token that shares them. A token issued while the call runs may be
// missed; the next call sees it. On an error the call stops: the result
// counts the batches already committed, and the failing one is rolled
// back.
//
// Two uses:
//   - A revoke loop (every minute, say): a person taken off a resource's
//     list, banned or refused at a client loses their refresh at once and
//     their JWT access at its expiry, without the operator naming them.
//   - The stale-token guard: call it, while the person is still refused,
//     right before any change that lets them back in (an allow list entry
//     added back, an unblock, a client re-enabled, an unban). A token a
//     racing refresh issued while they were refused is inactive at every
//     check only while the rule refuses them; without the guard it would
//     come back to life with the change.
//
// A plain Go method for the operator's own tooling, like
// RevokeUserForResource, never mounted on a route. Without ClientAccess or
// AccessRule it is ErrNoAccessDecision; on a custom store without
// LiveTokenLister, ErrLiveTokensUnsupported.
// ds:def id=plugin-revokerefused-yjtjf6s4 owner=@khanakia stability=stable
func (p *Plugin) RevokeRefused(ctx context.Context, in RevokeRefusedRequest) (RevokeRefusedResult, error) {
	res := RevokeRefusedResult{ByResource: map[string]int64{}, ByClient: map[string]int64{}}
	if !p.gated() {
		return res, ErrNoAccessDecision
	}
	lister, ok := p.store.(LiveTokenLister)
	if !ok {
		return res, ErrLiveTokensUnsupported
	}
	size := in.BatchSize
	if size <= 0 {
		size = DefaultRevokeRefusedBatch
	}
	pass := newRefusedPass()
	after := ""
	for {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		var batch refusedBatch
		var last string
		var full bool
		err := p.core.Tx(ctx, func(ctx context.Context, _ *sql.Tx) error {
			batch = refusedBatch{}
			now := p.core.Now()
			page, err := lister.LiveTokens(ctx, LiveTokenQuery{ClientID: in.ClientID, UserID: in.UserID, After: after, Limit: size, Now: now})
			if err != nil {
				return err
			}
			full = len(page) == size
			if len(page) > 0 {
				last = page[len(page)-1].ID
			}
			for _, t := range page {
				if !liveRow(t, now) || deref(t.UserID) == "" ||
					(in.Resource != "" && !slices.Contains(splitResources(deref(t.Resource)), in.Resource)) {
					continue
				}
				batch.checked++
				refused, err := p.refusedNow(ctx, pass, t)
				if err != nil {
					return err
				}
				if !refused {
					continue
				}
				n, err := p.revokeRow(ctx, t)
				if err != nil {
					return err
				}
				if n > 0 {
					batch.revoked = append(batch.revoked, t)
				}
			}
			return nil
		})
		if err != nil {
			return res, err
		}
		res.add(batch)
		if !full {
			return res, nil
		}
		after = last
	}
}

// refusedBatch is what one committed batch asked about and revoked.
type refusedBatch struct {
	checked int64
	revoked []TokenRecord
}

// add counts a committed batch into the result.
func (r *RevokeRefusedResult) add(b refusedBatch) {
	r.Checked += b.checked
	for _, t := range b.revoked {
		r.Revoked++
		user, resources := deref(t.UserID), splitResources(deref(t.Resource))
		r.ByClient[t.ClientID]++
		if len(resources) == 0 {
			r.ByResource[""]++
		}
		for _, id := range resources {
			r.ByResource[id]++
		}
		i := slices.IndexFunc(r.Grants, func(g RevokedGrant) bool { return g.UserID == user && g.ClientID == t.ClientID })
		if i < 0 {
			r.Grants = append(r.Grants, RevokedGrant{UserID: user, ClientID: t.ClientID})
			i = len(r.Grants) - 1
		}
		g := &r.Grants[i]
		g.Tokens++
		for _, id := range resources {
			if !slices.Contains(g.Resources, id) {
				g.Resources = append(g.Resources, id)
			}
		}
		slices.Sort(g.Resources)
	}
}

// liveRow reports whether a token row still holds a usable access token or
// refresh token at now, as active judges each.
func liveRow(t TokenRecord, now time.Time) bool {
	if t.RevokedAt != nil {
		return false
	}
	access := t.AccessRevokedAt == nil && now.Before(t.AccessExpiresAt)
	refresh := t.RotatedAt == nil && t.RefreshExpiresAt != nil && now.Before(*t.RefreshExpiresAt)
	return access || refresh
}

// refusedPass caches, for one RevokeRefused call, what deciding reads: each
// client, each person, and each decision by client, person, resources and
// scopes.
type refusedPass struct {
	clients   map[string]*clientRow
	users     map[string]*AccessUser
	decisions map[string]bool
}

func newRefusedPass() *refusedPass {
	return &refusedPass{clients: map[string]*clientRow{}, users: map[string]*AccessUser{}, decisions: map[string]bool{}}
}

// refusedNow asks ClientAccess and AccessRule about one live token, as a
// refresh of it would, and reports whether they refuse it. A missing client
// or person is a refusal; a failed read, and a rule that could not decide,
// are errors (see decideToken).
func (p *Plugin) refusedNow(ctx context.Context, pass *refusedPass, t TokenRecord) (bool, error) {
	user := deref(t.UserID)
	key := strings.Join([]string{t.ClientID, user, deref(t.Resource), t.Scopes}, "\x00")
	if refused, ok := pass.decisions[key]; ok {
		return refused, nil
	}
	refused, err := p.decideToken(ctx, pass, t.ClientID, user, accessCheck{stage: AccessStageTokenCheck, resources: deref(t.Resource), scopes: strings.Fields(t.Scopes)})
	if err != nil {
		return false, err
	}
	pass.decisions[key] = refused
	return refused, nil
}

// decideToken is refusedNow's uncached decision, loading the client and the
// person once per pass (nil in the cache: not found).
func (p *Plugin) decideToken(ctx context.Context, pass *refusedPass, clientID, userID string, chk accessCheck) (bool, error) {
	c, seen := pass.clients[clientID]
	if !seen {
		row, err := p.loadClient(ctx, clientID)
		switch {
		case errors.Is(err, ErrClientNotFound):
		case err != nil:
			return false, err
		default:
			c = &row
		}
		pass.clients[clientID] = c
	}
	au, seen := pass.users[userID]
	if !seen {
		u, err := p.accessUser(ctx, userID)
		switch {
		case errors.Is(err, ErrNoAccess):
		case err != nil:
			return false, err
		default:
			au = &u
		}
		pass.users[userID] = au
	}
	if c == nil || au == nil {
		return true, nil
	}
	client := c.client()
	if decision := p.askClientAccess(ctx, client, *au); decision != nil {
		return p.definiteRefusal(ctx, decision, "ClientAccess", client, *au, chk, p.clientRefused)
	}
	decision, err := p.askRule(ctx, client, *au, chk)
	if err != nil {
		return false, err
	}
	if decision != nil {
		return p.definiteRefusal(ctx, decision, "AccessRule", client, *au, chk, p.ruleRefused)
	}
	return false, nil
}

// definiteRefusal reads what a rule returned for RevokeRefused: ErrNoAccess
// (or an error wrapping it) is a refusal, logged and annotated by refused as
// at any other check, and so is a plain error under RevokeOnRuleError;
// ErrUndecided, and a plain error without the option, mean the rule could
// not decide, an error wrapping ErrUndecided and the rule's error that rolls
// the batch back.
func (p *Plugin) definiteRefusal(ctx context.Context, decision error, rule string, client Client, au AccessUser, chk accessCheck,
	refused func(context.Context, Client, AccessUser, accessCheck)) (bool, error) {
	undecided := errors.Is(decision, ErrUndecided)
	if !undecided && (errors.Is(decision, ErrNoAccess) || p.revokeOnRuleError) {
		refused(ctx, client, au, chk)
		return true, nil
	}
	if undecided {
		return false, fmt.Errorf("oauthprovider: RevokeRefused: %s could not decide about client %s and user %s; nothing in this batch was revoked: %w", rule, client.ClientID, au.User.ID, decision)
	}
	return false, fmt.Errorf("%w: RevokeRefused: %s returned an error that is not ErrNoAccess about client %s and user %s, so it revokes nothing (return ErrNoAccess to refuse, or set RevokeOnRuleError); nothing in this batch was revoked: %w", ErrUndecided, rule, client.ClientID, au.User.ID, decision)
}

// revokeRow revokes one token row by id and tells OnTokenEvent, for the
// operator's revokes (RevokeUserForResource, RevokeRefused). By id, so each
// row is counted once even when a concurrent revoke reached it first
// (RevokeTokens changes unrevoked rows only).
func (p *Plugin) revokeRow(ctx context.Context, t TokenRecord) (int64, error) {
	n, err := p.store.RevokeTokens(ctx, TokenFilter{ID: t.ID}, p.core.Now())
	if err != nil || n == 0 {
		return n, err
	}
	p.emitToken(ctx, TokenEvent{Kind: TokenEventRevoked, Reason: RevokeReasonAdmin, ClientID: t.ClientID, UserID: deref(t.UserID),
		SessionID: deref(t.SessionID), Family: t.Family, TokenID: t.ID, Resource: deref(t.Resource)})
	return n, nil
}
