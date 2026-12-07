package oauth

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/sqlb"
)

// ErrAddressChanged is a returning provider account whose address is not the
// one it was linked with, refused under RefuseAddressChange. The person is
// not signed in; an operator who confirms the change records the new address
// with SetAccountEmail, after which the account signs in again.
//
//ds:def id=oauth-erraddresschanged-5kq8wn3t owner=@khanakia stability=stable
var ErrAddressChanged = auth.NewError("oauth.address_changed", http.StatusForbidden, "The address on this provider account has changed since it was linked. Ask an administrator to confirm the change.")

// AddressChangeEvent is what an AddressChangeHook sees: a linked provider
// account came back with an address other than the one recorded for it.
//
//ds:def id=oauth-addresschangeevent-8tw2nk5q owner=@khanakia stability=stable
type AddressChangeEvent struct {
	// Provider and Subject name the provider account; AccountID is its row.
	Provider  string
	Subject   string
	AccountID string
	// UserID is the user the account is linked to.
	UserID string
	// Previous is the address recorded for the account: the one it was
	// linked with, or the last change that was let through.
	Previous string
	// Current is the address the provider sent now, and CurrentVerified
	// whether the provider said it verified it.
	Current         string
	CurrentVerified bool
	// Refused is true when RefuseAddressChange turned the sign-in away
	// (ErrAddressChanged).
	Refused bool
	// Recorded is true when the change was let through and the call
	// succeeded, so the account now records Current. A change let through
	// in a call that failed for another reason (a ValidateProfile hook's
	// no, a database error) is reported with both false: the record was
	// rolled back with the call.
	Recorded bool
	// Reauthentication is true when the account came back to confirm a
	// signed-in user (EndpointReauthenticate, EndpointReauthenticateIDToken)
	// rather than to sign in.
	Reauthentication bool
}

// AddressChangeHook hears of every address change OnAddressChange watches
// for. It runs once the call's transaction has ended, commit or rollback
// (an auth.OperationHook Finally), so a row it writes for the audit trail
// survives a refusal; it cannot change the answer, and an error it returns
// is logged.
//
//ds:def id=oauth-addresschangehook-3nw7qk2x owner=@khanakia stability=stable
type AddressChangeHook func(ctx context.Context, c *auth.Call, ev AddressChangeEvent) error

// RefuseAddressChange refuses a returning provider account whose address is
// not the one recorded when it was linked: the sign-in, or the
// re-authentication, fails with ErrAddressChanged before any hook or write,
// and OnAddressChange hooks hear of it. Off by default, when a linked
// subject signs its user in whatever address it brings.
//
// Why: the provider's subject is the account, but an organisation that
// renames a person, or hands an old address to someone new and moves the
// subject with it, changes who the address names. An app that grants access
// by address (an allow-list, an admin list) would keep the old address's
// rights on the account, or give them to the new holder. With the option the
// change waits for an operator, who records the new address with
// SetAccountEmail once it is confirmed.
//
// What counts as a change: the provider sends a non-empty address that is
// not the recorded one after normalization (the email identifier's rule
// when the email plugin is installed, else trimmed and lower-cased). An
// address the provider withholds (none sent) is not a change; an account
// with no recorded address (imported without one, or linked while the
// provider sent none) records the first address it brings, without a
// report. A link flow by the signed-in owner of an already linked account is
// the owner confirming the address, so it is let through and recorded.
//
// With provider names, only those providers are held to it; with none, all
// are.
//
//ds:def id=oauth-refuseaddresschange-6qp3wm8k owner=@khanakia stability=stable
func RefuseAddressChange(providers ...string) Option {
	return func(p *Plugin) {
		if len(providers) == 0 {
			p.refuseChange = true
		}
		p.refuseChangeFor = append(p.refuseChangeFor, providers...)
	}
}

// OnAddressChange adds an AddressChangeHook, which hears of every returning
// provider account whose address changed: refused under RefuseAddressChange,
// or let through, in which case the account then records the new address so
// the next sign-in is quiet. Several run in order. Setting it alone turns
// detection on without refusing anything, for an app that wants to see
// renames before deciding to refuse them.
//
//ds:def id=oauth-onaddresschange-2vk8nq4w owner=@khanakia stability=stable
func OnAddressChange(fn AddressChangeHook) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauth.OnAddressChange", fn) {
			return
		}
		p.onChange = append(p.onChange, fn)
	}
}

// addressChanges holds the address changes a call found until its Finally
// hook reports them, keyed by the call.
type addressChanges struct {
	mu sync.Mutex
	m  map[*auth.Call][]AddressChangeEvent
}

func (s *addressChanges) add(c *auth.Call, ev AddressChangeEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[*auth.Call][]AddressChangeEvent{}
	}
	s.m[c] = append(s.m[c], ev)
}

func (s *addressChanges) take(c *auth.Call) []AddressChangeEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	evs := s.m[c]
	delete(s.m, c)
	return evs
}

// watchesAddress reports whether any address-change option is on.
func (p *Plugin) watchesAddress() bool {
	return p.refuseChange || len(p.refuseChangeFor) > 0 || len(p.onChange) > 0
}

// refusesChange reports whether RefuseAddressChange holds provider to it.
func (p *Plugin) refusesChange(provider string) bool {
	return p.refuseChange || slices.Contains(p.refuseChangeFor, provider)
}

// OperationHooks reports the address changes and Workspace refusals a call
// found, after its transaction ended, to the OnAddressChange and
// OnWorkspaceRefused hooks. None without either option.
func (p *Plugin) OperationHooks() []auth.OperationHook {
	if len(p.onChange) == 0 && len(p.onWorkspace) == 0 {
		return nil
	}
	return []auth.OperationHook{{Finally: func(ctx context.Context, c *auth.Call, err error) {
		p.reportWorkspaceRefusals(ctx, c)
		for _, ev := range p.changes.take(c) {
			ev.Recorded = !ev.Refused && err == nil
			for _, fn := range p.onChange {
				if err := fn(ctx, c, ev); err != nil {
					c.Auth.Logger().Error("oauth: an OnAddressChange hook failed", "provider", ev.Provider, "error", err)
				}
			}
		}
	}}}
}

// checkAddress applies the address-change options to a linked account that
// came back with prof, inside the flow's transaction: nothing without an
// option or with no change; a refusal (ErrAddressChanged) under
// RefuseAddressChange unless confirmed (a link flow by the owner);
// otherwise the new address is recorded. Every change is queued for the
// OnAddressChange hooks and the refusal names the user for the audit log.
func (p *Plugin) checkAddress(ctx context.Context, c *auth.Call, provider string, acc Account, prof Profile, confirmed, reauth bool) error {
	if !p.watchesAddress() || prof.Email == "" {
		return nil
	}
	if acc.Email == "" {
		return p.recordAddress(ctx, acc.ID, prof.Email)
	}
	if sameAddress(c, acc.Email, prof.Email) {
		return nil
	}
	ev := AddressChangeEvent{
		Provider: provider, Subject: acc.Subject, AccountID: acc.ID, UserID: acc.UserID,
		Previous: acc.Email, Current: prof.Email, CurrentVerified: prof.EmailVerified, Reauthentication: reauth,
	}
	if !confirmed && p.refusesChange(provider) {
		ev.Refused = true
		p.queueChange(c, ev)
		c.Annotate(auth.AnnotationSubject, acc.UserID)
		return ErrAddressChanged
	}
	p.queueChange(c, ev)
	return p.recordAddress(ctx, acc.ID, prof.Email)
}

// queueChange keeps ev for the Finally hook, when there are hooks to tell.
func (p *Plugin) queueChange(c *auth.Call, ev AddressChangeEvent) {
	if len(p.onChange) > 0 {
		p.changes.add(c, ev)
	}
}

// recordAddress writes addr as the account's recorded address.
func (p *Plugin) recordAddress(ctx context.Context, accountID, addr string) error {
	_, err := p.core.Exec(ctx, sqlb.NewUpdate(p.core.Dialect()).Table(TableAccount).
		Set(sqlb.Set(AccountEmail, addr)).Where(sqlb.Eq(AccountID, accountID)))
	return err
}

// sameAddress compares two addresses as the email identifier stores them,
// or trimmed and lower-cased when the email plugin is not installed or one
// of them does not parse.
func sameAddress(c *auth.Call, a, b string) bool {
	if c.Auth.Config().HasIdentifier(email.KindEmail) {
		na, errA := c.Auth.Normalize(email.KindEmail, a)
		nb, errB := c.Auth.Normalize(email.KindEmail, b)
		if errA == nil && errB == nil {
			return na == nb
		}
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

// SetAccountEmail records addr as the address of the linked account
// accountID, for an operator who confirmed an address change
// RefuseAddressChange refused (the person was renamed, the address moved):
// the account's next sign-in with addr is no longer a change. It is an
// operator method, never mounted on a route, and it changes no identity of
// the user: updating the user's own addresses is the app's step beside it.
// An unknown account is ErrNotLinked; an empty address is refused the same
// way, since it would record "no address" and turn the check off for the
// account.
//
//ds:def id=oauth-setaccountemail-9wq4mk7n owner=@khanakia stability=stable
func (p *Plugin) SetAccountEmail(ctx context.Context, accountID, addr string) error {
	if strings.TrimSpace(addr) == "" {
		return ErrNotLinked
	}
	n, err := p.core.Exec(ctx, sqlb.NewUpdate(p.core.Dialect()).Table(TableAccount).
		Set(sqlb.Set(AccountEmail, strings.TrimSpace(addr))).Where(sqlb.Eq(AccountID, accountID)))
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotLinked
	}
	return nil
}
