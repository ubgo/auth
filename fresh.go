package auth

import (
	"context"
	"fmt"
)

// FreshnessWaiver is a plugin that may excuse a session from the fresh
// window: the user holds nothing a re-authentication could prove. The
// anonymous plugin is the one in this module: a guest has no password,
// address or passkey to prove again, so without the waiver a guest who
// stayed past the window could never add the address that makes them an
// account.
//
// It is asked only after every other check of a FreshSignIn requirement
// passed but the window: a waiver never lets an API key or an admin acting
// as the user through. The first plugin that answers true waives; an error
// fails the call.
//
//ds:def id=core-freshnesswaiver-3kx7mq9w owner=@khanakia stability=stable
type FreshnessWaiver interface {
	WaivesFreshness(ctx context.Context, s Session) (bool, error)
}

// CheckFresh applies the FreshSignIn requirement to c, for an operation
// whose requirement is weaker but one of whose paths needs it: a Public
// sign-in route that also links a provider account to the caller, which must
// then be the user's own fresh session. It returns what the pipeline returns
// for a FreshSignIn operation: ErrSignedOut, ErrAPIKeyRefused,
// ErrImpersonationRefused or ErrFreshSessionRequired.
//
// Every way to add a sign-in method to an account (an address, a number, a
// provider account, a passkey, a wallet, an API key) needs it: whoever holds
// a session past the window, an API key or an admin acting as the user must
// not add a way in of their own.
//
// It judges the session the call resolved. A FreshSignIn operation reads the
// session from the store rather than a SessionCache; a Public or SignedIn
// operation that calls this may have taken it from the cache.
//
//ds:def id=core-checkfresh-5nq8wk2v owner=@khanakia stability=stable
func (a *Auth) CheckFresh(c *Call) error {
	if c == nil {
		return ErrSignedOut
	}
	return a.checkFresh(c)
}

// checkFresh is the FreshSignIn requirement.
func (a *Auth) checkFresh(c *Call) error {
	if c.Session == nil || c.Session.SecondFactorPending {
		return ErrSignedOut
	}
	if c.Session.APIKeyID != "" {
		return ErrAPIKeyRefused
	}
	// An admin acting as a user may look, never change what proves the
	// user is them: password, addresses, factors, passkeys.
	if c.Session.ImpersonatedBy != nil {
		return ErrImpersonationRefused
	}
	// Fresh since the sign-in or the last re-authentication (Session.FreshAt).
	if a.now().Sub(c.Session.FreshAt()) <= a.cfg.FreshWindow {
		return nil
	}
	ctx := c.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	for _, p := range a.plugins {
		w, ok := p.(FreshnessWaiver)
		if !ok {
			continue
		}
		waived, err := w.WaivesFreshness(ctx, *c.Session)
		if err != nil {
			return fmt.Errorf("auth: %s: waive freshness: %w", p.Name(), err)
		}
		if waived {
			return nil
		}
	}
	return ErrFreshSessionRequired
}
