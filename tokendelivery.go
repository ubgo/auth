package auth

import (
	"context"
	"fmt"
)

// Session cookies off for good (WithTokenDelivery). A deployment whose every
// client keeps its session itself (a browser app holding a bearer token or a
// refresh pair, a native app) names the delivery once, and the library then:
//
//   - never sets a session cookie: a request that names no delivery
//     (no Auth-Token-Mode) gets the configured one, in the response;
//   - never reads one: a session cookie that reaches a transport is
//     dropped before the session lookup, so a cookie planted by another
//     app on the same site, or left from before the switch, signs nobody
//     in, at the Gate, behind Middleware and at every operation;
//   - hands every redirect that carries a new session to the browser as a
//     single-use code in the URL fragment (WithRedirectHandoff with
//     AllSignIns implied), because a navigation cannot read a response
//     header.
//
// The flow binding cookie of a multi-step browser flow (the OAuth state's
// __Host-auth_flow) is not a session and stays.

// WithTokenDelivery turns session cookies off for the whole deployment and
// makes d the delivery of every request that does not ask for one: d is
// DeliveryBearer (one session token) or DeliveryRefresh (an access and a
// refresh token; needs WithRefreshTokens). DeliveryCookie is the default
// and changes nothing. A request may still ask for the other bearer
// delivery with its own Auth-Token-Mode header; it can never ask for a
// cookie. The option implies WithRedirectHandoff{AllSignIns: true} (pass
// WithRedirectHandoff as well to set its TTL), and every session issued on
// a call that ends in a redirect is handed off, whatever delivery the
// request asked for: the token on a redirect would otherwise be lost.
// Off by default.
//
//ds:def id=opt-withtokendelivery-7rq3kx2m owner=@khanakia stability=stable
func WithTokenDelivery(d TokenDelivery) Option {
	return func(s *settings) { s.tokenDelivery = d }
}

// wireTokenDelivery checks WithTokenDelivery's value and turns the
// redirect hand-off on for every sign-in. It runs after the refresh tokens
// and the hand-off are wired.
func (a *Auth) wireTokenDelivery(d TokenDelivery) error {
	switch d {
	case "", DeliveryCookie:
		return nil
	case DeliveryBearer:
	case DeliveryRefresh:
		if a.refresh == nil {
			return fmt.Errorf("%w: WithTokenDelivery(DeliveryRefresh) needs WithRefreshTokens", ErrBadOperation)
		}
	default:
		return fmt.Errorf("%w: WithTokenDelivery %q is not one of %v", ErrBadOperation, d, TokenDeliveryValues)
	}
	a.delivery = d
	if a.handoff == nil {
		a.handoff = &redirectHandoff{ttl: DefaultRedirectHandoffTTL}
	}
	a.handoff.all = true
	return nil
}

// TokenDelivery returns the deployment's delivery: DeliveryCookie unless
// WithTokenDelivery set a bearer one. A transport reads it to skip the
// session cookie altogether (authhttp does).
//
//ds:def id=core-auth-tokendelivery-3wq8nk5x owner=@khanakia stability=stable
func (a *Auth) TokenDelivery() TokenDelivery {
	if a.delivery == "" {
		return DeliveryCookie
	}
	return a.delivery
}

// SessionCookies reports whether this deployment uses session cookies: true
// unless WithTokenDelivery turned them off.
func (a *Auth) SessionCookies() bool { return a.delivery == "" }

// cookielessRequest applies WithTokenDelivery to a transport's request: a
// session cookie is never a credential (it is dropped, with the device's
// other accounts' cookies), and a request that named no delivery gets the
// deployment's.
func (a *Auth) cookielessRequest(r Request) Request {
	if a.delivery == "" {
		return r
	}
	if r.Credential == CredentialCookie {
		r.Credential, r.Token = CredentialNone, ""
		r.DeviceTokens = nil
	}
	if !r.Delivery.Bearer() {
		r.Delivery = a.delivery
	}
	return r
}

// RequestDelivery returns how a token issued on ctx's request reaches the
// client: what the request asked for, or under WithTokenDelivery the
// deployment's delivery when it asked for none. Empty outside a request. A
// transport writing the request's effects reads it, so it never sets a
// session cookie the deployment turned off.
//
//ds:def id=core-requestdelivery-9kx2qw7n owner=@khanakia stability=stable
func RequestDelivery(ctx context.Context) TokenDelivery {
	if st := stateFrom(ctx); st != nil {
		return st.req.Delivery
	}
	return ""
}
