package oauthprovider

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/ubgo/auth"
)

// DefaultClientAuthFailures is how many failed client authentications one
// address may make in DefaultClientAuthFailureWindow before every request
// that authenticates a client from it (token, introspect, revoke, an
// extension's endpoint) is refused with auth.ErrRateLimited, the right
// secret included. It is the guessing limit the token endpoint's per-address
// rule used to give, kept for failures only, so the per-address rule can be
// sized for an app's server that refreshes many users' tokens.
//
//ds:def id=oauthprovider-defaultclientauthfailures-r6m2kx9p owner=@khanakia stability=stable
const DefaultClientAuthFailures = 20

// DefaultClientAuthFailureWindow is the window DefaultClientAuthFailures is
// counted in, one minute.
//
//ds:def id=oauthprovider-defaultclientauthfailurewindow-8tq4nv2w owner=@khanakia stability=stable
const DefaultClientAuthFailureWindow = time.Minute

// clientAuthFailureIPv6Bits is the block an IPv6 address is counted by for
// client authentication failures, whatever auth.WithIPv6Prefix says: one
// subscriber's allocation is one guesser, or rotating through it would
// give an attacker 2^64 fresh counters.
const clientAuthFailureIPv6Bits = 64

// clientAuthFailureKey prefixes the failure counter, so it never shares a
// counter with another plugin's.
const clientAuthFailureKey = PluginName + "|client-auth-failed|"

// ClientAuthFailureLimit sets how many failed client authentications one
// address may make in window before the provider refuses every client
// authentication from it until the window ends (default
// DefaultClientAuthFailures per DefaultClientAuthFailureWindow). Only
// failures count, so a server that redeems many refresh tokens with the
// right secret is never slowed by it. auth.New refuses a limit below one or
// a window that is not positive: the guard cannot be switched off, and
// NoDefaultRateLimits does not drop it. Like auth.ByIdentifier rules, it is
// not lifted by auth.WithRateExempt.
func ClientAuthFailureLimit(limit int, window time.Duration) Option {
	return func(p *Plugin) { p.authFailLimit, p.authFailWindow = limit, window }
}

// validateClientAuthFailures is Validate's check of ClientAuthFailureLimit.
func (p *Plugin) validateClientAuthFailures() error {
	if p.authFailLimit < 1 || p.authFailWindow <= 0 {
		return fmt.Errorf("oauthprovider: ClientAuthFailureLimit(%d, %v) needs a limit of one or more and a positive window", p.authFailLimit, p.authFailWindow)
	}
	return nil
}

// clientAuthFailureAddr is the counter key of the request's address: the
// address canonicalized, an IPv6 one reduced to its /64. ok is false for a
// call with no address (a Go call), which is not counted.
func clientAuthFailureAddr(ctx context.Context) (string, bool) {
	c, ok := auth.RequestClient(ctx)
	if !ok || c.IP == "" {
		return "", false
	}
	key := c.IP
	if addr, err := netip.ParseAddr(c.IP); err == nil {
		addr = addr.Unmap()
		key = addr.String()
		if addr.Is6() {
			key = netip.PrefixFrom(addr, clientAuthFailureIPv6Bits).Masked().String()
		}
	}
	return clientAuthFailureKey + key, true
}

// checkClientAuthFailures refuses, before any credential is checked, an
// address that has used up its failures, so the answer to a right guess
// past the limit is the same refusal as to a wrong one. A store failure
// fails the request, as a rate rule's does. It runs inside the request's
// transaction; the database rate store reads the count through it, never
// through a second pool connection.
func (p *Plugin) checkClientAuthFailures(ctx context.Context, key string) error {
	n, err := p.core.RatePeek(ctx, key, p.authFailWindow)
	if err != nil {
		return err
	}
	if n >= p.authFailLimit {
		return auth.RateLimitedFor(p.authFailWindow)
	}
	return nil
}

// countClientAuthFailure counts one failed client authentication once the
// request's transaction has ended (auth.AfterTx): the refusal rolls the
// transaction back, and the count must survive it. Counting after the end
// also keeps the write off a pool whose connection the transaction still
// holds, whatever the rate store; counting inside it took a second
// connection, so N requests on a pool of N waited for each other forever.
// The count does not end with the request's context, so a client that hangs
// up once its guess failed does not take the count with it. A store failure
// is logged, since the answer is already invalid_client.
func (p *Plugin) countClientAuthFailure(ctx context.Context, key string) {
	p.core.AfterTx(ctx, func(after context.Context) {
		n, err := p.core.RateHit(context.WithoutCancel(after), key, p.authFailWindow)
		if err != nil {
			p.core.Logger().Error("oauthprovider: count a failed client authentication", "error", err)
			return
		}
		if n == p.authFailLimit {
			p.core.Logger().Warn("oauthprovider: one address used up its failed client authentications", "failures", n, "window", p.authFailWindow)
		}
	})
}
