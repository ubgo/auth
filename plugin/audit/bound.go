package audit

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/ubgo/auth"
)

// Limits of the rows refused anonymous calls write (AnonymousRefusals).
const (
	// DefaultAnonymousRefusalLimit is how many refused anonymous calls of
	// one operation, with one error code, from one client address are
	// recorded per DefaultAnonymousRefusalWindow. A person who mistypes a
	// password or opens a stale link never comes near it; a client looping
	// failed token requests or forged OAuth callbacks reaches it in seconds,
	// and every refusal after it costs no write.
	//
	//ds:def id=defaultanonymousrefusallimit-audit-3k8wq5nv owner=@khanakia stability=stable
	DefaultAnonymousRefusalLimit = 30
	// DefaultAnonymousRefusalWindow is the window DefaultAnonymousRefusalLimit
	// counts in: at most 180 such rows an hour per operation, code and
	// address, where an unbounded log took one per request.
	//
	//ds:def id=defaultanonymousrefusalwindow-audit-7p2mx4kd owner=@khanakia stability=stable
	DefaultAnonymousRefusalWindow = 10 * time.Minute
	// anonRefusalKeyPrefix namespaces the plugin's counters on the core's
	// rate store (auth.RateHit hashes the whole key).
	anonRefusalKeyPrefix = "audit|anon-refusal|"
)

// AnonymousRefusals bounds the rows refused anonymous calls write: at most
// limit refusals of one operation with one error code from one client
// address (an IPv6 address by its /64, auth.DefaultIPv6Prefix) are recorded
// per window; the rest are counted on the core's rate store
// (auth.WithRateStore, auth.WithDBRateStore, or the per-process default)
// and not written, and the first one dropped in a window is logged at WARN
// with the operation and code, never the address. Without the option the
// bound is on at DefaultAnonymousRefusalLimit per
// DefaultAnonymousRefusalWindow.
//
// Anonymous means the event names nobody: no signed-in actor, no session,
// no subject (no Targeted input, no person an operation annotated under
// auth.AnnotationSubject). Such a refusal is what a client with no account
// can produce in a loop: a failed token request, a forged OAuth callback, a
// sign-in at an address. A refusal that names a person, every success, a
// rate-limit event (one per rule window already) and a call with no client
// address (a Go call from the app's own code) are recorded as before.
//
// A limit below 1 or a window that is not positive fails auth.New: 0 would
// remove the bound, which is a protection; UnboundedAnonymousRefusals is the
// way to turn it off.
//
//ds:def id=anonymousrefusals-audit-5v9nq2wt owner=@khanakia stability=stable
func AnonymousRefusals(limit int, window time.Duration) Option {
	return func(p *Plugin) {
		if limit < 1 || window <= 0 {
			p.optErrs.JoinOptionErr(fmt.Errorf("%w: audit.AnonymousRefusals: limit %d and window %s must be positive; use audit.UnboundedAnonymousRefusals to record every refusal", auth.ErrBadOperation, limit, window))
			return
		}
		p.anonLimit, p.anonWindow, p.anonUnbounded = limit, window, false
	}
}

// UnboundedAnonymousRefusals records every refused anonymous call, one row
// per request, as the plugin did before the bound existed. An anonymous
// client can then grow the log as fast as the operation answers it: use it
// only where every anonymous route sits behind a rate rule tight enough for
// the table, or with a Sink that bounds its own volume.
//
//ds:def id=unboundedanonymousrefusals-audit-8h3kw6qm owner=@khanakia stability=stable
func UnboundedAnonymousRefusals() Option {
	return func(p *Plugin) { p.anonUnbounded = true }
}

// FailuresOnly records only the refusals of the listed operations, never
// their successes: for an operation whose successes are routine and many,
// such as an OAuth provider's token endpoint, where every refresh is a
// success and the refused requests are the ones worth reading. A listed
// operation's refusals are recorded whatever its kind, a Query too. Skip
// wins: a skipped operation records nothing. A rate-limit event of a listed
// operation is still recorded, once per rule window.
//
//ds:def id=failuresonly-audit-2w7kq9xd owner=@khanakia stability=stable
func FailuresOnly(ids ...auth.EndpointID) Option {
	return func(p *Plugin) {
		for _, id := range ids {
			p.failuresOnly[id] = true
		}
	}
}

// anonymousRefusal reports whether a refused call's event falls under the
// bound: the bound is on, the event names nobody, and the call came with a
// client address to count it by.
func (p *Plugin) anonymousRefusal(c *auth.Call, e Event) bool {
	return !p.anonUnbounded && c.Client.IP != "" &&
		e.ActorID == "" && e.SessionID == "" && e.SubjectID == "" && e.ImpersonatorID == ""
}

// underBound counts a refused anonymous call against its operation, code and
// address (ip) on the core's rate store and reports whether it is within the
// bound of the current window. The Finally hook calls it only once the
// transaction in ctx has ended (auth.AfterTx): the pipeline runs Finally
// after the operation's own transaction, but a call made inside an app's own
// a.Tx still carries that transaction, and the rate store must never take a
// second pool connection while one is held. A store failure answers true: a
// broken counter must not hide refusals.
func (p *Plugin) underBound(ctx context.Context, e Event, ip string) bool {
	key := anonRefusalKeyPrefix + string(e.Op) + "|" + e.Code + "|" + addressKey(ip)
	n, err := p.core.RateHit(ctx, key, p.anonWindow)
	switch {
	case err != nil:
		p.core.Logger().Error("audit: counting an anonymous refusal failed; recording it", "op", e.Op, "err", err)
		return true
	case n == p.anonLimit+1:
		p.core.Logger().Warn("audit: refused anonymous calls from one address are over the bound; not recording more this window",
			"op", e.Op, "code", e.Code, "limit", p.anonLimit, "window", p.anonWindow)
	}
	return n <= p.anonLimit
}

// addressKey is the address a refusal is counted by: an IPv4 address as it
// is, an IPv6 one by its auth.DefaultIPv6Prefix block, the allocation one
// client holds, so walking a /64 gives no fresh budget. A value that does
// not parse is counted as it came.
func addressKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, auth.DefaultIPv6Prefix).Masked().String()
	}
	return addr.String()
}
