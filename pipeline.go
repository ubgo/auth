package auth

import (
	"context"
	"net/url"
	"time"
)

// OperationHook runs before and after chosen operations, on every transport.
//
// After receives the result as any because one hook can match operations
// with different output types; a hook that needs the concrete type asserts it
// for the operations it named in Match.
//
// Match lists the operations by id; an empty Match means every operation. A
// Before error stops the call and becomes its error. An After error also fails
// the call, and the call's effects are then dropped, so a hook can veto a
// sign-in after the fact without a cookie leaking out.
//
// Before and After of a Mutation run inside the operation's transaction (ctx
// carries it), as does every function of the app's the operation calls; so
// read and write the database through auth.Conn(ctx), or the library's Go
// API with this ctx, never through a *sql.DB of the app's own: that takes a
// second pool connection while this one is held, and enough concurrent
// requests doing it exhaust the pool and deadlock it
// (docs/concepts/transactions.md, "Hooks run inside the transaction").
// Finally runs after the transaction ended.
//
//ds:def id=core-operationhook-e9d2av55 owner=@khanakia stability=stable
type OperationHook struct {
	Match []EndpointID
	// Precheck runs before the operation's transaction opens: after the
	// rate limits, the origin check and the session requirement, with
	// c.Input decoded, and before every Before hook. A check that calls
	// another service (a captcha provider, a fraud score) belongs here, not
	// in Before: inside the transaction each such call would hold a pool
	// connection for the whole round trip, so a flood of requests, which is
	// what such a check exists to shed, would exhaust the pool and stall
	// every other request. An error refuses the call before anything is
	// written. A call the app makes inside its own Auth.Tx still runs inside
	// that transaction.
	Precheck func(ctx context.Context, c *Call) error
	Before   func(ctx context.Context, c *Call) error
	After    func(ctx context.Context, c *Call, result any) error
	// Finally runs once per call after the call's transaction has ended,
	// commit or rollback, before the observer, on every outcome, with the
	// error the caller gets (nil on success). It returns nothing and cannot
	// change the answer: it is for recording what happened (an audit row
	// for a failed sign-in, a counter), never for deciding. It runs for a
	// refusal before the input was decoded too (rate limit, origin,
	// requirement), with c.Input nil then.
	Finally func(ctx context.Context, c *Call, err error)
}

func (h OperationHook) matches(id EndpointID) bool {
	if len(h.Match) == 0 {
		return true
	}
	for _, m := range h.Match {
		if m == id {
			return true
		}
	}
	return false
}

// DefaultFreshWindow is how recent a session must be for a FreshSignIn
// operation. Ten minutes is long enough to finish a settings change and short
// enough that a laptop left open overnight cannot change the password.
//
//ds:def id=defaultfreshwindow-5mt8jqw7 owner=@khanakia stability=stable
const DefaultFreshWindow = 10 * time.Minute

// prepared is an operation ready to run: its logic bound to the decoded
// input, and the account the input names, for ByIdentifier limits.
type prepared[T any] struct {
	rateID string
	// input is the decoded input as any, for Call.Input.
	input any
	run   func(ctx context.Context, c *Call) (T, error)
}

// execute is the pipeline. Every entry point — a transport's Invoke and a Go
// caller's Call — goes through it, and there is no other way to run an
// operation's logic.
//
// Order, and why:
//  1. rate limit by IP — first, so a flood costs one counter increment
//  2. origin check — before any lookup, so a cross-site request learns
//     nothing, not even whether its session is valid
//  3. session — resolved once per request, then shared
//  4. requirement — public, signed in, or freshly signed in
//  5. the input is decoded and the per-account rate limit counted, outside
//     any transaction, so a failed call cannot roll its own count back
//  6. a mutation opens one transaction for everything below, when there is
//     a database; data hooks and plugin writes all join it
//  7. before hooks, then the operation, then after hooks
//  8. effects reach the request, and messages go out, only after commit —
//     the outermost commit, when the call runs inside an app's own Tx
//
// The observer, when there is one, sees the call end whatever step refused
// it, with the time it took.
//
// It is generic over the result so a Go caller's typed Call gets its Out back
// with no assertion; a transport's Invoke instantiates it with any.
func execute[T any](ctx context.Context, a *Auth, op Operation, prepare func() (prepared[T], error)) (T, error) {
	if a.observer == nil && a.tracer == nil {
		return executeCall(ctx, a, op, prepare)
	}
	ev := OperationEvent{Op: op.Info(), Plugin: op.Plugin(), Transport: TransportGo}
	if st := stateFrom(ctx); st != nil {
		ev.Transport = st.req.Transport
	}
	ctx, end := a.startSpan(ctx, operationSpan(ev.Op, ev.Plugin, ev.Transport))
	var start time.Time
	if a.observer != nil {
		start = a.now()
	}
	out, err := executeCall(ctx, a, op, prepare)
	end(err)
	if a.observer != nil {
		ev.Duration, ev.Err = a.now().Sub(start), err
		a.observer.Operation(ctx, ev)
	}
	return out, err
}

// executeCall is execute without the observer and the operation span; see
// execute for the order.
func executeCall[T any](ctx context.Context, a *Auth, op Operation, prepare func() (prepared[T], error)) (out T, err error) {
	var zero T
	c := &Call{
		Auth:        a,
		Op:          op.Info(),
		Plugin:      op.Plugin(),
		Transport:   TransportGo,
		Credential:  CredentialNone,
		Effects:     &Effects{},
		annotations: &annotationSet{},
	}
	st := stateFrom(ctx)
	c.ctx = ctx
	if st != nil {
		c.Transport, c.Client, c.Credential, c.header, c.Flow = st.req.Transport, st.req.Client, st.req.Credential, st.req.Header, st.req.Flow
	}
	// A cross-site form relays fields and nothing else: whatever credential
	// or flow cookie rode along is not believed, so a page another site
	// posted to cannot act with the browser's session.
	crossSiteForm := c.Op.CrossSiteForm
	if crossSiteForm {
		c.Credential, c.Flow = CredentialNone, ""
	}
	// A Mutation may have written whatever it returns, so the request's
	// cached reads (RequestRead) are dropped once it ends, failed or not.
	if c.Op.Kind == Mutation {
		defer dropRequestReads(ctx)
	}
	// Finally hooks see the final answer, whatever step produced it; the
	// deferred call reads the named results after every return below.
	defer func() {
		for _, h := range a.hooksFor(c.Op.ID) {
			if h.Finally != nil {
				h.Finally(ctx, c, err)
			}
		}
	}()

	if err := a.limiter.check(ctx, c, ByIP, c.Client.IP); err != nil {
		return zero, err
	}
	if err := a.checkOrigin(c); err != nil {
		return zero, err
	}
	// Country rules come before the credentials are read, so a refusal says
	// nothing about whether a guess was right.
	if err := a.geo.checkSignIn(ctx, c); err != nil {
		return zero, err
	}
	if err := a.risk.checkRequest(ctx, c); err != nil {
		return zero, err
	}
	if st != nil && !crossSiteForm {
		// A mutation may slide the expiry; under deferred refresh a query
		// only reports that it is due. The first resolver of the request
		// decides, which is this call unless middleware resolved earlier.
		mayRefresh := c.Op.Kind == Mutation || !a.deferRefresh
		resolve := st.resolveWith
		if c.Op.Require == FreshSignIn {
			resolve = st.resolveFresh
		}
		if err := resolve(ctx, a, mayRefresh); err != nil {
			return zero, err
		}
		if sess, user := st.current(); sess != nil && a.sessionVisibleTo(sess, c.Op) {
			c.Session, c.User = sess, user
		}
	}
	if err := a.checkRequirement(c); err != nil {
		return zero, err
	}
	// Decode, then count per account, both before any transaction: a count
	// taken inside the transaction would be rolled back by the very failure
	// it is meant to count, such as a wrong password.
	p, err := prepare()
	if err != nil {
		return zero, err
	}
	c.Input = p.input
	if ki, ok := p.input.(KindIdentified); ok {
		p.rateID = a.rateIdentifierOf(ki)
	}
	c.known.rateID = p.rateID
	if err := a.limiter.check(ctx, c, ByIdentifier, p.rateID); err != nil {
		return zero, err
	}
	run := p.run
	// Outside the transaction, so a check that calls another service holds
	// no pool connection while it waits (OperationHook.Precheck).
	for _, h := range a.hooksFor(c.Op.ID) {
		if h.Precheck != nil && !c.answered {
			if err := a.runHook(ctx, c, h, HookPrecheck, func(ctx context.Context) error { return h.Precheck(ctx, c) }); err != nil {
				return zero, err
			}
		}
	}

	// Data hooks run inside body with no Call; OperationOf lets them see
	// which operation is writing.
	ctx = context.WithValue(ctx, opKey{}, c.Op)
	// The call too, for the session this operation may create: impossible
	// travel asks the rate challenger about it.
	ctx = context.WithValue(ctx, callKey{}, c)
	body := func(ctx context.Context) error {
		hooks := a.hooksFor(c.Op.ID)
		for _, h := range hooks {
			if h.Before != nil && !c.answered {
				if err := a.runHook(ctx, c, h, HookBefore, func(ctx context.Context) error { return h.Before(ctx, c) }); err != nil {
					return err
				}
			}
		}
		// run returns a Before hook's Respond value in place of running the
		// operation; such an answer skips the After hooks too.
		short := c.answered
		res, err := run(ctx, c)
		if err != nil {
			return err
		}
		for _, h := range hooks {
			if short {
				break
			}
			if h.After != nil {
				if err := a.runHook(ctx, c, h, HookAfter, func(ctx context.Context) error { return h.After(ctx, c, res) }); err != nil {
					return err
				}
			}
		}
		// Inside the transaction, so a sign-in refused for its origin or
		// for the device cap rolls its session back.
		if err := a.checkSignInOrigin(c); err != nil {
			return err
		}
		if err := a.checkDeviceCap(c); err != nil {
			return err
		}
		// Last, so every check above judged the sign-in as it was made.
		if err := a.handOffRedirect(ctx, c); err != nil {
			return err
		}
		out = res
		return nil
	}
	if c.Op.Kind == Mutation && a.db != nil {
		err = a.Tx(ctx, func(ctx context.Context, _ sqlbTx) error { return body(ctx) })
	} else {
		err = body(ctx)
	}
	if err != nil {
		if st != nil && c.redirectOnError != "" {
			// The operation asked for a redirect on failure: the browser is
			// sent to the app's error page with the code, and nothing else
			// the failed call recorded reaches the request.
			st.effects.add(Effect{Kind: EffectRedirect, URL: errorRedirectURL(c.redirectOnError, err)})
		}
		return zero, err
	}
	if st != nil {
		// Effects reach the request only once the data they describe is
		// committed. A call inside an app's own a.Tx has not committed
		// anything yet: were its IssueSession merged now and the outer
		// transaction rolled back, the response would replace a valid cookie
		// with one for a session that does not exist. AfterCommit runs at
		// once when no transaction is open (this call's own Tx has already
		// committed), and never for a rollback.
		a.AfterCommit(ctx, func(context.Context) {
			a.withAccessTokens(c.Effects)
			st.effects.merge(c.Effects)
		})
	}
	return out, nil
}

// checkOrigin refuses a mutation that carries a session cookie from an origin
// that is not trusted. It is the CSRF defence, and it fails closed: a missing
// Origin on such a call is refused, because a browser that sends a cookie on
// a cross-site POST also sends an Origin, so a missing one is not an innocent
// case worth accommodating.
//
// A sign-in has no cookie yet; checkSignInOrigin refuses it after the
// operation ran, when it would hand a session cookie to a page on a site
// that is not trusted (login CSRF). Under WithFetchMetadata a mutation the
// browser marks cross-site is also refused here, cookie or not. A trusted
// origin passes every check, so an admin app on another site keeps working.
// WithoutCSRFCheck skips them all, and a Go call marked WithOriginChecked
// skips them too.
func (a *Auth) checkOrigin(c *Call) error {
	if a.noCSRFCheck || c.Op.Kind != Mutation || c.Op.CrossSiteForm || originChecked(c.ctx) {
		// A cross-site form arrives from another site by definition; it
		// carries no credential (the pipeline dropped it), so there is
		// nothing for the check to protect.
		return nil
	}
	crossSite := a.fetchMetadata && c.Client.FetchSite == FetchSiteCrossSite
	if c.Credential != CredentialCookie && !crossSite {
		return nil
	}
	if a.TrustsOrigin(c.Client.Origin) {
		return nil
	}
	return ErrOriginNotTrusted
}

// sessionVisibleTo reports whether op sees the request's session s. A pending
// second-factor session is visible only to the operations that finish it,
// or that serve both steps; a session with tasks pending is hidden from a
// Public operation its tasks do not allow, so a sign-in page or a public
// read treats the caller as signed out. To every other operation the caller
// with such a session is signed out, or (tasks) refused by
// checkSessionTasks.
func (a *Auth) sessionVisibleTo(s *Session, op OpInfo) bool {
	switch {
	case s.SecondFactorPending:
		return op.Require == PendingSecondFactor || op.Require == SignedInOrPending
	case len(s.Tasks) > 0 && op.Require == Public:
		return a.taskAllows(s.Tasks, op.ID)
	}
	return true
}

//ds:def id=core-checkrequirement-anbysega
func (a *Auth) checkRequirement(c *Call) error {
	if c.Op.Require != Public {
		if err := a.checkSessionTasks(c); err != nil {
			return err
		}
	}
	switch c.Op.Require {
	case Public:
		return nil
	case SignedIn:
		if c.Session == nil || c.Session.SecondFactorPending {
			return ErrSignedOut
		}
		if c.Session.APIKeyID != "" && !a.apiKeyMayRun(c) {
			return ErrAPIKeyRefused
		}
		return nil
	case PendingSecondFactor:
		if c.Session == nil || !c.Session.SecondFactorPending {
			return ErrSignedOut
		}
		return nil
	case SignedInOrPending:
		if c.Session == nil {
			return ErrSignedOut
		}
		if c.Session.APIKeyID != "" && !a.apiKeyMayRun(c) {
			return ErrAPIKeyRefused
		}
		return nil
	case FreshSignIn:
		return a.checkFresh(c)
	default:
		// An unknown requirement is refused at auth.New; reaching this means
		// a value was changed after wiring. Fail closed.
		return ErrSignedOut
	}
}

func (a *Auth) hooksFor(id EndpointID) []registeredHook {
	var out []registeredHook
	for _, h := range a.opHooks {
		if h.matches(id) {
			out = append(out, h)
		}
	}
	return out
}

// registeredHook is an OperationHook with where it came from: a plugin's name
// or HookSourceApp, which is what a hook span and a wiring error show.
type registeredHook struct {
	OperationHook
	source string
}

// runHook runs one stage of one hook inside its span. A hook's error is the
// span's outcome and then the call's.
func (a *Auth) runHook(ctx context.Context, c *Call, h registeredHook, stage HookStage, fn func(context.Context) error) error {
	ctx, end := a.startSpan(ctx, hookSpan(c, stage, h.source))
	err := fn(ctx)
	end(err)
	return err
}

// originOf reduces a URL to "scheme://host", the form browsers send in the
// Origin header. It returns "" for anything that is not an absolute URL.
func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// OriginOf is originOf for transports, which need the same reduction to turn a
// Referer header into an origin.
func OriginOf(raw string) string { return originOf(raw) }

// TrustsOrigin reports whether origin ("scheme://host") may send
// cookie-authenticated writes: the BaseURL's origin, a trusted origin, one an
// OriginTruster plugin added, a subdomain of a wildcard pattern
// ("https://*.example.com"), or one the WithTrustedOriginFunc function
// accepts. A server-rendered form uses it to refuse a cross-site POST,
// including a sign-in, before doing any work (the pipeline's own sign-in
// check refuses one only once it would set a session cookie). An empty
// origin, and OpaqueOrigin, are never trusted.
//
//ds:def id=core-trustsorigin-pvpqhgyd owner=@khanakia stability=stable
func (a *Auth) TrustsOrigin(origin string) bool {
	// OpaqueOrigin names no site: any page can make its own request send
	// it (a sandboxed frame, Referrer-Policy no-referrer), so not even a
	// lenient WithTrustedOriginFunc may trust it. An app that checked such
	// a request itself says so with WithOriginChecked.
	if origin == "" || origin == OpaqueOrigin {
		return false
	}
	if _, ok := a.trustedOrigins[origin]; ok {
		return true
	}
	for _, p := range a.originPatterns {
		if p.matches(origin) {
			return true
		}
	}
	return a.originFunc != nil && a.originFunc(origin)
}
