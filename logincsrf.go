package auth

import "context"

// OpaqueOrigin is the Origin a browser sends when it will not name the page
// a request came from: a page under Referrer-Policy no-referrer, a sandboxed
// frame, a request that followed a cross-origin redirect. A transport passes
// it on as Client.Origin unchanged, so the origin checks see a present origin
// they do not trust, not a missing one: a hostile page can make its own
// cross-site POST send it, so reading it as "no Origin" (a native app, curl)
// would let that page past the sign-in check.
//
//ds:def id=core-opaqueorigin-3wq8nz5k owner=@khanakia stability=stable
const OpaqueOrigin = "null"

type originCheckedKey struct{}

// WithOriginChecked marks ctx for an operation the app calls from Go inside
// a request whose origin it has already checked itself, such as its own
// server-rendered form handler that verified the form came from its own page
// and then calls a library operation with the request's context. Op.Call
// with the returned context skips the library's origin checks (the cookie
// check and the sign-in check, see Auth.TrustsOrigin), which would otherwise
// judge the browser's Origin header again and refuse, for example, the
// OpaqueOrigin a page under Referrer-Policy no-referrer sends.
//
// The mark is honoured only by Op.Call, the Go entry point: a transport
// runs an operation through Op.Invoke, which ignores it, so a middleware that
// set the mark on every request would not switch the check off for the
// library's own routes. Everything else in the pipeline (rate limits, the
// session requirement, hooks) runs as before.
//
// It is a promise the app makes: call it only after the app's own check
// passed, on the context of that one request.
//
//ds:def id=core-withoriginchecked-7hd2kq9v owner=@khanakia stability=stable
func WithOriginChecked(ctx context.Context) context.Context {
	return context.WithValue(ctx, originCheckedKey{}, true)
}

// withoutOriginChecked removes the mark for a transport's call (Op.Invoke).
func withoutOriginChecked(ctx context.Context) context.Context {
	if originChecked(ctx) {
		return context.WithValue(ctx, originCheckedKey{}, false)
	}
	return ctx
}

// originChecked reports whether ctx carries WithOriginChecked's mark.
func originChecked(ctx context.Context) bool {
	v, _ := ctx.Value(originCheckedKey{}).(bool)
	return v
}

// checkSignInOrigin refuses a mutation that would hand a session cookie to a
// browser that presented none when the request names an origin that is not
// trusted: login CSRF, where a page on another site posts the attacker's
// credentials (a text/plain form can carry a JSON body) and the victim's
// browser is signed in to the attacker's account. checkOrigin cannot see it,
// because there is no cookie yet; the session the call created is the only
// sign of it, so the check runs after the operation, inside its
// transaction, and the refusal rolls the session back.
//
// What is left alone, and why:
//   - a request with no Origin (a native app, curl, a server): no browser
//     sent it on a victim's behalf;
//   - bearer delivery (Auth-Token-Mode: bearer) and a bearer credential: a
//     custom header needs a CORS preflight, which a hostile page cannot pass,
//     and the token reaches the caller, not a cookie jar;
//   - a cross-site form (OpInfo.CrossSiteForm): it is cross-site by design
//     and carries its own protection;
//   - a query: a navigation sends no Origin, and its Referer would name the
//     mail client or the provider a link was followed from.
//
// A trusted origin passes, WithoutCSRFCheck skips it like the cookie check,
// and so does a Go call marked WithOriginChecked.
func (a *Auth) checkSignInOrigin(c *Call) error {
	if a.noCSRFCheck || c.Op.Kind != Mutation || c.Op.CrossSiteForm || c.Credential != CredentialNone || c.Client.Origin == "" || originChecked(c.ctx) {
		return nil
	}
	st := stateFrom(c.ctx)
	if st == nil || st.req.Delivery == DeliveryBearer || !issuesSession(c.Effects) {
		return nil
	}
	if a.TrustsOrigin(c.Client.Origin) {
		return nil
	}
	return ErrOriginNotTrusted
}

// issuesSession reports whether the call recorded a session for the client.
func issuesSession(e *Effects) bool {
	for _, ef := range e.List() {
		if ef.Kind == EffectIssueSession {
			return true
		}
	}
	return false
}
