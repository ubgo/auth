package oauth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ubgo/auth"
)

// Checking a provider: an admin who just entered a provider's client id and
// secret wants to know it works before anyone relies on it. A check is the
// sign-in round trip with nothing at the end of it: the browser goes to the
// provider, the provider sends it back with a code, the plugin exchanges the
// code and reads the profile exactly as a sign-in does, and then it signs
// nobody in, creates nobody, links nothing, keeps no tokens and leaves the
// admin's own session as it was. The outcome (the address the provider
// vouched for, or the provider's own error) goes to the app's recorder and
// the browser lands back on the page that asked.
//
// Who may check is the app's decision (ProviderChecks' allow function, asked
// at the start and again at the callback); the flow is bound to the session
// that started it, as a re-authentication is, so a callback on another
// session or in another browser is refused before the code is exchanged.

// EndpointCheck starts a check of a provider: POST /check, signed in. It
// answers the provider URL for the page to navigate to (often in a new tab).
//
//ds:def id=oauth-endpointcheck-7rk2wm4q owner=@khanakia stability=stable
const EndpointCheck auth.EndpointID = "oauth.check"

const pathCheck = "/check"

// ParamCheck is added to ReturnTo when a check succeeded, with the value
// CheckPassed; a failed check lands on ReturnTo with `?error=<code>`, as a
// failed sign-in lands on its error page.
//
//ds:def id=oauth-paramcheck-4nw8qk2t owner=@khanakia stability=stable
const (
	ParamCheck  = "oauthCheck"
	CheckPassed = "passed"
)

// ErrCheckRefused refuses a check to a caller the app's allow function
// refuses with a plain error, and to an impersonation session.
var ErrCheckRefused = auth.NewError("oauth.check_refused", http.StatusForbidden, "You may not check this sign-in provider.")

// ErrCheckUnknownProvider refuses a check of a provider that is not
// configured (or that its source does not offer now).
var ErrCheckUnknownProvider = auth.NewError("oauth.check_unknown_provider", http.StatusNotFound, "This sign-in provider is not set up.")

// CheckRequest is the input of EndpointCheck.
//
//ds:def id=oauth-checkrequest-8qm3wn5k owner=@khanakia stability=stable
type CheckRequest struct {
	// Provider is the provider to check.
	Provider string `json:"provider"`
	// ReturnTo is where the callback lands: ParamCheck added on success,
	// `?error=<code>` on failure. Same rules as StartRequest.ReturnTo;
	// empty is the site root.
	ReturnTo string `json:"returnTo,omitempty"`
	// Prompt is forwarded to a ParamsProvider ("select_account" lets the
	// admin pick any account, "login" asks the provider to sign in again).
	Prompt string `json:"prompt,omitempty"`
}

// CheckResult is the outcome of a check, handed to the app's recorder.
//
//ds:def id=oauth-checkresult-5wk9nq2m owner=@khanakia stability=stable
type CheckResult struct {
	Provider string
	// UserID is the signed-in user who ran the check.
	UserID string
	At     time.Time
	// OK is true when the provider sent the browser back with a code, the
	// code was exchanged and the profile read.
	OK bool
	// Email is the address the provider returned on success (verified or
	// not, as EmailVerified says); empty when it sent none.
	Email         string
	EmailVerified bool
	// Code is the plugin's error code on failure (oauth.provider_denied,
	// oauth.provider_failed, ...); Message is what the provider said, or
	// why the exchange failed, in its own words. Never a secret or a token.
	Code    string
	Message string
}

// Checker is the app's side of provider checks (ProviderChecks).
//
//ds:def id=oauth-checker-3pk8wq6n owner=@khanakia stability=stable
type Checker interface {
	// AllowCheck decides whether the signed-in caller may check providers
	// (an admin role); a nil error allows. An *auth.Error is answered as it
	// is, any other error as ErrCheckRefused. Asked at the start and again
	// at the callback.
	AllowCheck(ctx context.Context, c *auth.Call) error
	// RecordCheck keeps a check's outcome (a settings page's "last test").
	// It runs once per callback, after the outcome is known; an error is
	// logged and the callback answers as if it had been kept.
	RecordCheck(ctx context.Context, r CheckResult) error
}

// ProviderChecks turns EndpointCheck on, with the app's Checker deciding
// who may check and keeping each outcome. A nil Checker is refused
// (auth.ErrNilOption). Off by default: no check route exists.
//
//ds:def id=oauth-providerchecks-6tq2wn8x owner=@khanakia stability=stable
func ProviderChecks(checker Checker) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauth.ProviderChecks", checker) {
			return
		}
		p.checker = checker
	}
}

// Check starts a check of in.Provider for the signed-in user and returns
// the provider URL the browser must navigate to.
func (p *Plugin) Check(ctx context.Context, in CheckRequest) (StartResult, error) {
	if p.check == nil {
		return StartResult{}, ErrCheckRefused
	}
	return p.check.Call(ctx, in)
}

// checkRules bound EndpointCheck: each start writes a state row, as a
// sign-in start does, and a stolen session must not get unlimited round
// trips, as with re-authentication.
func checkRules() []auth.RateRule {
	return []auth.RateRule{
		{Match: EndpointCheck, Key: auth.ByIP, Limit: startIPLimit, Window: startIPWindow},
		{Match: EndpointCheck, Key: auth.ByFunc, Limit: reauthUserLimit, Window: reauthUserWindow, KeyFunc: auth.UserRateKey},
	}
}

// checkAllowed asks the app, after refusing an impersonation session: an
// admin acting as someone else checks nothing as them.
func (p *Plugin) checkAllowed(ctx context.Context, c *auth.Call) error {
	if c.Session == nil || c.User == nil {
		return auth.ErrSignedOut
	}
	if c.Session.ImpersonatedBy != nil {
		return ErrCheckRefused
	}
	if err := p.checker.AllowCheck(ctx, c); err != nil {
		var ae *auth.Error
		if errors.As(err, &ae) {
			return err
		}
		c.Auth.Logger().Warn("oauth: check refused", "error", err)
		return ErrCheckRefused
	}
	return nil
}

// doCheckStart refuses a caller the app does not allow, then a provider
// that is not configured, and begins a flow bound to the current session.
func (p *Plugin) doCheckStart(ctx context.Context, c *auth.Call, in CheckRequest) (StartResult, error) {
	if err := p.checkAllowed(ctx, c); err != nil {
		return StartResult{}, err
	}
	prov := p.provider(ctx, in.Provider)
	if prov == nil {
		return StartResult{}, ErrCheckUnknownProvider
	}
	start := StartRequest{ReturnTo: in.ReturnTo, Prompt: in.Prompt}
	meta, err := p.startMeta(ctx, c, prov, start)
	if err != nil {
		return StartResult{}, err
	}
	meta.Check = c.Session.ID
	if c.Credential == auth.CredentialBearer {
		// A bearer client (a page holding its token in a header) cannot
		// send it on the provider's redirect back: the callback takes the
		// session from the state instead (checkSession).
		meta.CheckUser = c.User.ID
	}
	u, err := p.beginFlow(ctx, c, prov, start, meta)
	return StartResult{URL: u}, err
}

// checkSession is the callback's first check of a check flow, before the
// code is exchanged: still allowed, and on the session that started it. A
// check started with a bearer credential (meta.CheckUser) comes back on a
// navigation that carries none: its session is the one the state names,
// read from the store, and must still be live; the flow's state, single use
// and bound to this browser by the flow cookie, is what ties the callback to
// the start. A check started with a cookie must come back with it.
func (p *Plugin) checkSession(ctx context.Context, c *auth.Call, meta flowMeta) error {
	if c.Session == nil && meta.CheckUser != "" {
		if err := p.adoptCheckSession(ctx, c, meta); err != nil {
			return err
		}
	}
	if err := p.checkAllowed(ctx, c); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(meta.Check), []byte(c.Session.ID)) != 1 {
		return ErrStateInvalid
	}
	return nil
}

// adoptCheckSession puts the session a bearer-started check named on the
// callback's call, so the app's allow function and recorder see who checks.
// The call signs nobody in: no effect is recorded, and the call ends with
// the check. A session that ended since the start, or a user gone, refuses
// the check as a session that does not match would.
func (p *Plugin) adoptCheckSession(ctx context.Context, c *auth.Call, meta flowMeta) error {
	list, err := c.Auth.Sessions(ctx, meta.CheckUser)
	if err != nil {
		return err
	}
	for _, s := range list {
		if s.ID != meta.Check {
			continue
		}
		u, err := c.Auth.User(ctx, meta.CheckUser)
		if errors.Is(err, auth.ErrUserNotFound) {
			return ErrStateInvalid
		}
		if err != nil {
			return err
		}
		c.Session, c.User = &s, &u
		return nil
	}
	return ErrStateInvalid
}

// recordCheck hands the outcome to the app's recorder; a failure to keep
// it is logged, never answered.
func (p *Plugin) recordCheck(ctx context.Context, c *auth.Call, r CheckResult) {
	r.At = c.Auth.Now()
	if c.User != nil {
		r.UserID = c.User.ID
	}
	if err := p.checker.RecordCheck(ctx, r); err != nil {
		c.Auth.Logger().Error("oauth: keeping a check's outcome failed", "provider", r.Provider, "error", err)
	}
}

// checkFailed records a failed check with err's code and the provider's
// words, and returns the answer the callback gives.
func (p *Plugin) checkFailed(ctx context.Context, c *auth.Call, provider string, answer error, said string) error {
	code := auth.ErrorOf(answer).Code
	p.recordCheck(ctx, c, CheckResult{Provider: provider, Code: code, Message: oneLine(said)})
	return answer
}

// checkPassed records a passed check and lands on ReturnTo with ParamCheck.
func (p *Plugin) checkPassed(ctx context.Context, c *auth.Call, provider string, prof Profile, meta flowMeta) (CallbackResult, error) {
	p.recordCheck(ctx, c, CheckResult{Provider: provider, OK: true, Email: prof.Email, EmailVerified: prof.EmailVerified})
	landing := withParam(meta.ReturnTo, ParamCheck, CheckPassed)
	c.Effects.Redirect(landing)
	return CallbackResult{User: auth.ViewOf(*c.User), RedirectTo: landing, Data: meta.Data, ServerContext: meta.Server}, nil
}

// withParam adds key=value to page's query, keeping what is there. page
// passed TrustsReturnURL at the start, so it parses; one that does not is
// answered as it is.
func withParam(page, key, value string) string {
	u, err := url.Parse(page)
	if err != nil {
		return page
	}
	q := u.Query()
	q.Set(key, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// maxCheckMessage bounds the provider's words kept with a check.
const maxCheckMessage = 500

// oneLine is s on one line, cut to maxCheckMessage characters.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxCheckMessage {
		s = string(r[:maxCheckMessage]) + "…"
	}
	return s
}

// checkDenied records a check the provider refused at its own page: the
// callback came back with `error` instead of a code. The state is consumed
// to learn it was a check (a sign-in's state is single use anyway); for any
// other flow, or a state that does not verify, nothing is recorded.
func (p *Plugin) checkDenied(ctx context.Context, c *auth.Call, provider string, in CallbackRequest) {
	raw, err := p.consumeState(ctx, c, provider, in.State)
	if err != nil {
		return
	}
	var meta flowMeta
	if json.Unmarshal(raw, &meta) != nil || meta.Check == "" {
		return
	}
	p.redirectOnError(c, meta.ReturnTo)
	if p.checkSession(ctx, c, meta) != nil {
		return
	}
	said := in.Error
	if in.ErrorDescription != "" {
		said += ": " + in.ErrorDescription
	}
	_ = p.checkFailed(ctx, c, provider, ErrProviderDenied, said)
}
