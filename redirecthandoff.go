package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Redirect sign-ins handed to a browser app without a cookie
// (WithRedirectHandoff).
//
// A sign-in that the browser reaches by navigation (an OAuth callback, a
// magic link, an app's own signed link) ends with a new session and a
// redirect, and the session reaches the browser as a cookie on that
// redirect. A single-page app that keeps its session as a bearer token has
// no use for the cookie and cannot read it. Under WithRedirectHandoff such a
// sign-in, when it is asked for (Call.HandOffSession, which the OAuth
// plugin calls for a start that asked for it) or for every SignIn operation
// (RedirectHandoff.AllSignIns), sets no cookie: the pipeline ends the
// session it made, keeps what it was (user, second factor still owed,
// session tasks, freshness, the app data a plugin set on it) under a
// single-use code that lives RedirectHandoff.TTL, and adds the code to the
// redirect's URL fragment (RedirectHandoffParam). A fragment never reaches a
// server, a proxy log or a Referer. The page reads it and posts it to POST
// /redeem in bearer mode (or refresh mode, under WithRefreshTokens), which
// starts the session again from what was kept, as a second-factor promotion
// does: a new id and token, the same sign-in, SessionLifecycle plugins told
// of the replacement.
//
// The code may be bound to the page that started the flow (RFC 7636 PKCE,
// S256): the page keeps a verifier, the flow carries its challenge, and
// redeem needs the verifier, so a code read out of the address bar by
// anything else cannot be spent.

// PurposeSessionHandoff is the verification purpose of a redirect hand-off
// code. Its Identifier is the user id, its Meta the kept session (JSON).
//
//ds:def id=core-purposesessionhandoff-8nq4wk2m owner=@khanakia stability=stable
const PurposeSessionHandoff Purpose = "auth.session_handoff"

// RedirectHandoffParam is the name of the code in the redirect's fragment:
// "/app/signed-in#handoff=<code>". A destination that already has a fragment
// keeps it, with "&handoff=<code>" after it.
//
//ds:def id=core-redirecthandoffparam-3wm8kq5t owner=@khanakia stability=stable
const RedirectHandoffParam = "handoff"

// Bounds of RedirectHandoff.TTL.
const (
	// DefaultRedirectHandoffTTL is a code's life when RedirectHandoff.TTL is
	// 0: the page redeems it within a second of loading, so a minute covers
	// a slow device and gives whoever reads the address later nothing.
	//
	//ds:def id=core-defaultredirecthandoffttl-6kt2nw9q owner=@khanakia stability=stable
	DefaultRedirectHandoffTTL = time.Minute
	// MaxRedirectHandoffTTL is the longest TTL New accepts.
	//
	//ds:def id=core-maxredirecthandoffttl-9rq5xm3w owner=@khanakia stability=stable
	MaxRedirectHandoffTTL = 10 * time.Minute
)

// Default rate rules of redeem.
const (
	// redeemIPLimit redemptions per IP per minute: a page redeems once per
	// sign-in.
	//
	//ds:def id=core-redeemiplimit-4wn8qk2x owner=@khanakia stability=stable
	redeemIPLimit = 10
	// redeemCodeLimit redemptions per code per minute: a refused redemption
	// of a bound code leaves it unspent, and this is what bounds guessing
	// its verifier.
	//
	//ds:def id=core-redeemcodelimit-7mk3wq9n owner=@khanakia stability=stable
	redeemCodeLimit = 5
	redeemWindow    = time.Minute
)

// Shape of a challenge and a verifier (RFC 7636 §4.1, §4.2, S256 only).
const (
	handoffChallengeLen   = 43
	handoffMinVerifierLen = 43
	handoffMaxVerifierLen = 128
	handoffVerifierChars  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)

// RedirectHandoff configures WithRedirectHandoff.
//
//ds:def id=core-redirecthandoff-5qx2wn7k owner=@khanakia stability=stable
type RedirectHandoff struct {
	// TTL is how long a code can be redeemed; 0 means
	// DefaultRedirectHandoffTTL, and a negative value or one above
	// MaxRedirectHandoffTTL is refused by New.
	TTL time.Duration
	// AllSignIns hands off every SignIn operation (OpInfo.SignIn) that ends
	// with a new session and a redirect, whatever plugin runs it, for an
	// app whose browser client never keeps a cookie. Without it only a call
	// that asks (Call.HandOffSession, an OAuth start with
	// delivery=handoff) is handed off. A request that asked for bearer
	// delivery (Auth-Token-Mode) is never handed off: its token already
	// reaches the client.
	AllSignIns bool
}

// WithRedirectHandoff lets a sign-in that ends in a redirect deliver its
// session to a browser app as a single-use code in the URL fragment instead
// of a cookie, redeemed at POST /redeem (see the comment at the top of
// redirecthandoff.go). Off by default: no sign-in changes and the route does
// not exist.
//
//ds:def id=opt-withredirecthandoff-2nk7wq4x owner=@khanakia stability=stable
func WithRedirectHandoff(h RedirectHandoff) Option {
	return func(s *settings) { s.redirectHandoff = &h }
}

// Errors of the hand-off.
var (
	// ErrHandoffUnavailable answers a request for a hand-off (an OAuth start
	// with delivery=handoff) on a deployment without WithRedirectHandoff.
	ErrHandoffUnavailable = NewError("auth.handoff_unavailable", http.StatusBadRequest, "Sign-in hand-off is not available here.")
	// ErrHandoffChallengeInvalid answers a challenge that is not a base64url
	// SHA-256 (43 characters).
	ErrHandoffChallengeInvalid = NewError("auth.handoff_challenge_invalid", http.StatusBadRequest, "The challenge is not a base64url SHA-256.")
	// ErrHandoffVerifierInvalid answers a verifier outside 43 to 128
	// unreserved characters. A verifier of the right shape that does not
	// match answers ErrTokenInvalid, like a wrong code.
	ErrHandoffVerifierInvalid = NewError("auth.handoff_verifier_invalid", http.StatusBadRequest, "The verifier must be 43 to 128 unreserved characters.")
)

// ErrHandoffNoRedirect fails a call that asked for a hand-off
// (Call.HandOffSession) and issued a session without a redirect to carry the
// code: handing a cookie out instead would undo what the flow asked for.
var ErrHandoffNoRedirect = errors.New("auth: a hand-off was asked for, but the sign-in records no redirect to carry the code")

// EndpointRedeem redeems a redirect hand-off code for the session.
const EndpointRedeem EndpointID = "core.redeem"

const redeemPath = "/redeem"

// redirectHandoff is the resolved WithRedirectHandoff setting.
type redirectHandoff struct {
	ttl time.Duration
	all bool
}

// rateRules bound redeem per IP and per code.
func (h *redirectHandoff) rateRules() []RateRule {
	return []RateRule{
		{Match: EndpointRedeem, Key: ByIP, Limit: redeemIPLimit, Window: redeemWindow},
		{Match: EndpointRedeem, Key: ByIdentifier, Limit: redeemCodeLimit, Window: redeemWindow},
	}
}

// wireRedirectHandoff resolves WithRedirectHandoff.
func (a *Auth) wireRedirectHandoff(h *RedirectHandoff) error {
	if h == nil {
		return nil
	}
	if h.TTL < 0 || h.TTL > MaxRedirectHandoffTTL {
		return fmt.Errorf("%w: WithRedirectHandoff TTL %v is outside 0..%v", ErrBadOperation, h.TTL, MaxRedirectHandoffTTL)
	}
	r := &redirectHandoff{ttl: h.TTL, all: h.AllSignIns}
	if r.ttl == 0 {
		r.ttl = DefaultRedirectHandoffTTL
	}
	a.handoff = r
	return nil
}

// RedirectHandoffEnabled reports whether WithRedirectHandoff is on, for a
// plugin that offers the hand-off per flow (oauth's delivery=handoff).
func (a *Auth) RedirectHandoffEnabled() bool { return a.handoff != nil }

// handoffAsk is what Call.HandOffSession recorded.
type handoffAsk struct {
	challenge string
}

// HandOffSession asks that the session this call issues reach the browser
// as a redirect hand-off code instead of a cookie (WithRedirectHandoff),
// bound to challenge when it is not empty. A sign-in plugin calls it for a
// flow that asked for it before the flow left the app (the OAuth plugin
// keeps the choice in the flow's state); under RedirectHandoff.AllSignIns a
// SignIn operation is handed off without asking. It answers
// ErrHandoffUnavailable without the option and ErrHandoffChallengeInvalid for
// a malformed challenge; the call then fails rather than set a cookie.
//
//ds:def id=core-call-handoffsession-6wn3kq8t owner=@khanakia stability=stable
func (c *Call) HandOffSession(challenge string) error {
	if c.Auth == nil || c.Auth.handoff == nil {
		return ErrHandoffUnavailable
	}
	if err := CheckHandoffChallenge(challenge); err != nil {
		return err
	}
	c.handoff = &handoffAsk{challenge: challenge}
	return nil
}

// CheckHandoffChallenge refuses a challenge that is not empty and not a
// base64url SHA-256, for a plugin that accepts one at the start of a flow and
// must refuse it before the flow leaves the app.
func CheckHandoffChallenge(challenge string) error {
	if challenge == "" {
		return nil
	}
	if len(challenge) != handoffChallengeLen {
		return ErrHandoffChallengeInvalid
	}
	if _, err := base64.RawURLEncoding.DecodeString(challenge); err != nil {
		return ErrHandoffChallengeInvalid
	}
	return nil
}

// HandoffChallengeOf is the S256 challenge of a verifier: the base64url
// SHA-256 of its ASCII bytes, without padding (RFC 7636 §4.2).
//
//ds:def id=core-handoffchallengeof-8kw2nq5m owner=@khanakia stability=stable
func HandoffChallengeOf(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// validHandoffVerifier reports whether v is within RFC 7636's bounds and
// alphabet.
func validHandoffVerifier(v string) bool {
	return len(v) >= handoffMinVerifierLen && len(v) <= handoffMaxVerifierLen && strings.Trim(v, handoffVerifierChars) == ""
}

// handoffSeed is the session a hand-off code keeps: everything the session
// the flow made carried, so redeem starts it again as it was.
type handoffSeed struct {
	SessionID         string       `json:"id"`
	UserID            string       `json:"u"`
	CreatedAt         time.Time    `json:"c"`
	Pending           bool         `json:"p,omitempty"`
	Transient         bool         `json:"t,omitempty"`
	Tasks             SessionTasks `json:"k,omitempty"`
	Data              AppData      `json:"d,omitempty"`
	ReauthenticatedAt *time.Time   `json:"ra,omitempty"`
	MaxExpiresAt      *time.Time   `json:"m,omitempty"`
	IP                string       `json:"ip,omitempty"`
	UserAgent         string       `json:"ua,omitempty"`
	// Challenge binds the code (S256), empty for an unbound one.
	Challenge string `json:"h,omitempty"`
}

// session is the kept session as a Session value, for the SessionLifecycle
// plugins redeem tells of the replacement.
func (s handoffSeed) session() Session {
	return Session{
		ID: s.SessionID, UserID: s.UserID, CreatedAt: s.CreatedAt, SecondFactorPending: s.Pending, Transient: s.Transient,
		Tasks: s.Tasks, Data: s.Data, ReauthenticatedAt: s.ReauthenticatedAt, MaxExpiresAt: s.MaxExpiresAt, IP: s.IP, UserAgent: s.UserAgent,
	}
}

// handOffRedirect is the pipeline's last step of a successful call, inside
// its transaction: when the call is to be handed off and it issued a session
// and a redirect, the session is ended, kept under a code, and the redirect
// carries the code instead of the session carrying a cookie.
func (a *Auth) handOffRedirect(ctx context.Context, c *Call) error {
	if a.handoff == nil {
		return nil
	}
	st := stateFrom(ctx)
	if st == nil {
		return nil
	}
	cookieless := !a.SessionCookies()
	if st.req.Delivery.Bearer() && !cookieless {
		return nil // the token already reaches the client in the response
	}
	ask := c.handoff
	if ask == nil && !(a.handoff.all && (c.Op.SignIn || cookieless)) {
		return nil
	}
	var issued []Token
	redirect := -1
	effects := c.Effects.List()
	for i, e := range effects {
		switch e.Kind {
		case EffectIssueSession:
			issued = append(issued, e.Token)
		case EffectRedirect:
			if redirect < 0 {
				redirect = i
			}
		}
	}
	if len(issued) == 0 {
		return nil
	}
	if redirect < 0 {
		if ask != nil {
			return ErrHandoffNoRedirect
		}
		return nil
	}
	challenge := ""
	if ask != nil {
		challenge = ask.challenge
	}
	var kept *Session
	for _, t := range issued {
		s, err := a.issuedSession(ctx, t)
		if err != nil {
			return err
		}
		if s.ImpersonatedBy != nil {
			// An admin acting as the user keeps the browser session the
			// impersonation was made for; nothing is handed anywhere.
			return nil
		}
		if err := a.endSession(ctx, s); err != nil {
			return fmt.Errorf("auth: hand off session: %w", err)
		}
		kept = &s
	}
	meta, err := json.Marshal(handoffSeed{
		SessionID: kept.ID, UserID: kept.UserID, CreatedAt: kept.CreatedAt, Pending: kept.SecondFactorPending, Transient: kept.Transient,
		Tasks: kept.Tasks, Data: kept.Data, ReauthenticatedAt: kept.ReauthenticatedAt, MaxExpiresAt: kept.MaxExpiresAt,
		IP: kept.IP, UserAgent: kept.UserAgent, Challenge: challenge,
	})
	if err != nil {
		return fmt.Errorf("auth: hand off session: %w", err)
	}
	code, err := a.IssueVerification(ctx, PurposeSessionHandoff, kept.UserID, a.handoff.ttl, string(meta))
	if err != nil {
		return err
	}
	c.Effects.rewrite(func(list []Effect) []Effect {
		out := list[:0]
		for i, e := range list {
			if e.Kind == EffectIssueSession {
				continue
			}
			if i == redirect {
				e.URL = withFragmentParam(e.URL, RedirectHandoffParam, code.Reveal())
			}
			out = append(out, e)
		}
		return out
	})
	return nil
}

// issuedSession reads back a session the call issued, pending or not, with
// the app data its plugin set since.
func (a *Auth) issuedSession(ctx context.Context, t Token) (Session, error) {
	if a.stateless != nil {
		s, _, err := a.stateless.openWith(t)
		return s, err
	}
	s, err := a.sessions.Find(ctx, HashToken(t), a.now())
	if err != nil {
		return Session{}, fmt.Errorf("auth: hand off session: %w", err)
	}
	return s, nil
}

// withFragmentParam adds key=value to target's fragment, after any fragment
// it has. The value is a base64url code, which needs no escaping.
func withFragmentParam(target, key, value string) string {
	u, err := url.Parse(target)
	if err != nil {
		return target
	}
	if u.Fragment == "" {
		u.Fragment = key + "=" + value
	} else {
		u.Fragment += "&" + key + "=" + value
	}
	u.RawFragment = ""
	return u.String()
}

// RedeemRequest is the input of redeem: the code from the fragment and, when
// the flow was bound, the verifier of its challenge.
//
//ds:def id=core-redeemrequest-4qk9wn3t owner=@khanakia stability=stable
type RedeemRequest struct {
	Code     WireToken `json:"code"`
	Verifier string    `json:"verifier,omitempty"`
}

// RateIdentifier counts redemptions per code, keyed by the code's hash so the
// rate store never holds the credential itself.
func (r RedeemRequest) RateIdentifier() string {
	return hex.EncodeToString(HashToken(r.Code.Token()))
}

// RedeemResult is the output of redeem: the user now signed in on this
// client, whether the second factor is still owed (the token then is a
// pending one, for the second-factor route), and the session tasks still to
// do. The token travels as the request asked (Set-Auth-Token, the pair under
// refresh delivery, or a cookie), never in this body.
//
//ds:def id=core-redeemresult-7wn2kq8m owner=@khanakia stability=stable
type RedeemResult struct {
	User                 UserView     `json:"user"`
	SecondFactorRequired bool         `json:"secondFactorRequired"`
	Tasks                SessionTasks `json:"tasks,omitempty"`
}

func newRedeemOp(a *Auth) *Op[RedeemRequest, RedeemResult] {
	return Define(OpInfo{ID: EndpointRedeem, Kind: Mutation, Require: Public, Path: redeemPath}, a.doRedeem)
}

// Redeem spends a redirect hand-off code through the same operation POST
// /redeem runs; the session is on the request's effects.
func (a *Auth) Redeem(ctx context.Context, in RedeemRequest) (RedeemResult, error) {
	return a.core.redeem.Call(ctx, in)
}

// doRedeem spends a code and starts its session again. A malformed verifier
// is refused before the code is touched; a wrong or missing one is found
// after the consume, and the transaction rolls back, so the code stays
// unspent for the page that holds the verifier. A code whose user was
// deleted, or whose sign-in predates a "sign out everywhere" since, answers
// like a spent one.
func (a *Auth) doRedeem(ctx context.Context, c *Call, in RedeemRequest) (RedeemResult, error) {
	if in.Verifier != "" && !validHandoffVerifier(in.Verifier) {
		return RedeemResult{}, ErrHandoffVerifierInvalid
	}
	v, err := a.ConsumeVerification(ctx, PurposeSessionHandoff, in.Code.Token())
	if err != nil {
		return RedeemResult{}, err
	}
	var seed handoffSeed
	if err := json.Unmarshal([]byte(v.Meta), &seed); err != nil || seed.UserID != v.Identifier {
		return RedeemResult{}, ErrTokenInvalid
	}
	bound := seed.Challenge != ""
	if bound != (in.Verifier != "") {
		return RedeemResult{}, ErrTokenInvalid
	}
	if bound && subtle.ConstantTimeCompare([]byte(HandoffChallengeOf(in.Verifier)), []byte(seed.Challenge)) != 1 {
		return RedeemResult{}, ErrTokenInvalid
	}
	u, err := a.User(ctx, seed.UserID)
	if errors.Is(err, ErrUserNotFound) {
		return RedeemResult{}, ErrTokenInvalid
	}
	if err != nil {
		return RedeemResult{}, err
	}
	if u.SessionsValidAfter != nil && seed.CreatedAt.Before(*u.SessionsValidAfter) {
		return RedeemResult{}, ErrTokenInvalid
	}
	old := seed.session()
	s, tok, err := a.createSessionFull(ctx, u.ID, c.Client, sessionSeed{
		pending: seed.Pending, transient: seed.Transient, data: seed.Data,
		promoted: true, continued: true, tasks: seed.Tasks,
		freshAt: old.FreshAt(), maxAt: seed.MaxExpiresAt,
	})
	if err != nil {
		return RedeemResult{}, err
	}
	if err := a.sessionReplaced(ctx, old, s); err != nil {
		return RedeemResult{}, err
	}
	c.Effects.IssueSessionOf(s, tok)
	return RedeemResult{User: ViewOf(u), SecondFactorRequired: s.SecondFactorPending, Tasks: s.Tasks}, nil
}
