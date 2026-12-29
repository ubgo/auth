package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Refresh tokens for bearer clients (WithRefreshTokens).
//
// A bearer client that asks for DeliveryRefresh (authhttp: Auth-Token-Mode:
// refresh) receives two tokens for one session instead of one:
//
//   - the refresh token is the session's own token, stored hashed on the
//     session row like any session token, with RefreshTokenPrefix in front.
//     It is accepted by the refresh and revoke routes only: presented as a
//     credential anywhere else it signs nobody in.
//   - the access token is what the client sends on every request. It is
//     sealed by the server (AccessTokenPrefix, AES-256-GCM under a key
//     derived from WithSecret) and carries the hash of the refresh token it
//     was minted with and its expiry, RefreshTokens.AccessTTL ahead. A
//     request with it opens the seal, refuses it once it expired, and then
//     looks the session up by that hash exactly as a session token is looked
//     up: the expiry, a sign-out, a revocation, a ban and "sign out
//     everywhere" all reach a live access token on its next request.
//
// The refresh route swaps a refresh token for a new pair and rotates the
// refresh token on the session row, as WithTokenRotation does: the token it
// replaced is accepted for RefreshTokens.Grace (another tab's refresh in
// flight answers ErrRefreshTokenSuperseded instead of a new pair), and
// presented after the grace it is taken as stolen: the session is revoked
// and a SecuritySessionTokenReuse event emitted. With
// RefreshTokens.RepeatInGrace the replaced token is answered with the current
// pair during the grace, so a client whose answer was lost is not left with a
// token that no longer works. An access token minted
// before a refresh keeps working through the grace and then stops, without
// revoking anything: it is merely out of date.

// Wire forms of the two tokens. Each starts with characters no session
// token, stateless token or base64url value starts with ('.' is outside the
// base64url alphabet), so a token is told apart by its prefix alone.
const (
	// RefreshTokenPrefix starts every refresh token.
	//
	//ds:def id=core-refreshtokenprefix-6qm3wk8t owner=@khanakia stability=stable
	RefreshTokenPrefix = "rt."
	// AccessTokenPrefix starts every access token.
	//
	//ds:def id=core-accesstokenprefix-2xn7kq4m owner=@khanakia stability=stable
	AccessTokenPrefix = "at."
)

// Bounds of RefreshTokens.AccessTTL.
const (
	// DefaultAccessTokenTTL is the life of an access token when
	// RefreshTokens.AccessTTL is 0: long enough that a page refreshes a few
	// times an hour, short enough that a token read out of a log, a proxy or
	// a browser extension is of little use.
	//
	//ds:def id=core-defaultaccesstokenttl-8wk2nq5r owner=@khanakia stability=stable
	DefaultAccessTokenTTL = 10 * time.Minute
	// MaxAccessTokenTTL is the longest AccessTTL New accepts: past an hour
	// the pair buys nothing over a plain bearer token.
	//
	//ds:def id=core-maxaccesstokenttl-4pr9xm3k owner=@khanakia stability=stable
	MaxAccessTokenTTL = time.Hour
)

// KeyLabelAccessTokens is the WithSecret label of the key that seals access
// tokens when RefreshTokens.Keys is empty.
const KeyLabelAccessTokens = "access-tokens"

// accessAAD binds a sealed access token to its purpose, so no other value
// sealed with the same key opens as one.
const accessAAD = "auth.access.v1"

// accessPlainSize is the sealed content of an access token: the SHA-256 of
// the refresh token, then the expiry in unix seconds.
const accessPlainSize = 32 + 8

// RefreshTokens configures WithRefreshTokens.
//
//ds:def id=core-refreshtokens-7tn3qk9w owner=@khanakia stability=stable
type RefreshTokens struct {
	// AccessTTL is how long an access token works; 0 means
	// DefaultAccessTokenTTL, and a negative value or one above
	// MaxAccessTokenTTL is refused by New.
	AccessTTL time.Duration
	// Grace is how long a refresh token the refresh route replaced is still
	// recognised as the one just replaced (answered with
	// ErrRefreshTokenSuperseded, not taken as stolen), and how long an
	// access token minted from it keeps working; 0 means
	// DefaultTokenRotationGrace, and a negative value or one above
	// MaxTokenRotationGrace is refused by New.
	Grace time.Duration
	// RepeatInGrace answers a refresh token replaced within Grace with the
	// session's current refresh token and a fresh access token instead of
	// ErrRefreshTokenSuperseded. It is for a browser client: a page that is
	// reloaded or closed while it refreshes never stores the answer, and the
	// next page holds only the replaced token, which without this ends in a
	// sign-out. Nothing is rotated again, so every repeat answers the same
	// refresh token.
	//
	// The cost: a copy of the replaced token is worth the live session until
	// the grace ends, where without this it is worth nothing. After the grace
	// it is still taken as stolen and ends the session, and so is a copy of
	// the current token once a later refresh replaced it. To answer a token
	// it only stores hashed, the server derives each refresh token from the
	// one before it with Keys (nextRefreshToken); false draws each at random.
	RepeatInGrace bool
	// Keys seal access tokens, the current key first (SealKeySize bytes
	// each); empty derives one from WithSecret under KeyLabelAccessTokens.
	// Replacing every key ends every access token at once (each client
	// refreshes on its next request); a refresh token is not sealed and is
	// unaffected, except that RepeatInGrace answers a token replaced under a
	// dropped key as if it were off.
	Keys [][]byte
}

// WithRefreshTokens lets a bearer client hold its session as a short-lived
// access token and a refresh token (see the comment at the top of
// refreshtoken.go): a client that asks for DeliveryRefresh gets the pair at
// every sign-in, and POST /token/refresh and POST /token/revoke serve it.
// A client that asks for cookies or plain bearer delivery sees no change, and
// a refresh token is never put in a cookie.
//
// It needs stored sessions with the SessionTokenRotator upgrade (the SQL and
// memory stores and contrib/redis have it), refusing stateless sessions,
// whose token is the session; and a key (WithSecret or Keys). Off by
// default: no route exists and DeliveryRefresh is plain bearer delivery.
//
//ds:def id=opt-withrefreshtokens-3vk8nq2x owner=@khanakia stability=stable
func WithRefreshTokens(r RefreshTokens) Option {
	return func(s *settings) { s.refreshTokens = &r }
}

// Errors of the refresh and revoke routes.
var (
	// ErrRefreshTokenSuperseded answers a refresh with the token a refresh
	// replaced moments ago (within RefreshTokens.Grace): two tabs refreshed
	// at once, and the other one holds the new pair. The client reads the
	// pair it keeps again; nothing was ended. RefreshTokens.RepeatInGrace
	// answers the current pair instead.
	ErrRefreshTokenSuperseded = NewError("auth.refresh_token_superseded", http.StatusConflict, "This refresh token was just replaced; use the newest one.")
	// ErrRefreshDeliveryRequired answers the refresh route called without
	// DeliveryRefresh (authhttp: Auth-Token-Mode: refresh): the new pair
	// could not reach the client as a pair, and a refresh token never goes
	// into a cookie.
	ErrRefreshDeliveryRequired = NewError("auth.refresh_delivery_required", http.StatusBadRequest, "Ask for the tokens with Auth-Token-Mode: refresh.")
)

// Operation ids of the refresh and revoke routes.
const (
	// EndpointTokenRefresh swaps a refresh token for a new pair.
	EndpointTokenRefresh EndpointID = "core.token-refresh"
	// EndpointTokenRevoke ends the session of a refresh token.
	EndpointTokenRevoke EndpointID = "core.token-revoke"
)

// Routes of the two operations.
const (
	refreshTokenPath = "/token/refresh"
	revokeTokenPath  = "/token/revoke"
)

// Default rate rules of the two routes, per IP and per refresh token.
const (
	// refreshIPLimit refreshes per IP per minute: one client refreshes a few
	// times an hour, and an office behind one address has many clients.
	//
	//ds:def id=core-refreshiplimit-9kq4wn2t owner=@khanakia stability=stable
	refreshIPLimit = 60
	// refreshTokenLimit refreshes per refresh token per minute: the right
	// client needs one.
	//
	//ds:def id=core-refreshtokenlimit-5mx8qk3w owner=@khanakia stability=stable
	refreshTokenLimit = 5
	refreshWindow     = time.Minute
)

// refreshTokens is the resolved WithRefreshTokens setting.
type refreshTokens struct {
	ttl   time.Duration
	grace time.Duration
	ring  *KeyRing
	store SessionTokenRotator
	// repeatKeys are the keys refresh tokens are derived with, the current
	// one first; empty when RepeatInGrace is off.
	repeatKeys [][]byte
}

// wireRefreshTokens resolves WithRefreshTokens once the session store is
// settled.
func (a *Auth) wireRefreshTokens(r *RefreshTokens) error {
	if r == nil {
		return nil
	}
	switch {
	case r.AccessTTL < 0 || r.AccessTTL > MaxAccessTokenTTL:
		return fmt.Errorf("%w: WithRefreshTokens AccessTTL %v is outside 0..%v", ErrBadOperation, r.AccessTTL, MaxAccessTokenTTL)
	case r.Grace < 0 || r.Grace > MaxTokenRotationGrace:
		return fmt.Errorf("%w: WithRefreshTokens Grace %v is outside 0..%v", ErrBadOperation, r.Grace, MaxTokenRotationGrace)
	case a.stateless != nil:
		return fmt.Errorf("%w: WithRefreshTokens needs stored sessions; a stateless token is the session", ErrBadOperation)
	}
	store, ok := a.sessions.(SessionTokenRotator)
	if !ok {
		return fmt.Errorf("%w: WithRefreshTokens needs a session store with SessionTokenRotator; %T has none", ErrBadOperation, a.sessions)
	}
	keys, err := a.cfg.derivedOrGiven("WithRefreshTokens", KeyLabelAccessTokens, r.Keys)
	if err != nil {
		return err
	}
	ring, err := ringOf("WithRefreshTokens", keys)
	if err != nil {
		return err
	}
	rt := &refreshTokens{ttl: r.AccessTTL, grace: r.Grace, ring: ring, store: store}
	if r.RepeatInGrace {
		rt.repeatKeys = keys
	}
	if rt.ttl == 0 {
		rt.ttl = DefaultAccessTokenTTL
	}
	if rt.grace == 0 {
		rt.grace = DefaultTokenRotationGrace
	}
	a.refresh = rt
	return nil
}

// RefreshTokensEnabled reports whether WithRefreshTokens is on, for a
// transport or a plugin that documents or checks it.
func (a *Auth) RefreshTokensEnabled() bool { return a.refresh != nil }

// issuesRefreshToken reports whether the session createSessionFull is making
// gets a refresh token: WithRefreshTokens is on, the request asked for
// DeliveryRefresh, and the session is a full one of the user's own (a
// pending session lives minutes and is spent by the second factor; an
// impersonation is short by design).
func (a *Auth) issuesRefreshToken(ctx context.Context, seed sessionSeed) bool {
	if a.refresh == nil || seed.pending || seed.impersonator != nil {
		return false
	}
	st := stateFrom(ctx)
	return st != nil && st.req.Delivery == DeliveryRefresh
}

// refreshTokenOf is t in the refresh token's wire form.
func refreshTokenOf(t Token) Token { return Token(RefreshTokenPrefix + t.Reveal()) }

// refreshChainLabel separates the key's use here from the sealing of access
// tokens with the same key.
const refreshChainLabel = "auth.refresh.next.v1"

// nextRefreshToken is the refresh token that replaces t on session id:
// HMAC-SHA256 under key, 32 bytes like a random token. Whoever holds t can
// compute it only with the server's key, and the server can compute it again
// from t alone, which is what lets it repeat an answer it stores hashed.
func nextRefreshToken(key []byte, id string, t Token) Token {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(refreshChainLabel + "\x00" + id + "\x00" + t.Reveal()))
	return refreshTokenOf(Token(base64.RawURLEncoding.EncodeToString(m.Sum(nil))))
}

// next returns the refresh token that replaces t on session id: derived with
// the current key when answers can be repeated, random otherwise.
func (r *refreshTokens) next(id string, t Token) Token {
	if len(r.repeatKeys) == 0 {
		return refreshTokenOf(NewToken())
	}
	return nextRefreshToken(r.repeatKeys[0], id, t)
}

// IsRefreshToken reports whether t has the refresh token's form; it says
// nothing about whether one is valid.
func IsRefreshToken(t Token) bool { return strings.HasPrefix(t.Reveal(), RefreshTokenPrefix) }

// IsAccessToken reports whether t has the access token's form; it says
// nothing about whether one is valid.
func IsAccessToken(t Token) bool { return strings.HasPrefix(t.Reveal(), AccessTokenPrefix) }

// mint seals an access token for the refresh token whose hash is hash,
// expiring ttl from now.
func (r *refreshTokens) mint(hash []byte, now time.Time) (Token, time.Time) {
	exp := now.Add(r.ttl).Truncate(time.Second)
	plain := make([]byte, accessPlainSize)
	copy(plain, hash)
	binary.BigEndian.PutUint64(plain[32:], uint64(exp.Unix()))
	return Token(AccessTokenPrefix + base64.RawURLEncoding.EncodeToString(r.ring.sealRaw(plain, accessAAD))), exp
}

// open returns the refresh token hash an access token carries, or false
// when it does not open or has expired at now. Every refusal looks alike.
func (r *refreshTokens) open(t Token, now time.Time) ([]byte, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(t.Reveal(), AccessTokenPrefix))
	if err != nil {
		return nil, false
	}
	plain, err := r.ring.openRaw(raw, accessAAD)
	if err != nil || len(plain) != accessPlainSize {
		return nil, false
	}
	exp := time.Unix(int64(binary.BigEndian.Uint64(plain[32:])), 0)
	if !now.Before(exp) {
		return nil, false
	}
	return plain[:32], true
}

// withAccessTokens gives every EffectIssueSession whose token is a refresh
// token the access token that goes with it, as the call's effects reach the
// request.
func (a *Auth) withAccessTokens(e *Effects) {
	if a.refresh == nil {
		return
	}
	now := a.now()
	e.rewrite(func(list []Effect) []Effect {
		for i, ef := range list {
			if ef.Kind == EffectIssueSession && IsRefreshToken(ef.Token) {
				list[i].AccessToken, list[i].AccessExpiresAt = a.refresh.mint(HashToken(ef.Token), now)
			}
		}
		return list
	})
}

// RefreshTokenRequest is the input of the refresh and revoke routes.
//
//ds:def id=core-refreshtokenrequest-6wq2nk8x owner=@khanakia stability=stable
type RefreshTokenRequest struct {
	RefreshToken WireToken `json:"refreshToken"`
}

// RateIdentifier counts refreshes per token, keyed by the token's hash so the
// rate store never holds the credential itself.
func (r RefreshTokenRequest) RateIdentifier() string {
	return hex.EncodeToString(HashToken(r.RefreshToken.Token()))
}

// RefreshTokenResult is the output of the refresh route: the user and when
// the session (and with it the refresh token) expires. The new pair travels
// in the response headers (authhttp: Set-Auth-Token and
// Set-Auth-Refresh-Token), never in this body.
//
//ds:def id=core-refreshtokenresult-3kx9wm4q owner=@khanakia stability=stable
type RefreshTokenResult struct {
	User      UserView  `json:"user"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// refreshOps are the two operations of WithRefreshTokens.
type refreshOps struct {
	refresh *Op[RefreshTokenRequest, RefreshTokenResult]
	revoke  *Op[RefreshTokenRequest, Done]
}

func newRefreshOps(a *Auth) refreshOps {
	return refreshOps{
		refresh: Define(OpInfo{ID: EndpointTokenRefresh, Kind: Mutation, Require: Public, Path: refreshTokenPath}, a.doRefreshToken),
		revoke:  Define(OpInfo{ID: EndpointTokenRevoke, Kind: Mutation, Require: Public, Path: revokeTokenPath}, a.doRevokeToken),
	}
}

// refreshRateRules bound the two routes per IP and the refresh per token.
func refreshRateRules() []RateRule {
	return []RateRule{
		{Match: EndpointTokenRefresh, Key: ByIP, Limit: refreshIPLimit, Window: refreshWindow},
		{Match: EndpointTokenRefresh, Key: ByIdentifier, Limit: refreshTokenLimit, Window: refreshWindow},
		{Match: EndpointTokenRevoke, Key: ByIP, Limit: refreshIPLimit, Window: refreshWindow},
	}
}

// RefreshToken swaps a refresh token for a new pair through the same
// operation POST /token/refresh runs. The request in ctx must ask for
// DeliveryRefresh; the new pair is on the request's effects.
func (a *Auth) RefreshToken(ctx context.Context, t Token) (RefreshTokenResult, error) {
	return a.core.refreshTokens.refresh.Call(ctx, RefreshTokenRequest{RefreshToken: t.Wire()})
}

// RevokeRefreshToken ends the session of a refresh token through the same
// operation POST /token/revoke runs.
func (a *Auth) RevokeRefreshToken(ctx context.Context, t Token) error {
	_, err := a.core.refreshTokens.revoke.Call(ctx, RefreshTokenRequest{RefreshToken: t.Wire()})
	return err
}

// doRefreshToken finds the session of a refresh token, slides its expiry and
// moves it to a new refresh token, whose access token the pipeline mints. A
// token the last refresh replaced answers ErrRefreshTokenSuperseded within
// the grace (or the current pair, RefreshTokens.RepeatInGrace) and, after it,
// revokes the session (lookupRotatedHash). Two refreshes of one token at
// once: the conditional rotation lets one win, the other is answered as the
// holder of a replaced token.
func (a *Auth) doRefreshToken(ctx context.Context, c *Call, in RefreshTokenRequest) (RefreshTokenResult, error) {
	st := stateFrom(ctx)
	if st == nil || st.req.Delivery != DeliveryRefresh {
		return RefreshTokenResult{}, ErrRefreshDeliveryRequired
	}
	s, u, err := a.refreshSession(ctx, in.RefreshToken.Token(), false)
	if errors.Is(err, ErrRefreshTokenSuperseded) {
		return a.repeatRefresh(ctx, c, s.ID, in.RefreshToken.Token())
	}
	if err != nil {
		return RefreshTokenResult{}, err
	}
	now := a.now()
	exp := s.expiryAt(a.cfg.Session, now)
	next := a.refresh.next(s.ID, in.RefreshToken.Token())
	moved, err := a.refresh.store.RotateToken(ctx, s.ID, HashToken(in.RefreshToken.Token()), HashToken(next), now.Add(a.refresh.grace), exp, now)
	if err != nil {
		return RefreshTokenResult{}, fmt.Errorf("auth: rotate refresh token: %w", err)
	}
	if !moved {
		return a.repeatRefresh(ctx, c, s.ID, in.RefreshToken.Token())
	}
	s.ExpiresAt, s.LastSeenAt = exp, now
	c.Effects.ReplaceSessionOf(s, next)
	return RefreshTokenResult{User: ViewOf(u), ExpiresAt: exp}, nil
}

// repeatRefresh answers replaced, the refresh token the last refresh of
// session id replaced within the grace, with the pair that refresh gave: the
// same refresh token, which must still be the session's current one, and a
// fresh access token. ErrRefreshTokenSuperseded when it cannot: RepeatInGrace
// is off, or was when the token was replaced, or its key is gone, or a
// refresh running at the same time is not visible to this transaction yet.
func (a *Auth) repeatRefresh(ctx context.Context, c *Call, id string, replaced Token) (RefreshTokenResult, error) {
	for _, key := range a.refresh.repeatKeys {
		current := nextRefreshToken(key, id, replaced)
		s, u, err := a.refreshSession(ctx, current, false)
		switch {
		case errors.Is(err, ErrSignedOut), errors.Is(err, ErrRefreshTokenSuperseded):
			continue
		case err != nil:
			return RefreshTokenResult{}, err
		}
		c.Effects.ReplaceSessionOf(s, current)
		return RefreshTokenResult{User: ViewOf(u), ExpiresAt: s.ExpiresAt}, nil
	}
	return RefreshTokenResult{}, ErrRefreshTokenSuperseded
}

// doRevokeToken ends the session of a refresh token, as a sign-out does, and
// answers success whatever the token was (RFC 7009 §2.2): a client that
// signs out learns nothing about a token it no longer holds.
func (a *Auth) doRevokeToken(ctx context.Context, c *Call, in RefreshTokenRequest) (Done, error) {
	s, _, err := a.refreshSession(ctx, in.RefreshToken.Token(), false)
	switch {
	case errors.Is(err, ErrSignedOut):
	case errors.Is(err, ErrRefreshTokenSuperseded):
		// The token was just replaced: it still names the session, and the
		// client that holds it means to end it.
		if err := a.EndSession(ctx, s.UserID, s.ID, SessionEndSignOut); err != nil {
			return Done{}, err
		}
	case err != nil:
		return Done{}, err
	default:
		if err := a.EndSession(ctx, s.UserID, s.ID, SessionEndSignOut); err != nil {
			return Done{}, err
		}
	}
	c.Effects.ClearSession()
	return Done{OK: true}, nil
}

// hookSourceCore names the core's own operation hooks in traces.
const hookSourceCore = "core"

// refreshHooks are the core's hooks on the two routes: the reuse check runs
// as a precheck, outside the operation's transaction, so the revocation of a
// session whose replaced refresh token came back commits although the call
// then fails.
func (a *Auth) refreshHooks() []OperationHook {
	if a.refresh == nil {
		return nil
	}
	return []OperationHook{{Match: []EndpointID{EndpointTokenRefresh, EndpointTokenRevoke}, Precheck: a.precheckRefreshToken}}
}

// precheckRefreshToken looks the refresh token up with revocation on reuse.
// The refresh route answers what it found wrong, except a token replaced
// within the grace, which the operation answers (repeatRefresh); the revoke
// route answers success whatever the token was, so only a failure of the
// lookup itself stops it.
func (a *Auth) precheckRefreshToken(ctx context.Context, c *Call) error {
	in, ok := c.Input.(RefreshTokenRequest)
	if !ok {
		return nil
	}
	_, _, err := a.refreshSession(ctx, in.RefreshToken.Token(), true)
	if errors.Is(err, ErrRefreshTokenSuperseded) || (c.Op.ID == EndpointTokenRevoke && errors.Is(err, ErrSignedOut)) {
		return nil
	}
	return err
}

// refreshSession finds the live, full session of a refresh token and its
// user. A token in the refresh token's form is required: a session token of
// another kind is refused like an unknown one. A token the last refresh
// replaced answers ErrRefreshTokenSuperseded with its session within the
// grace; after it, revoke ends the session (the precheck, outside any
// transaction) and both answer ErrSignedOut.
func (a *Auth) refreshSession(ctx context.Context, t Token, revoke bool) (Session, User, error) {
	if !IsRefreshToken(t) {
		return Session{}, User{}, ErrSignedOut
	}
	now := a.now()
	hash := HashToken(t)
	var s Session
	var u User
	var err error
	if a.finder != nil {
		s, u, err = a.finder.FindWithUser(ctx, hash, now, a.sessionPredicates())
	} else {
		s, err = a.sessions.Find(ctx, hash, now)
		if err == nil {
			u, err = a.checkedUser(ctx, s.UserID)
		}
	}
	superseded := false
	if errors.Is(err, ErrSessionNotFound) {
		s, u, err = a.lookupRotatedHash(ctx, a.refresh.store, hash, now, revoke)
		superseded = err == nil
	}
	switch {
	case errors.Is(err, ErrSessionNotFound):
		return Session{}, User{}, ErrSignedOut
	case err != nil:
		return Session{}, User{}, fmt.Errorf("auth: look up refresh token: %w", err)
	}
	if s.SecondFactorPending || (u.SessionsValidAfter != nil && s.CreatedAt.Before(*u.SessionsValidAfter)) {
		return Session{}, User{}, ErrSignedOut
	}
	if superseded {
		return s, u, ErrRefreshTokenSuperseded
	}
	return s, u, nil
}
