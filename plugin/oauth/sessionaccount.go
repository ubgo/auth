package oauth

import (
	"context"
	"errors"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/sqlb"
)

// Which provider account a session signed in with. A user may link several
// accounts at one provider (a work and a personal one), and the token
// readers take the first linked one; a provider logout must instead name
// the account this browser signed in with, since that is the session the
// provider holds for it. So a sign-in through the plugin records the
// account on the session it starts, and logout reads it back.
//
// The record is a verification row (the core's single-use token store),
// keyed by the session id, so it needs no table, no schema change and works
// with every verification store. It is written only under StoreTokens (no
// stored ID token, no hint to choose), moves to the full session at a
// second-factor promotion or a completed session task (SessionReplaced),
// goes with the session at sign-out or revoke (SessionEnded), and expires
// with the session's hard stop. "Sign out everywhere" leaves the rows of
// the other sessions to expire: no live session can read them.

// PurposeSessionAccount is the verification purpose of the record. Its
// token is the session id, its Identifier the provider name, its Meta the
// account id.
//
//ds:def id=oauth-purposesessionaccount-7kw3nq9d owner=@khanakia stability=stable
const PurposeSessionAccount auth.Purpose = "oauth.session_account"

// recordSessionAccount notes that sess signed in through the account
// linked to (provider, subject), which the sign-in resolved to in the same
// transaction.
func (p *Plugin) recordSessionAccount(ctx context.Context, sess auth.Session, provider, subject string) error {
	if p.ring == nil || sess.ID == "" {
		return nil
	}
	acc, err := p.accountBySubject(ctx, provider, subject)
	switch {
	case errors.Is(err, sqlb.ErrNoRows):
		return nil
	case err != nil:
		return err
	case acc.UserID != sess.UserID:
		return nil
	}
	return p.recordAccount(ctx, sess, provider, acc.ID)
}

// recordAccount writes the record of sess: accountID at provider.
func (p *Plugin) recordAccount(ctx context.Context, sess auth.Session, provider, accountID string) error {
	ttl := p.sessionRecordTTL(sess)
	if ttl <= 0 {
		return nil
	}
	return p.core.IssueVerificationToken(ctx, PurposeSessionAccount, provider, auth.Token(sess.ID), ttl, accountID)
}

// sessionRecordTTL is how long a record of sess is kept: until the
// session's hard stop, when no refresh can keep it alive.
func (p *Plugin) sessionRecordTTL(sess auth.Session) time.Duration {
	end := sess.CreatedAt.Add(sess.Lifetime(p.core.Config().Session).Max)
	if end.Before(sess.ExpiresAt) {
		end = sess.ExpiresAt
	}
	return end.Sub(p.core.Now())
}

// takeSessionAccount reads and removes the record of session id: the
// provider and account it signed in with, ok false when it has none.
func (p *Plugin) takeSessionAccount(ctx context.Context, id string) (provider, accountID string, ok bool, err error) {
	if p.ring == nil || id == "" {
		return "", "", false, nil
	}
	v, err := p.core.ConsumeVerification(ctx, PurposeSessionAccount, auth.Token(id))
	switch {
	case errors.Is(err, auth.ErrTokenInvalid):
		return "", "", false, nil
	case err != nil:
		return "", "", false, err
	}
	return v.Identifier, v.Meta, true, nil
}

var _ auth.SessionLifecycle = (*Plugin)(nil)

// SessionEnded removes the record of a session that ended by id (sign-out,
// revoke), as auth.SessionLifecycle asks.
func (p *Plugin) SessionEnded(ctx context.Context, _, id string) error {
	_, _, _, err := p.takeSessionAccount(ctx, id)
	return err
}

// UserSessionsEnded keeps nothing to remove by user: the records of those
// sessions expire with them, and no live session reads them.
func (p *Plugin) UserSessionsEnded(context.Context, string, string) error { return nil }

// SessionReplaced moves the record of a pending session to the full one
// that replaces it (a second factor passed, a session task completed): the
// same sign-in, a new session id.
func (p *Plugin) SessionReplaced(ctx context.Context, old, new auth.Session) error {
	provider, accountID, ok, err := p.takeSessionAccount(ctx, old.ID)
	if err != nil || !ok {
		return err
	}
	return p.recordAccount(ctx, new, provider, accountID)
}

// logoutTokens are the stored tokens whose ID token a provider logout sends
// as id_token_hint: those of the account the call's session signed in with
// at provider. A session with no record for provider (it signed in another
// way, before this record existed, or the record expired) falls back to the
// first linked account, as loadTokens reads it; a session whose own account
// is gone gets ErrNoTokens, so no other account's ID token is sent.
func (p *Plugin) logoutTokens(ctx context.Context, c *auth.Call, provider string) (TokenSet, error) {
	var sessionID string
	if c.Session != nil {
		sessionID = c.Session.ID
	}
	recorded, accountID, ok, err := p.takeSessionAccount(ctx, sessionID)
	if err != nil {
		return TokenSet{}, err
	}
	if !ok || recorded != provider {
		accountID = ""
	}
	_, ts, err := p.loadAccountTokens(ctx, c.User.ID, provider, accountID)
	return ts, err
}
