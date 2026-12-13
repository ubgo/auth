package authbrick

import (
	"context"
	"errors"

	"github.com/ubgo/auth"
)

// Text keys the verification notice reads from Go (the rest come through
// ubauth.texts("verifyNotice") in the component).
const (
	textVerifySent     = "authbrick.verifyNotice.sent"
	textVerifyTryLater = "authbrick.verifyNotice.tryLater"
	textVerifyNone     = "authbrick.verifyNotice.none"
)

// fnEmailAddresses is the signed-in user's email addresses, for the
// templates that show whether each is verified: {ok, addresses: [{email,
// verified, primary}], unverified: [email, ...]}. Signed out, or without
// the email plugin, both lists are empty: it is read while a page renders,
// so it never refuses (a refusal would turn the page's own status into an
// error).
func (c *Client) fnEmailAddresses(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	addrs, unverified := []any{}, []any{}
	if c.em == nil {
		return ok(map[string]any{"addresses": addrs, "unverified": unverified}), nil
	}
	if _, err := c.a.Session(ctx); err != nil {
		return ok(map[string]any{"addresses": addrs, "unverified": unverified}), nil
	}
	list, err := c.em.List(ctx)
	if err != nil {
		c.a.Logger().Error("authbrick: email addresses", "error", err)
		return ok(map[string]any{"addresses": addrs, "unverified": unverified}), nil
	}
	for _, a := range list {
		addrs = append(addrs, map[string]any{"email": a.Email, "verified": a.Verified, "primary": a.Primary})
		if !a.Verified {
			unverified = append(unverified, a.Email)
		}
	}
	return ok(map[string]any{"addresses": addrs, "unverified": unverified}), nil
}

// fnEmailResendVerification mails a new verification link to each of the
// signed-in user's own unverified addresses, through the email plugin's
// Resend (email.resend: its rate limit, per address, applies).
//
// It takes no address on purpose: the addresses come from the session's
// own account, never from the form, so a forged field cannot make the app
// mail someone else, and the answer says nothing about any other address.
// Signed out it is refused (the core's sign-in error). A rate-limited
// resend is answered with a friendly "try again later" and the core's 429,
// which a form posted without JavaScript gets as its status with
// Retry-After.
func (c *Client) fnEmailResendVerification(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.em == nil {
		return c.missing(ctx), nil
	}
	if _, err := c.a.Session(ctx); err != nil {
		return c.fail(ctx, err), nil
	}
	list, err := c.em.List(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	sent := []any{}
	for _, a := range list {
		if a.Verified {
			continue
		}
		if err := c.em.Resend(ctx, a.Email); err != nil {
			r := c.fail(ctx, err)
			if errors.Is(err, auth.ErrRateLimited) {
				r["error"] = c.text(ctx, textVerifyTryLater)
			}
			return r, nil
		}
		sent = append(sent, a.Email)
	}
	notice := c.text(ctx, textVerifySent)
	if len(sent) == 0 {
		notice = c.text(ctx, textVerifyNone)
	}
	return ok(map[string]any{"sent": sent, "notice": notice}), nil
}
