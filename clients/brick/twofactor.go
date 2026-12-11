package authbrick

import (
	"context"

	kitauth "github.com/ubgo/brick/kit/auth"
)

// Scratch keys of what a two-factor action shows once.
const (
	scratchEnroll   = "twofactor.enroll"
	scratchRecovery = "twofactor.recovery"
)

// fnTwoFactorVerify passes the second step of a sign-in: an authenticator
// code or a recovery code.
func (c *Client) fnTwoFactorVerify(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.tf == nil {
		return c.missing(ctx), nil
	}
	if err := c.tf.Verify(ctx, str(args, kw, "code")); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(map[string]any{"next": c.opts.AfterSignIn}), redirect(ctx, c.opts.AfterSignIn)
}

// fnTwoFactorStatus is {ok, enabled, method}.
func (c *Client) fnTwoFactorStatus(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.tf == nil {
		return c.missing(ctx), nil
	}
	st, err := c.tf.Status(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(map[string]any{"enabled": st.Enabled, "method": string(st.Method)}), nil
}

// fnTwoFactorEnroll starts setup. The secret and the address the QR code
// draws are kept for this request only (the re-render shows them once),
// never in component state.
func (c *Client) fnTwoFactorEnroll(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.tf == nil {
		return c.missing(ctx), nil
	}
	res, err := c.tf.Enroll(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	pending := map[string]any{"secret": res.Secret, "url": res.URL, "method": string(res.Method)}
	if res.URL != "" {
		// The QR symbol is drawn on the server by the kit's encoder, so the
		// secret never reaches a script running in the browser.
		if q, err := kitauth.EncodeQR(res.URL, "M"); err == nil {
			const margin = 4
			pending["qr"] = map[string]any{"path": q.SVGPath(margin), "box": q.Size + 2*margin, "size": q.Size, "version": q.Version, "ecc": q.ECC, "mask": q.Mask}
		}
	}
	scratchOf(ctx).set(scratchEnroll, pending)
	if res.Enabled && len(res.RecoveryCodes) > 0 {
		scratchOf(ctx).set(scratchRecovery, stringsAny(res.RecoveryCodes))
	}
	return ok(map[string]any{"enabled": res.Enabled}), nil
}

// fnTwoFactorPending is what the enroll call of this request left to show:
// {secret, url, method}, or None on any other request.
func (c *Client) fnTwoFactorPending(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	return scratchOf(ctx).get(scratchEnroll), nil
}

// fnTwoFactorConfirm turns the factor on with the first code; the recovery
// codes it returns are shown once.
func (c *Client) fnTwoFactorConfirm(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.tf == nil {
		return c.missing(ctx), nil
	}
	codes, err := c.tf.Confirm(ctx, str(args, kw, "code"))
	if err != nil {
		return c.fail(ctx, err), nil
	}
	scratchOf(ctx).set(scratchRecovery, stringsAny(codes.Codes))
	return ok(nil), nil
}

// fnTwoFactorDisable turns the factor off; it needs a current code.
func (c *Client) fnTwoFactorDisable(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.tf == nil {
		return c.missing(ctx), nil
	}
	if err := c.tf.Disable(ctx, str(args, kw, "code")); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(nil), nil
}

// fnTwoFactorRegenerate replaces the recovery codes; it needs a current
// code, and the new codes are shown once.
func (c *Client) fnTwoFactorRegenerate(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.tf == nil {
		return c.missing(ctx), nil
	}
	codes, err := c.tf.RegenerateRecoveryCodes(ctx, str(args, kw, "code"))
	if err != nil {
		return c.fail(ctx, err), nil
	}
	scratchOf(ctx).set(scratchRecovery, stringsAny(codes.Codes))
	return ok(nil), nil
}

// fnRecoveryCodes is the recovery codes this request produced, or None.
func (c *Client) fnRecoveryCodes(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	return scratchOf(ctx).get(scratchRecovery), nil
}

func stringsAny(xs []string) []any {
	out := make([]any, len(xs))
	for i, x := range xs {
		out[i] = x
	}
	return out
}
