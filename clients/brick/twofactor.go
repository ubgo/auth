package authbrick

import (
	"context"
	"slices"

	kitauth "github.com/ubgo/brick/kit/auth"

	"github.com/ubgo/auth/plugin/twofactor"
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

// fnSecurityKeys is the signed-in user's security keys (second factors):
// {ok, enabled, keys: [{id, name, createdSeconds, lastUsedSeconds}]}.
// enabled says whether two-step sign-in is on, which is when adding or
// removing a key needs a current code.
func (c *Client) fnSecurityKeys(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.tf == nil {
		return c.missing(ctx), nil
	}
	st, err := c.tf.Status(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	now := c.a.Now()
	keys := []any{}
	for _, f := range st.Factors {
		if f.Method != twofactor.MethodSecurityKey {
			continue
		}
		row := map[string]any{"id": f.ID, "name": f.Name, "createdSeconds": int64(f.CreatedAt.Sub(now).Seconds()), "lastUsedSeconds": nil}
		if f.LastUsedAt != nil {
			row["lastUsedSeconds"] = int64(f.LastUsedAt.Sub(now).Seconds())
		}
		keys = append(keys, row)
	}
	return ok(map[string]any{"enabled": st.Enabled, "keys": keys, "available": slices.Contains(st.Methods, twofactor.MethodSecurityKey)}), nil
}

func (c *Client) fnSecurityKeyBegin(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.tf == nil {
		return c.missing(ctx), nil
	}
	res, err := c.tf.SecurityKeyRegisterBegin(ctx, twofactor.SecurityKeyRegisterBeginRequest{})
	if err != nil {
		return c.fail(ctx, err), nil
	}
	return ceremony(res.Ceremony, res.Options), nil
}

// fnSecurityKeyFinish adds the key. With two-step sign-in already on, code
// (a current authenticator or recovery code) proves the user; the first
// key turns two-step sign-in on, and its recovery codes are shown once.
func (c *Client) fnSecurityKeyFinish(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.tf == nil {
		return c.missing(ctx), nil
	}
	cred, valid := credentialOf(args, kw)
	if !valid {
		return c.fail(ctx, twofactor.ErrSecurityKeyInvalid), nil
	}
	in := twofactor.SecurityKeyRegisterFinishRequest{Ceremony: str(nil, kw, "ceremony"), Credential: cred, Name: str(nil, kw, "name")}
	if code := str(nil, kw, "code"); code != "" {
		in.Proof = &twofactor.FactorProof{Code: code}
	}
	res, err := c.tf.SecurityKeyRegisterFinish(ctx, in)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	if len(res.RecoveryCodes) > 0 {
		scratchOf(ctx).set(scratchRecovery, stringsAny(res.RecoveryCodes))
	}
	return ok(map[string]any{"id": res.Key.ID}), nil
}

// fnSecurityKeyRemove removes a key; code is a current code of any of the
// user's factors.
func (c *Client) fnSecurityKeyRemove(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.tf == nil {
		return c.missing(ctx), nil
	}
	if _, err := c.tf.RemoveFactor(ctx, twofactor.RemoveFactorRequest{Method: twofactor.MethodSecurityKey, ID: str(args, kw, "id"), Proof: twofactor.FactorProof{Code: str(nil, kw, "code")}}); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(nil), nil
}
