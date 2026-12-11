package authbrick

import (
	"context"
	"strings"

	"github.com/ubgo/auth/plugin/username"
)

// The phone, username and terms functions. Codes are plain form fields,
// passed to the plugin and dropped; a phone number may sit in component
// state between the two steps of a sign-in (it is what the person typed,
// not a secret), a code never does.

// fnPhoneSendCode texts a sign-in code to number. The plugin answers the
// same whether the number has an account or not.
func (c *Client) fnPhoneSendCode(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.ph == nil || !c.ph.SignsIn() {
		return c.missing(ctx), nil
	}
	number := strings.TrimSpace(str(args, kw, "phone"))
	c.passCaptcha(ctx, kw)
	if err := c.ph.SendCode(ctx, number); err != nil {
		return c.fail(ctx, err), nil
	}
	scratchOf(ctx).set(scratchPhoneSent, number)
	return ok(nil), nil
}

// scratchPhoneSent is the number a sign-in code was just texted to, so the
// same response shows the code step (with no JavaScript too: Page renders a
// response that holds a value instead of redirecting it away).
const scratchPhoneSent = "phone.sent"

// fnPhoneSent is the number of this response's code step, or "".
func (c *Client) fnPhoneSent(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if s, isString := scratchOf(ctx).get(scratchPhoneSent).(string); isString {
		return s, nil
	}
	return "", nil
}

// fnPhoneSignIn checks a texted code and signs in (creating the account
// when the number has no owner, the plugin's rule), then goes on like a
// password sign-in.
func (c *Client) fnPhoneSignIn(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.ph == nil || !c.ph.SignsIn() {
		return c.missing(ctx), nil
	}
	number := strings.TrimSpace(str(args, kw, "phone"))
	res, err := c.ph.SignIn(ctx, number, strings.TrimSpace(str(nil, kw, "code")))
	if err != nil {
		if number != "" {
			// The code step again, for another try.
			scratchOf(ctx).set(scratchPhoneSent, number)
		}
		return c.fail(ctx, err), nil
	}
	to := c.next(ctx, res.Token, res.SecondFactorRequired)
	return ok(map[string]any{"next": to}), redirect(ctx, to)
}

// fnPhoneSignsIn reports whether the phone plugin signs in with a texted
// code (phone.SignInWithCode and Login), so PhoneSignIn shows.
func (c *Client) fnPhoneSignsIn(context.Context, []any, map[string]any) (any, error) {
	return c.ph != nil && c.ph.SignsIn(), nil
}

// fnPhoneNumbers lists the signed-in user's numbers: [{phone, verified,
// primary}].
func (c *Client) fnPhoneNumbers(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.ph == nil {
		return c.missing(ctx), nil
	}
	list, err := c.ph.List(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	rows := make([]any, 0, len(list))
	for _, n := range list {
		rows = append(rows, map[string]any{"phone": n.Phone, "verified": n.Verified, "primary": n.Primary})
	}
	return ok(map[string]any{"numbers": rows}), nil
}

// phoneCall runs one of the plugin's number calls on the signed-in user.
func (c *Client) phoneCall(ctx context.Context, call func() error) (any, error) {
	if c.ph == nil {
		return c.missing(ctx), nil
	}
	if err := call(); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(nil), nil
}

func (c *Client) fnPhoneAdd(ctx context.Context, args []any, kw map[string]any) (any, error) {
	return c.phoneCall(ctx, func() error { return c.ph.Add(ctx, strings.TrimSpace(str(args, kw, "phone"))) })
}

func (c *Client) fnPhoneVerify(ctx context.Context, args []any, kw map[string]any) (any, error) {
	return c.phoneCall(ctx, func() error {
		return c.ph.Verify(ctx, strings.TrimSpace(str(args, kw, "phone")), strings.TrimSpace(str(nil, kw, "code")))
	})
}

func (c *Client) fnPhoneResend(ctx context.Context, args []any, kw map[string]any) (any, error) {
	return c.phoneCall(ctx, func() error { return c.ph.Resend(ctx, str(args, kw, "phone")) })
}

func (c *Client) fnPhoneRemove(ctx context.Context, args []any, kw map[string]any) (any, error) {
	return c.phoneCall(ctx, func() error { return c.ph.Remove(ctx, str(args, kw, "phone")) })
}

func (c *Client) fnPhonePrimary(ctx context.Context, args []any, kw map[string]any) (any, error) {
	return c.phoneCall(ctx, func() error { return c.ph.MakePrimary(ctx, str(args, kw, "phone")) })
}

// fnUsername is the signed-in user's username (its display form), or "".
func (c *Client) fnUsername(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.un == nil {
		return c.missing(ctx), nil
	}
	res, err := c.a.Session(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	ids, err := c.a.Identities(ctx, res.User.ID)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	for _, id := range ids {
		if id.Kind == username.KindUsername {
			return ok(map[string]any{"username": id.Value}), nil
		}
	}
	return ok(map[string]any{"username": ""}), nil
}

// fnUsernameAvailable reports whether handle can be claimed now:
// {available}. Handles are public, so the answer leaks nothing.
func (c *Client) fnUsernameAvailable(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.un == nil {
		return c.missing(ctx), nil
	}
	yes, err := c.un.Available(ctx, strings.TrimSpace(str(args, kw, "username")))
	if err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(map[string]any{"available": yes}), nil
}

// fnUsernameSet claims handle for the signed-in user, replacing the old one.
func (c *Client) fnUsernameSet(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.un == nil {
		return c.missing(ctx), nil
	}
	res, err := c.un.Set(ctx, strings.TrimSpace(str(args, kw, "username")))
	if err != nil {
		return c.fail(ctx, err), nil
	}
	// The response shows the saved line, with no JavaScript too.
	scratchOf(ctx).set("username.saved", res.Username)
	return ok(map[string]any{"username": res.Username}), nil
}

// fnTermsPending reports whether the signed-in user still has to accept
// the current terms: {pending, version}. Signed out: not pending.
func (c *Client) fnTermsPending(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.tm == nil {
		return map[string]any{"pending": false, "version": ""}, nil
	}
	res, err := c.a.Session(ctx)
	if err != nil {
		return map[string]any{"pending": false, "version": c.tm.Version()}, nil
	}
	accepted, err := c.tm.Accepted(ctx, res.User.ID)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	return map[string]any{"pending": !accepted, "version": c.tm.Version()}, nil
}

// fnTermsAccept records the signed-in user's acceptance of version, which
// must be the current one (the page they read); a stale page is refused.
// It goes on to AfterSignIn.
func (c *Client) fnTermsAccept(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.tm == nil {
		return c.missing(ctx), nil
	}
	if err := c.tm.Accept(ctx, str(args, kw, "version")); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(map[string]any{"next": c.opts.AfterSignIn}), redirect(ctx, c.opts.AfterSignIn)
}
