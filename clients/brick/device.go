package authbrick

import (
	"context"
	"strings"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/deviceauth"
)

// qUserCode is the query parameter the device's verification_uri_complete
// carries the user code in (RFC 8628).
const qUserCode = "user_code"

// scratchDevice is the decision just made (approved or denied), shown in
// the same response.
const scratchDevice = "device.decided"

// fnDevice is what DeviceVerify shows for the code in the query: {code,
// signedIn, state: "" (no code yet) | "pending" | "approved" | "denied" |
// "decided" (this response's decision), client, scope, error}. Looking a
// code up as a signed-in person claims it for them (the plugin's rule);
// the request is shown, with approve and deny, only to the person who
// holds the claim. A code someone else claimed reads as not valid, and a
// signed-out visitor gets the code form and a sign-in link.
func (c *Client) fnDevice(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.dv == nil {
		return c.missing(ctx), nil
	}
	out := map[string]any{"ok": true, "code": "", "state": "", "signedIn": false}
	if d, isString := scratchOf(ctx).get(scratchDevice).(string); isString {
		out["state"], out["decision"] = "decided", d
		return out, nil
	}
	code := strings.TrimSpace(query(ctx).Get(qUserCode))
	out["code"] = code
	out["signedIn"] = c.me(ctx) != ""
	if code == "" {
		return out, nil
	}
	res, err := c.dv.Verify(ctx, code)
	if err != nil {
		f := c.fail(ctx, err)
		f["code"], f["state"], f["signedIn"] = code, "", out["signedIn"]
		return f, nil
	}
	switch {
	case res.Owned:
		out["code"], out["state"], out["client"], out["scope"] = res.UserCode, string(res.Status), res.ClientID, strings.Fields(res.Scope)
	case out["signedIn"] == true:
		// Claimed by another account, or already answered for one: the
		// answer approve and deny give too, so the page tells a guesser
		// nothing more than they would.
		f := c.fail(ctx, deviceauth.ErrInvalidUserCode)
		f["code"], f["state"], f["signedIn"] = code, "", true
		return f, nil
	}
	return out, nil
}

// fnDeviceDecide approves or denies the code for the signed-in person.
func (c *Client) fnDeviceDecide(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.dv == nil {
		return c.missing(ctx), nil
	}
	code := strings.TrimSpace(str(args, kw, "code"))
	var err error
	switch str(nil, kw, "decision") {
	case string(deviceauth.StatusApproved):
		err = c.dv.Approve(ctx, code)
	case string(deviceauth.StatusDenied):
		err = c.dv.Deny(ctx, code)
	default:
		err = auth.ErrBadRequest
	}
	if err != nil {
		return c.fail(ctx, err), nil
	}
	scratchOf(ctx).set(scratchDevice, str(nil, kw, "decision"))
	return ok(nil), nil
}
