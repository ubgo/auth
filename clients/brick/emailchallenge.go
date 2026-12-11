package authbrick

import (
	"context"
	"strings"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/emailchallenge"
)

// scratchChallenge is the challenge this response started or is waiting
// on ({match, identifier}), so the same response shows the "check your
// mail" step, with no JavaScript too.
const scratchChallenge = "emailchallenge.started"

// fnChallengeStart starts a challenge for the identifier: the mail carries
// an approval link and a code, and the poll token stays in this browser's
// cookie, so only this browser can be signed in by it.
func (c *Client) fnChallengeStart(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.ec == nil {
		return c.missing(ctx), nil
	}
	identifier := strings.TrimSpace(str(args, kw, "identifier"))
	c.passCaptcha(ctx, kw)
	res, err := c.ec.Start(ctx, identifier, strings.TrimSpace(str(nil, kw, "name")))
	if err != nil {
		return c.fail(ctx, err), nil
	}
	scratchOf(ctx).set(scratchChallenge, map[string]any{"identifier": identifier, "match": res.Match})
	return ok(nil), nil
}

// fnChallengeStarted is the challenge step to show, or {} for the form.
func (c *Client) fnChallengeStarted(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if v, isMap := scratchOf(ctx).get(scratchChallenge).(map[string]any); isMap {
		return v, nil
	}
	return map[string]any{}, nil
}

// fnChallengeFinish signs this browser in once the challenge completes:
// with the code from the mail (otp), or, without one, by polling for the
// approval made from the link. A challenge still waiting keeps the step
// on screen with a notice.
func (c *Client) fnChallengeFinish(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.ec == nil {
		return c.missing(ctx), nil
	}
	keep := map[string]any{"identifier": str(nil, kw, "identifier"), "match": str(nil, kw, "match")}
	var (
		res emailchallenge.Result
		err error
	)
	if otp := strings.TrimSpace(str(args, kw, "otp")); otp != "" {
		res, err = c.ec.VerifyOTP(ctx, "", otp)
	} else {
		res, err = c.ec.Poll(ctx, "")
	}
	if err == nil && res.State != emailchallenge.StateCompleted {
		keep["waiting"] = true
		scratchOf(ctx).set(scratchChallenge, keep)
		return ok(nil), nil
	}
	if err != nil {
		scratchOf(ctx).set(scratchChallenge, keep)
		return c.fail(ctx, err), nil
	}
	to := c.next(ctx, res.Token, res.SecondFactorRequired)
	return ok(map[string]any{"next": to}), redirect(ctx, to)
}

// scratchApproved is the approval just made (approved or cancelled).
const scratchApproved = "emailchallenge.approved"

// fnChallenge is what EmailChallengeApprove shows for the link's token:
// the plugin's context (state, who asked, from where), or the answer
// this response just made. Opening the link in the browser that asked
// approves at once (the plugin's rule); elsewhere nothing changes until
// the person confirms with a post.
func (c *Client) fnChallenge(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.ec == nil {
		return c.missing(ctx), nil
	}
	if s, isString := scratchOf(ctx).get(scratchApproved).(string); isString {
		return ok(map[string]any{"state": s}), nil
	}
	token := query(ctx).Get("token")
	res, err := c.ec.Context(ctx, auth.Token(token))
	if err != nil {
		return c.fail(ctx, err), nil
	}
	browser, os := describeAgent(res.UserAgent)
	return ok(map[string]any{"state": string(res.State), "token": token, "identifier": res.Identifier, "ip": res.IP, "browser": browser, "os": os, "needsMatch": res.NeedsMatch, "expires": c.seconds(res.ExpiresAt)}), nil
}

// fnChallengeApprove approves from this device, with the number the
// asking page shows when the plugin matches numbers. A wrong number
// cancels the challenge (the plugin's rule).
func (c *Client) fnChallengeApprove(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.ec == nil {
		return c.missing(ctx), nil
	}
	token := auth.Token(str(args, kw, "token"))
	var (
		res emailchallenge.Result
		err error
	)
	if match := strings.TrimSpace(str(nil, kw, "match")); match != "" {
		res, err = c.ec.ApproveWithMatch(ctx, token, match)
	} else {
		res, err = c.ec.Approve(ctx, token)
	}
	if err != nil {
		return c.fail(ctx, err), nil
	}
	scratchOf(ctx).set(scratchApproved, string(res.State))
	return ok(nil), nil
}
