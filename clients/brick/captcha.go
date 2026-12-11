package authbrick

import (
	"context"
	"errors"
	"slices"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
)

// CaptchaOptions configure the widget the Captcha component draws (the
// kit's CaptchaField) when the captcha plugin guards a form's operation.
// The plugin keeps the secret and checks the token; these are the public
// half.
type CaptchaOptions struct {
	// Provider is the widget's client provider, as the kit's CaptchaField
	// names it: "turnstile" (the default), "checkbox", "test", or one a page
	// registers with brickCaptcha.register.
	Provider string
	// SiteKey is the provider's public site key.
	SiteKey string
	// Action is passed to the widget (Turnstile and reCAPTCHA v3 actions).
	Action string
}

// captchaField is the form field the Captcha component posts the token in.
const captchaField = "captcha"

// fnCaptcha is what the Captcha component inside a form for operation op
// draws: {show, provider, siteKey, action}. It shows when the captcha
// plugin guards op, and in ChallengeOnly mode after this request's call
// was refused for want of a token (the rate challenge), so the person can
// solve it and post again.
func (c *Client) fnCaptcha(ctx context.Context, args []any, kw map[string]any) (any, error) {
	out := map[string]any{"show": false, "provider": c.opts.Captcha.Provider, "siteKey": c.opts.Captcha.SiteKey, "action": c.opts.Captcha.Action, "name": captchaField}
	if c.cp == nil {
		return out, nil
	}
	op := auth.EndpointID(str(args, kw, "op"))
	refused, _ := scratchOf(ctx).refusal()
	out["show"] = slices.Contains(c.cp.Protected(), op) || errors.Is(refused, auth.ErrChallengeRequired)
	return out, nil
}

// passCaptcha copies the token a form posted (kw["captcha"]) into the
// header the captcha plugin reads: a form cannot set headers, and the call
// is a transport call (the request is attached), which the plugin checks.
// Without the plugin or a token it does nothing; the plugin then refuses a
// guarded call as it would over HTTP.
func (c *Client) passCaptcha(ctx context.Context, kw map[string]any) {
	if c.cp == nil {
		return
	}
	token, _ := kw[captchaField].(string)
	if token == "" {
		return
	}
	if r, isHTTP := authhttp.HTTPRequest(ctx); isHTTP {
		r.Header.Set(c.cp.Header(), token)
	}
}
