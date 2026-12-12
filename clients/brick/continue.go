package authbrick

import (
	"context"
	"net/url"
	"strings"
)

// scratchContinue holds the step that sends the browser to another site
// once an action has worked when a redirect cannot: {action, fields} for a
// form the browser posts (SAML's POST binding), or {href} for an OAuth
// client's redirect URI on a native app's own scheme (com.example.app:/cb),
// which no web redirect lock allows. The component draws it (ContinueStep):
// its script follows it at once when JavaScript runs, and without
// JavaScript it is one button. An http(s) address goes through brick's
// redirect effect instead (awayTo). The address is the one the plugin
// chose from its own registered configuration, never one the caller sent.
const scratchContinue = "continue"

// awayTo answers an action that sends the browser to another site's http(s)
// address the plugin chose (an SSO identity provider, an OAuth client's
// redirect URI): it allows that one host for this request, which Apply's
// AllowRedirectHost reads, and hands the address to the component, which
// returns brick.redirect(r["redirect"]). brick still checks the address's
// shape (no user part, no other scheme, an ASCII host) before it asks.
// Any other scheme falls back to the drawn step.
func awayTo(ctx context.Context, raw string) map[string]any {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		setContinue(ctx, map[string]any{"href": raw})
		return ok(nil)
	}
	scratchOf(ctx).allowAway(strings.ToLower(u.Host))
	return ok(map[string]any{"redirect": raw})
}

// setContinue stores the continue step for this response.
func setContinue(ctx context.Context, step map[string]any) {
	if href, _ := step["href"].(string); href != "" {
		step["host"] = hostOf(href)
	}
	if action, _ := step["action"].(string); action != "" {
		step["host"] = hostOf(action)
	}
	scratchOf(ctx).set(scratchContinue, step)
}

// hostOf is the host the person is sent to, shown on the button.
func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

// fnContinueStep is the step an action stored, or {} when none.
func (c *Client) fnContinueStep(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if step, isMap := scratchOf(ctx).get(scratchContinue).(map[string]any); isMap {
		return step, nil
	}
	return map[string]any{}, nil
}
