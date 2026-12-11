package authbrick

import (
	"context"
	"net/url"
)

// scratchContinue holds the step that sends the browser to another site
// (an SSO identity provider, an OAuth client's redirect URI) once an
// action has worked: {href} for a link, or {action, fields} for a form
// the browser posts (SAML's POST binding). brick sends a browser only to
// paths and to the hosts in its Options.RedirectHosts, which cannot list
// every identity provider or OAuth client an app registers at run time,
// so the component draws the step (ContinueStep) instead of redirecting:
// its script follows it at once when JavaScript runs, and without
// JavaScript it is one button. The address is the one the plugin chose
// from its own registered configuration, never one the caller sent.
const scratchContinue = "continue"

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
