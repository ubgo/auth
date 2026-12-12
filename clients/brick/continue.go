package authbrick

import (
	"context"
	"errors"
	"net/url"
	"strings"
)

// scratchContinue holds the step that sends the browser to another site
// once an action has worked when a redirect cannot: {action, fields} for a
// form the browser posts (SAML's POST binding). The component draws it
// (ContinueStep): its script submits it at once when JavaScript runs, and
// without JavaScript it is one button. Every other address goes through
// brick's redirect effect (awayTo). The address is the one the plugin chose
// from its own registered configuration, never one the caller sent.
const scratchContinue = "continue"

// awayTo answers an action that sends the browser to an address the plugin
// chose from its own records: another site's http(s) address (an SSO
// identity provider, an OAuth client's redirect URI) or a native app's
// private-use redirect URI (com.example.app:/cb, RFC 8252). It allows that
// one host, or that one scheme, for this request, which Apply's
// AllowRedirectHost and AllowRedirectScheme read, and hands the address to
// the component, which returns brick.redirect(r["redirect"]). brick still
// checks the address's shape (no user part, an ASCII host, a
// reverse-domain scheme) before it asks. Any other address is refused:
// the provider registers none, so one here is a fault, never a link.
func (c *Client) awayTo(ctx context.Context, raw string) map[string]any {
	u, err := url.Parse(raw)
	switch {
	case err != nil:
	case (u.Scheme == "https" || u.Scheme == "http") && u.Host != "":
		scratchOf(ctx).allowAway(strings.ToLower(u.Host))
		return ok(map[string]any{"redirect": raw})
	case privateUseScheme(u.Scheme):
		scratchOf(ctx).allowAwayScheme(u.Scheme)
		return ok(map[string]any{"redirect": raw})
	}
	return c.fail(ctx, errAwayAddress)
}

// errAwayAddress is the failure of an address awayTo cannot send the
// browser to.
var errAwayAddress = errors.New("authbrick: the address to continue to is neither an http(s) URL nor a native app's redirect URI")

// privateUseScheme reports whether s (lower case, as url.Parse gives it)
// is a native app's own scheme in reverse-domain form (com.example.app):
// labels of letters, digits and hyphens joined by periods, the first
// starting with a letter. It is the shape brick's Options.RedirectSchemes
// takes; no web or script scheme has a period.
func privateUseScheme(s string) bool {
	labels := strings.Split(s, ".")
	if len(labels) < 2 || s == "" || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for _, l := range labels {
		if l == "" || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	return true
}

// setContinue stores the continue step for this response.
func setContinue(ctx context.Context, step map[string]any) {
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
