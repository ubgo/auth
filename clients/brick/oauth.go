package authbrick

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/lastlogin"
	"github.com/ubgo/auth/plugin/oauth"
)

// invoke runs operation id with in, as a transport does: through the
// pipeline, for the request in ctx. It is for the operations a plugin
// offers no typed Go method of the signed-in user's own for (the oauth
// accounts list, lastlogin's cookie hint). ok is false when the operation
// is not wired (its plugin or option is absent).
func (c *Client) invoke(ctx context.Context, id auth.EndpointID, in any) (out any, ok bool, err error) {
	op, wired := c.a.Operation(id)
	if !wired {
		return nil, false, nil
	}
	out, err = op.Invoke(ctx, func(dst any) error {
		if in == nil {
			return nil
		}
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		return json.Unmarshal(b, dst)
	})
	return out, true, err
}

// startHref is the address of a provider's start route under APIPrefix,
// with returnTo, and link=true when the signed-in user links it.
func (c *Client) startHref(route, returnTo string, link bool) string {
	q := url.Values{}
	if returnTo != "" {
		q.Set("returnTo", returnTo)
	}
	if link {
		q.Set("link", oauth.LinkFlag)
	}
	href := c.opts.APIPrefix + route
	if len(q) > 0 {
		href += "?" + q.Encode()
	}
	return href
}

// providerStarts maps each OAuth provider in use to its start route, from
// the plugin's sign-in methods (authhttp.SignInMethods): the same list
// authui's buttons come from.
func (c *Client) providerStarts() map[string]string {
	out := map[string]string{}
	for _, m := range authhttp.SignInMethods(c.a) {
		// The method's ID is "oauth.<provider>"; the route is one path.
		if m.Kind == oauth.UIMethodKind && strings.HasPrefix(m.Route, "/") && !strings.HasPrefix(m.Route, "//") {
			out[strings.TrimPrefix(m.ID, oauth.PluginName+".")] = m.Route
		}
	}
	return out
}

// fnProviders is the OAuth providers in use, in configuration order:
// [{id, name, icon, href, last}]. href starts a sign-in that lands on
// AfterSignIn; last marks the provider the browser signed in with last
// (lastlogin's cookie hint, when the app keeps it). The names in only,
// given, keep those providers.
func (c *Client) fnProviders(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.oa == nil {
		return []any{}, nil
	}
	only := map[string]bool{}
	if l, ok := kw["only"].([]any); ok {
		for _, v := range l {
			if s, ok := v.(string); ok {
				only[s] = true
			}
		}
	}
	starts := c.providerStarts()
	last := c.lastMethod(ctx)
	out := []any{}
	for _, p := range c.oa.ProvidersContext(ctx) {
		route, ok := starts[p.ID]
		if !ok || (len(only) > 0 && !only[p.ID]) {
			continue
		}
		icon := p.Icon
		if icon == "" {
			icon = p.ID
		}
		out = append(out, map[string]any{
			"id": p.ID, "name": p.Name, "icon": icon,
			"href": c.startHref(route, c.opts.AfterSignIn, false),
			"last": last == p.ID || last == "oauth:"+p.ID || last == "oauth."+p.ID,
		})
	}
	return out, nil
}

// lastMethod is lastlogin's cookie hint for this browser ("password",
// "oauth", "passkey"… as the app's resolver names methods), or "" when the
// app keeps no cookie (lastlogin.WithCookie) or none is set.
func (c *Client) lastMethod(ctx context.Context) string {
	out, ok, err := c.invoke(ctx, lastlogin.EndpointMethod, nil)
	if !ok || err != nil {
		return ""
	}
	if r, ok := out.(lastlogin.MethodResult); ok {
		return r.Method
	}
	return ""
}

func (c *Client) fnLastMethod(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	return c.lastMethod(ctx), nil
}

// fnConnectedAccounts is the rows of the kit's ConnectedAccounts for the
// signed-in user: every linked account (its id, the provider, the address
// it signed in with, connectedSeconds) and then a Connect row, a link to
// the provider's start route in link mode, for each provider in use that
// is not linked yet.
func (c *Client) fnConnectedAccounts(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.oa == nil {
		return c.missing(ctx), nil
	}
	out, _, err := c.invoke(ctx, oauth.EndpointAccounts, nil)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	res, _ := out.(oauth.AccountsResult)
	names := map[string]string{}
	providers := c.oa.ProvidersContext(ctx)
	for _, p := range providers {
		names[p.ID] = p.Name
	}
	now := c.a.Now()
	rows := []any{}
	linked := map[string]bool{}
	for _, acc := range res.Accounts {
		linked[acc.Provider] = true
		label := names[acc.Provider]
		if label == "" {
			label = acc.Provider
		}
		handle := acc.Email
		if handle == "" {
			handle = label
		}
		rows = append(rows, map[string]any{
			"id": acc.ID, "provider": acc.Provider, "label": label, "handle": handle,
			"connectedSeconds": int64(acc.CreatedAt.Sub(now).Seconds()),
		})
	}
	starts := c.providerStarts()
	for _, p := range providers {
		route, ok := starts[p.ID]
		if !ok || linked[p.ID] {
			continue
		}
		rows = append(rows, map[string]any{"provider": p.ID, "label": p.Name, "href": c.startHref(route, c.paths.Account, true)})
	}
	return ok(map[string]any{"accounts": rows}), nil
}

// fnUnlinkAccount removes one linked account by its id. The plugin needs a
// fresh sign-in and keeps the last way into the account.
func (c *Client) fnUnlinkAccount(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.oa == nil {
		return c.missing(ctx), nil
	}
	id := str(args, kw, "id")
	out, _, err := c.invoke(ctx, oauth.EndpointAccounts, nil)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	res, _ := out.(oauth.AccountsResult)
	for _, acc := range res.Accounts {
		if acc.ID == id {
			if err := c.oa.UnlinkAccount(ctx, acc.Provider, acc.ID); err != nil {
				return c.fail(ctx, err), nil
			}
			return ok(nil), nil
		}
	}
	return c.fail(ctx, oauth.ErrNotLinked), nil
}
