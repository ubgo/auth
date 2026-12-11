package authbrick

import (
	"context"
	"net/url"
	"strings"

	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/brick"
)

// rawQuery is the page's query string exactly as the browser sent it:
// the OAuth provider signs the consent page's query, so it is posted back
// byte for byte, never re-encoded.
func rawQuery(ctx context.Context) string {
	r, isHTTP := authhttp.HTTPRequest(ctx)
	if !isHTTP {
		return ""
	}
	if r.URL.Path == brick.DefaultAssetBase+brick.ActionEndpoint {
		if u, err := url.Parse(brick.CurrentURLFrom(ctx)); err == nil {
			return u.RawQuery
		}
		return ""
	}
	return r.URL.RawQuery
}

// fnConsent is what OAuthConsent shows: the client asking (its public
// details), the scopes it asks for, and the signed query to post back.
// Nothing here is trusted later: the plugin checks the posted query's
// signature, its expiry and the session it was shown to.
func (c *Client) fnConsent(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.op == nil {
		return c.missing(ctx), nil
	}
	raw := rawQuery(ctx)
	q, _ := url.ParseQuery(raw)
	client, err := c.op.PublicClientInfo(ctx, q.Get("client_id"))
	if err != nil {
		return c.fail(ctx, err), nil
	}
	scopes := []map[string]any{}
	for _, s := range strings.Fields(q.Get("scope")) {
		scopes = append(scopes, map[string]any{"name": s, "text": cmpOr(c.text(ctx, "authbrick.consent.scope."+s), s)})
	}
	return ok(map[string]any{
		"query":  raw,
		"client": map[string]any{"id": client.ClientID, "name": cmpOr(client.Name, client.ClientID), "uri": client.ClientURI, "logo": client.LogoURI, "tos": client.TosURI, "policy": client.PolicyURI},
		"scopes": scopes,
	}), nil
}

// fnConsentAnswer records the answer and stores the step back to the
// client's redirect URI (with the code, or access_denied). With
// choose, only the ticked scopes are granted.
func (c *Client) fnConsentAnswer(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.op == nil {
		return c.missing(ctx), nil
	}
	in := oauthprovider.ConsentRequest{Query: str(args, kw, "query"), Accept: flag(kw, "accept")}
	if granted, isList := kw["scopes"].([]any); isList && in.Accept {
		names := make([]string, 0, len(granted))
		for _, g := range granted {
			if s, isString := g.(string); isString && s != "" {
				names = append(names, s)
			}
		}
		if len(names) == 0 {
			in.Accept = false
		}
		in.Scope = strings.Join(names, " ")
	}
	res, err := c.op.Consent(ctx, in)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	setContinue(ctx, map[string]any{"href": res.RedirectTo})
	return ok(nil), nil
}
