package authbrick

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/ubgo/auth"
)

// opSSOSignIn is plugin/sso's sign-in operation, by its wire name (stable
// across releases). The client calls it through the pipeline by id
// rather than importing plugin/sso, so an app without SSO links none of
// the SAML and XML-signature packages that module needs.
const opSSOSignIn auth.EndpointID = "sso.sign-in"

// ssoAnswer is sso.SignInResult as JSON: where to send the browser, a URL
// or, for a SAML provider on the POST binding, a form to post.
type ssoAnswer struct {
	URL  string `json:"url"`
	Form *struct {
		Action      string `json:"action"`
		SAMLRequest string `json:"SAMLRequest"`
		RelayState  string `json:"RelayState"`
	} `json:"form"`
}

// fnSSOSigns reports whether the sso plugin is wired, for the component
// to hide itself without it.
func (c *Client) fnSSOSigns(_ context.Context, _ []any, _ map[string]any) (any, error) {
	_, wired := c.a.Operation(opSSOSignIn)
	return wired, nil
}

// fnSSOSignIn starts single sign-on for the email's domain (or the
// organization or provider the component names) and stores the step to
// the identity provider; the sign-in ends on the plugin's callback, which
// lands on AfterSignIn.
func (c *Client) fnSSOSignIn(ctx context.Context, args []any, kw map[string]any) (any, error) {
	in := map[string]any{
		"email":            strings.TrimSpace(str(args, kw, "email")),
		"organizationSlug": strings.TrimSpace(str(nil, kw, "organization")),
		"providerId":       strings.TrimSpace(str(nil, kw, "provider")),
		"callbackURL":      c.opts.AfterSignIn,
	}
	if in["email"] == "" && in["organizationSlug"] == "" && in["providerId"] == "" {
		return c.fail(ctx, auth.ErrBadRequest), nil
	}
	c.passCaptcha(ctx, kw)
	out, wired, err := c.invoke(ctx, opSSOSignIn, in)
	if !wired {
		return c.missing(ctx), nil
	}
	if err != nil {
		return c.fail(ctx, err), nil
	}
	var res ssoAnswer
	b, err := json.Marshal(out)
	if err == nil {
		err = json.Unmarshal(b, &res)
	}
	switch {
	case err != nil:
		return c.fail(ctx, err), nil
	case res.Form != nil:
		setContinue(ctx, map[string]any{"action": res.Form.Action, "fields": []map[string]any{
			{"name": "SAMLRequest", "value": res.Form.SAMLRequest},
			{"name": "RelayState", "value": res.Form.RelayState},
		}})
	case res.URL != "":
		setContinue(ctx, map[string]any{"href": res.URL})
	default:
		return c.fail(ctx, auth.ErrInternal), nil
	}
	return ok(nil), nil
}
