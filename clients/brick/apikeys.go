package authbrick

import (
	"context"
	"strconv"
	"strings"

	"github.com/ubgo/auth/plugin/apikey"
)

// scratchAPIKey holds a new key's secret for the response that made it:
// the plugin shows it once and keeps only its hash.
const scratchAPIKey = "apikey.secret"

// fnAPIKeys lists the caller's API keys: [{id, name, hint (the first
// characters, to tell keys apart), createdSeconds, lastUsedSeconds,
// expiresSeconds, disabled}].
func (c *Client) fnAPIKeys(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.ak == nil {
		return c.missing(ctx), nil
	}
	list, err := c.ak.List(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	rows := make([]any, 0, len(list))
	for _, k := range list {
		rows = append(rows, map[string]any{
			"id": k.ID, "name": k.Name, "hint": k.Hint, "disabled": k.Disabled,
			"createdSeconds": c.seconds(&k.CreatedAt), "lastUsedSeconds": c.seconds(k.LastUsedAt), "expiresSeconds": c.seconds(k.ExpiresAt),
		})
	}
	return ok(map[string]any{"keys": rows}), nil
}

// fnAPIKeyCreate creates a key for the caller, named name, lasting days
// (empty or 0: the plugin's rule, no expiry unless WithExpiry sets one). The secret is shown once, by
// api_key_secret() in the same response.
func (c *Client) fnAPIKeyCreate(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.ak == nil {
		return c.missing(ctx), nil
	}
	days, _ := strconv.Atoi(strings.TrimSpace(str(nil, kw, "days")))
	res, err := c.ak.Create(ctx, apikey.CreateRequest{Name: strings.TrimSpace(str(args, kw, "name")), ExpiresInDays: max(days, 0)})
	if err != nil {
		return c.fail(ctx, err), nil
	}
	scratchOf(ctx).set(scratchAPIKey, map[string]any{"id": res.Key.ID, "name": res.Key.Name, "secret": res.Secret})
	return ok(map[string]any{"id": res.Key.ID}), nil
}

// fnAPIKeySecret is the key made in this response, {id, name, secret}, or
// None: it is never stored where a later request could read it.
func (c *Client) fnAPIKeySecret(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	return scratchOf(ctx).get(scratchAPIKey), nil
}

// fnAPIKeyRevoke revokes one of the caller's keys.
func (c *Client) fnAPIKeyRevoke(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.ak == nil {
		return c.missing(ctx), nil
	}
	if err := c.ak.Revoke(ctx, str(args, kw, "id")); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(nil), nil
}
