package authbrick

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/passkey"
)

// next is where a finished sign-in goes: the second step while it is
// pending, the setup page while the session must set up a second factor
// first (auth.TaskSetupMFA), else AfterSignIn. All three are paths fixed at
// startup.
func (c *Client) next(ctx context.Context, token auth.Token, secondFactor bool) string {
	if secondFactor {
		return c.paths.TwoFactor
	}
	if token != "" {
		if s, _, _, err := c.a.ResolveSession(ctx, token); err == nil && slices.Contains(s.Tasks, auth.TaskSetupMFA) {
			return c.paths.SetupMFA
		}
	}
	return c.opts.AfterSignIn
}

// ceremony is a WebAuthn ceremony's start as the browser half reads it: the
// ceremony id and the options as JSON text (the browser parses them, so no
// number or binary field changes on the way).
func ceremony(id string, options json.RawMessage) map[string]any {
	return ok(map[string]any{"ceremony": id, "options": string(options)})
}

// credentialOf reads the credential the browser half sends: the JSON text
// of the PublicKeyCredential. Anything that is not JSON is refused as an
// invalid passkey, before the plugin sees it.
func credentialOf(args []any, kw map[string]any) (json.RawMessage, bool) {
	s, _ := kw["credential"].(string)
	if s == "" || !json.Valid([]byte(s)) {
		return nil, false
	}
	return json.RawMessage(s), true
}

func (c *Client) fnPasskeyLoginBegin(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.pk == nil {
		return c.missing(ctx), nil
	}
	res, err := c.pk.LoginBegin(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	return ceremony(res.Ceremony, res.Options), nil
}

// fnPasskeyLoginFinish signs in with the browser's assertion and ends the
// action at the next step.
func (c *Client) fnPasskeyLoginFinish(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.pk == nil {
		return c.missing(ctx), nil
	}
	cred, valid := credentialOf(args, kw)
	if !valid {
		return c.fail(ctx, passkey.ErrPasskeyInvalid), nil
	}
	res, err := c.pk.LoginFinish(ctx, passkey.FinishRequest{Ceremony: str(nil, kw, "ceremony"), Credential: cred})
	if err != nil {
		return c.fail(ctx, err), nil
	}
	to := c.next(ctx, res.Token, res.SecondFactorRequired)
	return ok(map[string]any{"next": to}), redirect(ctx, to)
}

// fnPasskeys is the signed-in user's passkeys as rows: {id, name,
// createdSeconds, lastUsedSeconds (None when never used), synced}.
func (c *Client) fnPasskeys(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.pk == nil {
		return c.missing(ctx), nil
	}
	list, err := c.pk.List(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	now := c.a.Now()
	rows := make([]any, 0, len(list))
	for _, k := range list {
		row := map[string]any{"id": k.ID, "name": k.Name, "createdSeconds": int64(k.CreatedAt.Sub(now).Seconds()), "lastUsedSeconds": nil, "synced": k.BackedUp}
		if k.LastUsedAt != nil {
			row["lastUsedSeconds"] = int64(k.LastUsedAt.Sub(now).Seconds())
		}
		rows = append(rows, row)
	}
	return ok(map[string]any{"passkeys": rows}), nil
}

func (c *Client) fnPasskeyRegisterBegin(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if c.pk == nil {
		return c.missing(ctx), nil
	}
	res, err := c.pk.RegisterBegin(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	return ceremony(res.Ceremony, res.Options), nil
}

func (c *Client) fnPasskeyRegisterFinish(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.pk == nil {
		return c.missing(ctx), nil
	}
	cred, valid := credentialOf(args, kw)
	if !valid {
		return c.fail(ctx, passkey.ErrPasskeyInvalid), nil
	}
	k, err := c.pk.RegisterFinish(ctx, passkey.FinishRequest{Ceremony: str(nil, kw, "ceremony"), Credential: cred, Name: str(nil, kw, "name")})
	if err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(map[string]any{"id": k.ID, "name": k.Name}), nil
}

func (c *Client) fnPasskeyRename(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.pk == nil {
		return c.missing(ctx), nil
	}
	if err := c.pk.Rename(ctx, str(args, kw, "id"), str(nil, kw, "name")); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(nil), nil
}

func (c *Client) fnPasskeyRemove(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.pk == nil {
		return c.missing(ctx), nil
	}
	if err := c.pk.Remove(ctx, str(args, kw, "id")); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(nil), nil
}
