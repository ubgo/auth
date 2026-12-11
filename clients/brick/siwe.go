package authbrick

import (
	"context"
	"net/url"
	"strconv"
	"strings"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/siwe"
)

// fnSIWEBegin starts a wallet sign-in: it takes the wallet's address and
// chain from the browser half, gets a single-use nonce for them, and
// answers the exact ERC-4361 message for the wallet to sign. The server
// writes the message (this site's domain and URI, the nonce, the time),
// so the browser half only asks the wallet to sign text it is given; the
// plugin checks every field again on verify.
func (c *Client) fnSIWEBegin(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.sw == nil {
		return c.missing(ctx), nil
	}
	norm, err := siwe.NormalizeAddress(strings.TrimSpace(str(args, kw, "address")))
	if err != nil {
		return c.fail(ctx, auth.ErrBadRequest), nil
	}
	chain, err := strconv.ParseInt(strings.TrimSpace(str(nil, kw, "chainId")), 10, 64)
	if err != nil || chain <= 0 {
		return c.fail(ctx, auth.ErrBadRequest), nil
	}
	address := siwe.ChecksumAddress(norm)
	nonce, err := c.sw.Nonce(ctx, address, chain)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	base := c.a.BaseURL(ctx)
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return c.fail(ctx, auth.ErrInternal), nil
	}
	m := siwe.Message{
		Domain:    u.Host,
		Address:   address,
		Statement: c.text(ctx, "authbrick.siwe.statement"),
		URI:       base,
		Version:   "1",
		ChainID:   chain,
		Nonce:     nonce,
		IssuedAt:  c.a.Now(),
	}
	return ok(map[string]any{"message": m.String()}), nil
}

// fnSIWEVerify checks the signed message and signs the wallet's user in
// (creating one when the wallet is new, the plugin's rule), then goes on
// like a password sign-in.
func (c *Client) fnSIWEVerify(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.sw == nil {
		return c.missing(ctx), nil
	}
	res, err := c.sw.Verify(ctx, siwe.VerifyRequest{Message: str(args, kw, "message"), Signature: strings.TrimSpace(str(nil, kw, "signature"))})
	if err != nil {
		return c.fail(ctx, err), nil
	}
	to := c.next(ctx, res.Token, res.SecondFactorRequired)
	return ok(map[string]any{"next": to}), redirect(ctx, to)
}
