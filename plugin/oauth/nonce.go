package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/ubgo/auth"
)

// Server-issued nonces for the ID-token routes. An ID token is a bearer
// proof, and it travels: a redirect flow's token reaches the browser as
// logout's id_token_hint, a front-end flow may carry one in a URL, and
// another app of the same operator may hold tokens for the same client id. A
// nonce the client chooses does not tie such a token to this request,
// because the claim is readable inside the token and the client sends it
// back beside it. So by default the native sign-in (IDTokenEndpoint) and the
// ID-token re-authentication (EndpointReauthenticateIDToken) accept a token
// only when its nonce claim is a nonce this server issued
// (EndpointIDTokenNonce), for that provider, unexpired and never spent
// before; accepting the token spends it. A token whose nonce is the app's
// own value, the PKCE challenge of a redirect flow, or absent, is refused.
// AllowClientNonces restores the app-chosen nonce for the providers it
// names, for an SDK that cannot pass a nonce through.

// EndpointIDTokenNonce hands out a single-use nonce for an ID-token sign-in
// or re-authentication: POST /id-token-nonce with the provider's name. The
// app passes the nonce to the provider's SDK (Apple's SDK takes its SHA-256
// hex) and sends it back beside the ID token. It exists when a provider
// verifies ID tokens.
//
//ds:def id=oauth-endpointidtokennonce-7qk3nw8v owner=@khanakia stability=stable
const EndpointIDTokenNonce auth.EndpointID = "oauth.id-token-nonce"

const pathIDTokenNonce = "/id-token-nonce"

// PurposeIDTokenNonce is the verification purpose of an issued nonce. Its
// Identifier is the provider name, so a nonce issued for one provider is
// never spent by another's token.
//
//ds:def id=oauth-purposeidtokennonce-3wn8kq5m owner=@khanakia stability=stable
const PurposeIDTokenNonce auth.Purpose = "oauth.id_token_nonce"

// DefaultIDTokenNonceTTL is how long an issued nonce may wait for its token:
// long enough for the provider's account picker and consent screen, short
// enough that a nonce left unused is gone soon. auth.Sweep removes expired
// ones. WithIDTokenNonceTTL sets another lifetime.
//
//ds:def id=oauth-defaultidtokennoncettl-9vn2kw4q owner=@khanakia stability=stable
const DefaultIDTokenNonceTTL = 10 * time.Minute

// IDTokenNonceRequest is the input of EndpointIDTokenNonce.
//
//ds:def id=oauth-idtokennoncerequest-5kq8wn3v owner=@khanakia stability=stable
type IDTokenNonceRequest struct {
	// Provider names the provider whose SDK will receive the nonce; it must
	// verify ID tokens (ErrIDTokenUnsupported otherwise).
	Provider string `json:"provider"`
}

// IDTokenNonce is a nonce issued for one ID-token sign-in or
// re-authentication.
//
//ds:def id=oauth-idtokennonce-2vw9kq7n owner=@khanakia stability=stable
type IDTokenNonce struct {
	// Nonce goes to the provider's SDK and back in IDTokenRequest.Nonce
	// (or ReauthenticateIDTokenRequest.Nonce). It is single use.
	Nonce string `json:"nonce"`
	// ExpiresAt is when the nonce is no longer accepted.
	ExpiresAt time.Time `json:"expiresAt"`
}

// WithIDTokenNonceTTL overrides DefaultIDTokenNonceTTL, how long a nonce
// EndpointIDTokenNonce issued may wait for its token. A lifetime that is
// not positive fails auth.New: a nonce must expire, or one fetched and
// never used would wait for a travelled token for ever.
//
//ds:def id=oauth-withidtokennoncettl-6kw2nq8v owner=@khanakia stability=stable
func WithIDTokenNonceTTL(d time.Duration) Option {
	return func(p *Plugin) {
		if d <= 0 {
			p.optErrs.JoinOptionErr(fmt.Errorf("%w: oauth.WithIDTokenNonceTTL: lifetime %s must be positive", auth.ErrBadOperation, d))
			return
		}
		p.nonceTTL = d
	}
}

// ErrNonceInvalid refuses an ID token whose nonce this server did not issue
// for the provider, or issued and already spent, or that expired. The app
// asks EndpointIDTokenNonce for a new nonce and signs in with the SDK again.
// It names no account.
//
//ds:def id=oauth-errnonceinvalid-8kw4nq2v owner=@khanakia stability=stable
var ErrNonceInvalid = auth.NewError("oauth.nonce_invalid", http.StatusUnauthorized, "The sign-in nonce is unknown, expired or already used. Ask for a new one.")

// ErrClientNoncesConfig is AllowClientNonces naming a provider that is not
// configured or verifies no ID tokens.
var ErrClientNoncesConfig = errors.New("oauth: AllowClientNonces needs a configured provider that verifies ID tokens")

// AllowClientNonces turns the server-issued nonce off for the named
// providers: their ID-token routes accept the nonce the app chose, as
// before (the token's nonce claim must be the value sent beside it or its
// SHA-256 hex; a token without one passes unless IDTokenConfig.RequireNonce),
// and the replay guard is then the only thing that stops a token that
// travelled (logout's id_token_hint, a URL, another app's flow). For an SDK
// that cannot take a nonce from the server. auth.New fails for a name that
// is not a configured ID-token provider (ErrClientNoncesConfig) and logs
// WarnClientNonces.
//
//ds:def id=oauth-allowclientnonces-4nq7wk2v owner=@khanakia stability=stable
func AllowClientNonces(provider string, more ...string) Option {
	return func(p *Plugin) { p.clientNonces = append(append(p.clientNonces, provider), more...) }
}

// WarnClientNonces is logged at start-up under AllowClientNonces.
const WarnClientNonces = "oauth: AllowClientNonces is set; an ID token of these providers is accepted with a nonce the client chose"

// validateClientNonces checks every name AllowClientNonces gave.
func (p *Plugin) validateClientNonces() error {
	for _, name := range p.clientNonces {
		idx := slices.IndexFunc(p.providers, func(prov Provider) bool { return prov.Name() == name })
		if idx < 0 {
			return fmt.Errorf("%w: %q is not configured", ErrClientNoncesConfig, name)
		}
		if _, ok := p.providers[idx].(IDTokenVerifier); !ok {
			return fmt.Errorf("%w: provider %q verifies no ID tokens", ErrClientNoncesConfig, name)
		}
	}
	return nil
}

// IDTokenNonce issues a nonce for an ID-token sign-in with provider, for a
// Go caller holding the request context. Without a provider that verifies
// ID tokens it is ErrIDTokenUnsupported.
func (p *Plugin) IDTokenNonce(ctx context.Context, provider string) (IDTokenNonce, error) {
	if p.idTokenNonce == nil {
		return IDTokenNonce{}, ErrIDTokenUnsupported
	}
	return p.idTokenNonce.Call(ctx, IDTokenNonceRequest{Provider: provider})
}

// doIDTokenNonce issues a nonce: a verification row of PurposeIDTokenNonce
// filed under the provider, whose token is the nonce (256 random bits; the
// store keeps only its hash). A provider that is not in use or verifies no
// ID tokens is ErrIDTokenUnsupported. A provider under AllowClientNonces
// still gets one: an app may move to server nonces before dropping the
// option.
func (p *Plugin) doIDTokenNonce(ctx context.Context, c *auth.Call, in IDTokenNonceRequest) (IDTokenNonce, error) {
	if _, ok := p.provider(ctx, in.Provider).(IDTokenVerifier); !ok {
		return IDTokenNonce{}, ErrIDTokenUnsupported
	}
	tok, err := c.Auth.IssueVerification(ctx, PurposeIDTokenNonce, in.Provider, p.nonceTTL, "")
	if err != nil {
		return IDTokenNonce{}, err
	}
	return IDTokenNonce{Nonce: tok.Reveal(), ExpiresAt: c.Auth.Now().Add(p.nonceTTL)}, nil
}

// spendNonce is the server-nonce rule of verifyNative, after the provider
// verified the token against nonce: unless AllowClientNonces names the
// provider, nonce must be one EndpointIDTokenNonce issued for it, and it is
// spent here (in the operation's transaction, so a sign-in that fails later
// leaves it unspent). A verifier that fills Profile.Claims (the built-in
// ones do) is checked once more here: the token must carry the nonce, or
// its SHA-256 hex, so a custom verifier that skips the check cannot let a
// token without one through on a nonce the caller fetched for themselves.
func (p *Plugin) spendNonce(ctx context.Context, c *auth.Call, provider, nonce string, prof Profile) error {
	if slices.Contains(p.clientNonces, provider) {
		return nil
	}
	if nonce == "" {
		return ErrNonceRequired
	}
	if prof.Claims != nil {
		var claim string
		if raw, ok := prof.Claims[paramNonce]; ok {
			_ = json.Unmarshal(raw, &claim)
		}
		if err := checkNonce(claim, nonce, true); err != nil {
			return ErrIDTokenInvalid
		}
	}
	v, err := c.Auth.ConsumeVerification(ctx, PurposeIDTokenNonce, auth.Token(nonce))
	switch {
	case errors.Is(err, auth.ErrTokenInvalid):
		return ErrNonceInvalid
	case err != nil:
		return err
	case v.Identifier != provider:
		return ErrNonceInvalid
	}
	return nil
}
