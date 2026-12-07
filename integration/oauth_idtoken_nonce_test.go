package integration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/oauth"
)

// TestOAuthIDTokenNonce_ServerIssuedByDefault: with no option, the native
// sign-in takes a token only with a nonce this server issued for the
// provider, unexpired and unspent. The route answers over HTTP; a request
// without a nonce is oauth.nonce_required; the app's own nonce (or a
// redirect flow's PKCE challenge) is oauth.nonce_invalid even though the
// token carries it; so are a nonce issued for another provider, an expired
// one, and one already spent by another token. Apple's SHA-256 hex form of
// the nonce is accepted. Nothing is created by a refused token.
func TestOAuthIDTokenNonce_ServerIssuedByDefault(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		s := newEdSigner(t)
		beta := newTokensNative("beta", "ann-at-beta")
		a := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(s.provider(), beta)))
		b := &tokensBrowser{a: a}
		post := func(tok, nonce string) error {
			_, err := b.idTokenAsIs(edProviderN, oauth.IDTokenRequest{IDToken: tok, Nonce: nonce})
			return err
		}
		fresh := func() string { return must[string](t)(b.idTokenNonce(edProviderN)) }

		// The route, over HTTP, anonymous.
		web := newApp(t, a)
		res := web.post(t, "/auth/oauth/id-token-nonce", oauth.IDTokenNonceRequest{Provider: edProviderN})
		var issued oauth.IDTokenNonce
		if body := readAll(t, res); res.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &issued) != nil || len(issued.Nonce) < 40 || !issued.ExpiresAt.Equal(e.clock.Now().Add(oauth.DefaultIDTokenNonceTTL)) {
			t.Fatalf("nonce route: %d %s", res.StatusCode, body)
		}
		if res := web.post(t, "/auth/oauth/id-token-nonce", oauth.IDTokenNonceRequest{Provider: "nope"}); res.StatusCode != http.StatusBadRequest {
			t.Fatalf("nonce for an unknown provider: %d", res.StatusCode)
		}

		if err := post(s.sign(t, "ann", nil), ""); !errors.Is(err, oauth.ErrNonceRequired) {
			t.Fatalf("no nonce: %v", err)
		}
		for name, claim := range map[string]string{
			"the app's own nonce":                 "app-chosen-1",
			"a redirect flow's PKCE challenge":    oauth.PKCEChallenge("verifier-of-a-code-flow-0123456789abcdefghijk"),
			"a nonce issued for another provider": must[string](t)(b.idTokenNonce("beta")),
		} {
			if err := post(s.sign(t, "ann", map[string]any{"nonce": claim}), claim); !errors.Is(err, oauth.ErrNonceInvalid) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		stale := fresh()
		e.clock.Advance(oauth.DefaultIDTokenNonceTTL + time.Second)
		if err := post(s.sign(t, "ann", map[string]any{"nonce": stale}), stale); !errors.Is(err, oauth.ErrNonceInvalid) {
			t.Fatalf("an expired nonce: %v", err)
		}
		if p2Users(t, e) != 0 {
			t.Fatal("a refused token created a user")
		}

		n := fresh()
		if err := post(s.sign(t, "ann", map[string]any{"nonce": n}), n); err != nil {
			t.Fatalf("a server nonce: %v", err)
		}
		if err := post(s.sign(t, "ann", map[string]any{"nonce": n, "jti": "second"}), n); !errors.Is(err, oauth.ErrNonceInvalid) {
			t.Fatalf("a spent nonce on another token: %v", err)
		}
		h := fresh()
		sum := sha256.Sum256([]byte(h))
		if err := post(s.sign(t, "ann", map[string]any{"nonce": hex.EncodeToString(sum[:]), "jti": "apple"}), h); err != nil {
			t.Fatalf("the nonce's SHA-256 hex in the token: %v", err)
		}
	})
}

// TestOAuthIDTokenNonce_StopsAReplayWithoutTheGuard: the server nonce is a
// defence of its own. With the replay guard off (AllowIDTokenReplay), a
// token that signed in once is refused the second time by its spent nonce,
// and a redirect flow's ID token (logout's id_token_hint, whose nonce is the
// PKCE challenge or absent) never signs in on the native route.
func TestOAuthIDTokenNonce_StopsAReplayWithoutTheGuard(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		s := newEdSigner(t)
		a := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(s.provider()), oauth.AllowIDTokenReplay()))
		s.bind(a)
		b := &tokensBrowser{a: a}
		tok := s.sign(t, "ann", nil)
		must[oauth.CallbackResult](t)(b.idToken(edProviderN, oauth.IDTokenRequest{IDToken: tok}))
		if _, err := b.idToken(edProviderN, oauth.IDTokenRequest{IDToken: tok}); !errors.Is(err, oauth.ErrNonceInvalid) {
			t.Fatalf("the same token again: %v", err)
		}
		challenge := oauth.PKCEChallenge("verifier-of-a-code-flow-0123456789abcdefghijk")
		hint := s.sign(t, "ann", map[string]any{"nonce": challenge, "jti": "code-flow"})
		if _, err := b.idTokenAsIs(edProviderN, oauth.IDTokenRequest{IDToken: hint, Nonce: challenge}); !errors.Is(err, oauth.ErrNonceInvalid) {
			t.Fatalf("a code-flow token with its PKCE nonce: %v", err)
		}
		bare := s.sign(t, "ann", map[string]any{"nonce": nil, "jti": "no-nonce"})
		if _, err := b.idTokenAsIs(edProviderN, oauth.IDTokenRequest{IDToken: bare}); !errors.Is(err, oauth.ErrNonceRequired) {
			t.Fatalf("a code-flow token without a nonce: %v", err)
		}
	})
}

// TestOAuthIDTokenNonce_Reauthentication: the ID-token re-authentication
// takes the same rule: the app's own nonce is refused and leaves the
// session stale; a server nonce makes it fresh.
func TestOAuthIDTokenNonce_Reauthentication(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		s := newEdSigner(t)
		probe := newFreshProbe()
		a := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(s.provider())), probe)
		s.bind(a)
		ann := &tokensBrowser{a: a}
		must[oauth.CallbackResult](t)(ann.idToken(edProviderN, oauth.IDTokenRequest{IDToken: s.sign(t, "ann", nil)}))
		e.clock.Advance(staleWindow)
		own := s.sign(t, "ann", map[string]any{"nonce": "app-chosen-2", "jti": "own"})
		if _, _, err := ann.reauthIDToken(oauth.ReauthenticateIDTokenRequest{Provider: edProviderN, IDToken: own, Nonce: "app-chosen-2"}); !errors.Is(err, oauth.ErrNonceInvalid) || probe.fresh(t, a, ann.session) {
			t.Fatalf("the app's own nonce: %v", err)
		}
		if _, _, err := ann.reauthIDToken(oauth.ReauthenticateIDTokenRequest{Provider: edProviderN, IDToken: s.sign(t, "ann", map[string]any{"jti": "server"})}); err != nil || !probe.fresh(t, a, ann.session) {
			t.Fatalf("a server nonce: %v", err)
		}
	})
}

// TestOAuthIDTokenNonce_AllowClientNonces: the opt-out restores the app's
// own nonce (or none) for the providers it names, and only those; a name
// that is not a configured ID-token provider is refused at auth.New.
func TestOAuthIDTokenNonce_AllowClientNonces(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		s := newEdSigner(t)
		beta := newTokensNative("beta", "ann-at-beta")
		a := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(s.provider(), beta), oauth.AllowClientNonces(edProviderN)))
		b := &tokensBrowser{a: a}
		if _, err := b.idTokenAsIs(edProviderN, oauth.IDTokenRequest{IDToken: s.sign(t, "ann", map[string]any{"nonce": "app-chosen-3"}), Nonce: "app-chosen-3"}); err != nil {
			t.Fatalf("the app's own nonce: %v", err)
		}
		if _, err := b.idTokenAsIs(edProviderN, oauth.IDTokenRequest{IDToken: s.sign(t, "ann", map[string]any{"jti": "none"})}); err != nil {
			t.Fatalf("no nonce: %v", err)
		}
		if _, err := b.idTokenAsIs("beta", oauth.IDTokenRequest{IDToken: beta.mint(), Nonce: "app-chosen-4"}); !errors.Is(err, oauth.ErrNonceInvalid) {
			t.Fatalf("a provider the option does not name: %v", err)
		}

		plain := &tokensProvider{name: "plain", profile: oauth.Profile{Subject: "p"}}
		for name, p := range map[string]*oauth.Plugin{
			"a provider nobody configured": oauth.New(oauth.WithProviders(s.provider()), oauth.AllowClientNonces("nope")),
			"a provider without ID tokens": oauth.New(oauth.WithProviders(s.provider(), plain), oauth.AllowClientNonces("plain")),
		} {
			if _, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithPlugins(e.emailPlugin(), p)); !errors.Is(err, oauth.ErrClientNoncesConfig) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if _, err := oauthPlugin(t, a).IDTokenNonce(context.Background(), "beta"); err != nil {
			t.Fatalf("Go API: %v", err)
		}
	})
}

// lazyVerifier is a custom IDTokenVerifier that checks no nonce at all and
// reports the token's claims, here a token without a nonce claim.
type lazyVerifier struct{ *tokensProvider }

func (l lazyVerifier) VerifyIDToken(context.Context, *http.Client, string, string) (oauth.Profile, error) {
	prof := l.profile
	prof.Claims = map[string]json.RawMessage{"sub": json.RawMessage(`"` + prof.Subject + `"`)}
	return prof, nil
}

// TestOAuthIDTokenNonce_CustomVerifierCannotSkipIt: a custom verifier that
// does not compare the nonce cannot let a token without one through on a
// nonce the caller fetched for themselves: the plugin reads the claim from
// Profile.Claims and refuses.
func TestOAuthIDTokenNonce_CustomVerifierCannotSkipIt(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		lazy := lazyVerifier{&tokensProvider{name: "lazy", profile: oauth.Profile{Subject: "lazy-1"}}}
		a := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(lazy)))
		b := &tokensBrowser{a: a}
		if _, err := b.idToken("lazy", oauth.IDTokenRequest{IDToken: "any"}); !errors.Is(err, oauth.ErrIDTokenInvalid) || p2Users(t, e) != 0 {
			t.Fatalf("a token without the nonce through a lazy verifier: %v", err)
		}
	})
}

// TestOAuthIDTokenNonce_TTLOption: WithIDTokenNonceTTL sets how long an
// issued nonce waits for its token, and a lifetime that is not positive
// fails auth.New naming the option.
func TestOAuthIDTokenNonce_TTLOption(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		s := newEdSigner(t)
		a := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(s.provider()), oauth.WithIDTokenNonceTTL(30*time.Minute)))
		b := &tokensBrowser{a: a}
		issued, err := oauthPlugin(t, a).IDTokenNonce(context.Background(), edProviderN)
		if err != nil || !issued.ExpiresAt.Equal(e.clock.Now().Add(30*time.Minute)) {
			t.Fatalf("nonce under a 30-minute lifetime = %+v, %v", issued, err)
		}
		e.clock.Advance(oauth.DefaultIDTokenNonceTTL + time.Minute)
		if _, err := b.idTokenAsIs(edProviderN, oauth.IDTokenRequest{IDToken: s.sign(t, "ann", map[string]any{"nonce": issued.Nonce}), Nonce: issued.Nonce}); err != nil {
			t.Fatalf("a nonce past the default lifetime but within the option's: %v", err)
		}
		late, err := oauthPlugin(t, a).IDTokenNonce(context.Background(), edProviderN)
		if err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(30*time.Minute + time.Second)
		if _, err := b.idTokenAsIs(edProviderN, oauth.IDTokenRequest{IDToken: s.sign(t, "ann", map[string]any{"nonce": late.Nonce, "jti": "late"}), Nonce: late.Nonce}); !errors.Is(err, oauth.ErrNonceInvalid) {
			t.Fatalf("a nonce past the option's lifetime: %v", err)
		}
		for _, d := range []time.Duration{0, -time.Second} {
			p := oauth.New(oauth.WithProviders(s.provider()), oauth.WithIDTokenNonceTTL(d))
			if _, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithPlugins(e.emailPlugin(), p)); err == nil || !strings.Contains(err.Error(), "oauth.WithIDTokenNonceTTL") {
				t.Fatalf("lifetime %s: %v", d, err)
			}
		}
	})
}
