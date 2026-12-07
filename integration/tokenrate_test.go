package integration

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/jwt"
	"github.com/ubgo/auth/plugin/oauthprovider"
)

// ccRequest is a client_credentials token request with the given secret.
func ccRequest(reg oauthprovider.Registration, secret string) oauthprovider.TokenRequest {
	return oauthprovider.TokenRequest{GrantType: "client_credentials", Scope: "api:read", ClientID: reg.ClientID, ClientSecret: secret, ClientAuthMethod: oauthprovider.AuthMethodBasic}
}

// newM2MEnv is a provider with one client_credentials client.
func newM2MEnv(t *testing.T, e *env, authOpts []auth.Option, opts ...oauthprovider.Option) (opEnv, oauthprovider.Registration) {
	t.Helper()
	opts = append([]oauthprovider.Option{oauthprovider.Scopes("openid", "profile", "email", "offline_access", "api:read")}, opts...)
	o := newOPEnvWith(t, e, authOpts, opts...)
	reg := o.client(t, oauthprovider.ClientSpec{ClientCredentialsScopes: []string{"api:read"}, ClientMetadata: oauthprovider.ClientMetadata{GrantTypes: []string{"client_credentials"}}})
	return o, reg
}

// TestOAuthProvider_TokenRateFitsAServer: the token endpoint's default
// per-address limit is 300 a minute, so one app server redeeming tokens
// for many users is not refused at the 21st request as it was under the
// former 20; the 301st in the window is refused, and the next window is
// open again.
func TestOAuthProvider_TokenRateFitsAServer(t *testing.T) {
	if got := oauthprovider.DefaultRateLimits[oauthprovider.EndpointToken]; got != 300 {
		t.Fatalf("token default = %d, want 300", got)
	}
	eachEngine(t, func(t *testing.T, e *env) {
		o, reg := newM2MEnv(t, e, nil)
		server := fromIP(o.a, "198.51.100.10")
		for i := range 300 {
			if _, err := o.op.Token(server, ccRequest(reg, reg.Secret)); err != nil {
				t.Fatalf("request %d from one server: %v", i+1, err)
			}
		}
		if _, err := o.op.Token(server, ccRequest(reg, reg.Secret)); !errors.Is(err, auth.ErrRateLimited) {
			t.Fatalf("request 301: %v, want rate_limited", err)
		}
		e.clock.Advance(time.Minute)
		if _, err := o.op.Token(server, ccRequest(reg, reg.Secret)); err != nil {
			t.Fatalf("next window: %v", err)
		}
	})
}

// TestOAuthProvider_ClientAuthFailureLimit: failed client authentications
// are counted per address (an IPv6 address by its /64), and once an address
// has made DefaultClientAuthFailures, every client authentication from it is
// refused for the window, the right secret included, at the token,
// introspection and revocation endpoints. Another address is not affected,
// a server with the right secret never counts, and the window ends the
// refusal.
func TestOAuthProvider_ClientAuthFailureLimit(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		o, reg := newM2MEnv(t, e, nil)
		good := fromIP(o.a, "198.51.100.10")
		for range 40 {
			if _, err := o.op.Token(good, ccRequest(reg, reg.Secret)); err != nil {
				t.Fatalf("right secret: %v", err)
			}
		}
		attacker := fromIP(o.a, "2001:db8:aa:bb::1")
		for i := range oauthprovider.DefaultClientAuthFailures {
			if _, err := o.op.Token(attacker, ccRequest(reg, "ubos_guess")); !errors.Is(err, oauthprovider.ErrInvalidClient) {
				t.Fatalf("guess %d: %v, want invalid_client", i+1, err)
			}
		}
		// The same /64, another address in it: the right secret is refused
		// too, so a lucky guess past the limit learns nothing.
		sameBlock := fromIP(o.a, "2001:db8:aa:bb:ffff::2")
		if _, err := o.op.Token(sameBlock, ccRequest(reg, reg.Secret)); !errors.Is(err, auth.ErrRateLimited) {
			t.Fatalf("right secret past the limit: %v, want rate_limited", err)
		}
		if _, err := o.op.Introspect(sameBlock, oauthprovider.IntrospectRequest{Token: "x", ClientID: reg.ClientID, ClientSecret: reg.Secret, ClientAuthMethod: oauthprovider.AuthMethodBasic}); !errors.Is(err, auth.ErrRateLimited) {
			t.Fatalf("introspect past the limit: %v", err)
		}
		if err := o.op.Revoke(sameBlock, oauthprovider.RevokeRequest{Token: "x", ClientID: reg.ClientID, ClientSecret: reg.Secret, ClientAuthMethod: oauthprovider.AuthMethodBasic}); !errors.Is(err, auth.ErrRateLimited) {
			t.Fatalf("revoke past the limit: %v", err)
		}
		if _, err := o.op.Token(good, ccRequest(reg, reg.Secret)); err != nil {
			t.Fatalf("another address: %v", err)
		}
		e.clock.Advance(oauthprovider.DefaultClientAuthFailureWindow)
		if _, err := o.op.Token(sameBlock, ccRequest(reg, reg.Secret)); err != nil {
			t.Fatalf("next window: %v", err)
		}
	})
}

// TestOAuthProvider_ClientAuthFailureLimitFollowsIPv6Prefix: failures are
// counted per address grouped as the app's ByIP rules group it
// (auth.WithIPv6Prefix through auth.Auth.RateAddressKey). Under a /48 a
// guesser moving to another /64 of its site meets the same counter; under
// IPv6PrefixBits another address of the /64 has its own.
func TestOAuthProvider_ClientAuthFailureLimitFollowsIPv6Prefix(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		o, reg := newM2MEnv(t, e, []auth.Option{auth.WithIPv6Prefix(48)}, oauthprovider.ClientAuthFailureLimit(2, time.Minute))
		for range 2 {
			if _, err := o.op.Token(fromIP(o.a, "2001:db8:aa:1::1"), ccRequest(reg, "ubos_guess")); !errors.Is(err, oauthprovider.ErrInvalidClient) {
				t.Fatalf("within 2: %v", err)
			}
		}
		if _, err := o.op.Token(fromIP(o.a, "2001:db8:aa:2::1"), ccRequest(reg, reg.Secret)); !errors.Is(err, auth.ErrRateLimited) {
			t.Fatalf("WithIPv6Prefix(48): another /64 of the same /48 past the limit: %v, want rate_limited", err)
		}
		if _, err := o.op.Token(fromIP(o.a, "2001:db8:ab:1::1"), ccRequest(reg, reg.Secret)); err != nil {
			t.Fatalf("WithIPv6Prefix(48): another /48: %v", err)
		}
	})
	eachEngine(t, func(t *testing.T, e *env) {
		o, reg := newM2MEnv(t, e, []auth.Option{auth.WithIPv6Prefix(auth.IPv6PrefixBits)}, oauthprovider.ClientAuthFailureLimit(2, time.Minute))
		for range 2 {
			if _, err := o.op.Token(fromIP(o.a, "2001:db8:aa:1::1"), ccRequest(reg, "ubos_guess")); !errors.Is(err, oauthprovider.ErrInvalidClient) {
				t.Fatalf("within 2: %v", err)
			}
		}
		if _, err := o.op.Token(fromIP(o.a, "2001:db8:aa:1::2"), ccRequest(reg, reg.Secret)); err != nil {
			t.Fatalf("WithIPv6Prefix(IPv6PrefixBits): another address of the /64 has its own counter: %v", err)
		}
	})
}

// TestOAuthProvider_ClientAuthFailureLimitOptions: the limit is an option
// that cannot be switched off with 0, and a rate store that cannot read a
// count leaves the guard off and the token endpoint at its former 20 a
// minute, with a warning.
func TestOAuthProvider_ClientAuthFailureLimitOptions(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		o, reg := newM2MEnv(t, e, nil, oauthprovider.ClientAuthFailureLimit(2, time.Minute))
		ip := fromIP(o.a, "192.0.2.50")
		for range 2 {
			if _, err := o.op.Token(ip, ccRequest(reg, "ubos_guess")); !errors.Is(err, oauthprovider.ErrInvalidClient) {
				t.Fatalf("within 2: %v", err)
			}
		}
		if _, err := o.op.Token(ip, ccRequest(reg, reg.Secret)); !errors.Is(err, auth.ErrRateLimited) {
			t.Fatalf("past 2: %v", err)
		}

		for _, bad := range []oauthprovider.Option{oauthprovider.ClientAuthFailureLimit(0, time.Minute), oauthprovider.ClientAuthFailureLimit(5, 0)} {
			_, key, _ := ed25519.GenerateKey(rand.Reader)
			jw := jwt.New(jwt.WithSigningKey(key), jwt.Issuer(testBaseURL), jwt.SignOnly())
			op := oauthprovider.New(jw, oauthprovider.Issuer(testBaseURL), oauthprovider.LoginPage("/login"), bad)
			if _, err := auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithPlugins(e.emailPlugin(), e.passwordPlugin(), jw, op)); err == nil || !strings.Contains(err.Error(), "ClientAuthFailureLimit") {
				t.Fatalf("a limit that switches the guard off: %v", err)
			}
		}

		logs := &syncBuffer{}
		store := hitCounter{auth.NewMemoryRateStore(e.clock.Now)}
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		jw := jwt.New(jwt.WithSigningKey(key), jwt.Issuer(testBaseURL), jwt.SignOnly())
		op2 := oauthprovider.New(jw, oauthprovider.Issuer(testBaseURL), oauthprovider.LoginPage("/login"), oauthprovider.Scopes("openid", "api:read"))
		a2 := e.newAuth(t, []auth.Option{auth.WithRateStore(store), auth.WithLogger(slog.New(slog.NewTextHandler(logs, nil)))}, e.emailPlugin(), e.passwordPlugin(), jw, op2)
		reg2 := must[oauthprovider.Registration](t)(op2.CreateClient(context.Background(), oauthprovider.ClientSpec{ClientCredentialsScopes: []string{"api:read"}, ClientMetadata: oauthprovider.ClientMetadata{Name: "M2M", RedirectURIs: []string{opRedirect}, GrantTypes: []string{"client_credentials"}}}))
		if !strings.Contains(logs.String(), "not an auth.RatePeeker") {
			t.Fatalf("no warning: %s", logs.String())
		}
		server := fromIP(a2, "198.51.100.20")
		for i := range 20 {
			if _, err := op2.Token(server, ccRequest(reg2, reg2.Secret)); err != nil {
				t.Fatalf("request %d without a peeker: %v", i+1, err)
			}
		}
		if _, err := op2.Token(server, ccRequest(reg2, reg2.Secret)); !errors.Is(err, auth.ErrRateLimited) {
			t.Fatalf("request 21 without a peeker: %v, want the former limit", err)
		}
	})
}

// hitCounter is a rate store that counts but cannot read a count without
// adding to it (not an auth.RatePeeker).
type hitCounter struct{ s auth.RateStore }

func (h hitCounter) Hit(ctx context.Context, key string, window time.Duration) (int, error) {
	return h.s.Hit(ctx, key, window)
}
