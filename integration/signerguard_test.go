package integration

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/jwt"
	"github.com/ubgo/auth/plugin/oauthprovider"
)

// TestOAuthProvider_SignerServesNoTokenRoute: a jwt plugin that signs the
// provider's ID tokens and still serves its token routes is refused at
// auth.New (ErrSignerServesTokens), since any signed-in user could mint a
// JWT under the ID-token key there; with jwt.SignOnly() the provider starts,
// /auth/jwt/token answers 404 to a signed-in user and the provider still
// publishes the keys; AllowSignerRoutes keeps the routes on purpose.
func TestOAuthProvider_SignerServesNoTokenRoute(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		build := func(jwtOpts []jwt.Option, opts ...oauthprovider.Option) (*auth.Auth, error) {
			_, key, _ := ed25519.GenerateKey(rand.Reader)
			jw := jwt.New(append([]jwt.Option{jwt.WithSigningKey(key), jwt.Issuer(testBaseURL)}, jwtOpts...)...)
			op := oauthprovider.New(jw, append([]oauthprovider.Option{oauthprovider.Issuer(testBaseURL), oauthprovider.LoginPage("/login")}, opts...)...)
			return auth.New(e.withDB(), auth.WithBaseURL(testBaseURL), auth.WithPlugins(e.emailPlugin(), e.passwordPlugin(), jw, op))
		}
		for name, jwtOpts := range map[string][]jwt.Option{
			"plain":       nil,
			"remote jwks": {jwt.RemoteJWKS("https://keys.example.com/jwks")},
		} {
			if _, err := build(jwtOpts); !errors.Is(err, oauthprovider.ErrSignerServesTokens) || !strings.Contains(err.Error(), string(jwt.EndpointToken)) {
				t.Fatalf("%s: a signer serving its token route: %v", name, err)
			}
		}
		if _, err := build(nil, oauthprovider.AllowSignerRoutes()); err != nil {
			t.Fatalf("AllowSignerRoutes: %v", err)
		}

		o := newOPEnv(t, e) // its jwt plugin is SignOnly
		h := authhttp.Handler(o.a, authhttp.Prefix("/auth"))
		r := httptest.NewRequest(http.MethodPost, "/auth/jwt/token", strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", testBaseURL)
		r.Header.Set("Authorization", "Bearer "+o.token.Reveal())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("POST /auth/jwt/token for a signed-in user = %d, want 404", rec.Code)
		}
		keys := httptest.NewRecorder()
		o.op.Handler().ServeHTTP(keys, httptest.NewRequest(http.MethodGet, "/oauth2/jwks", nil))
		if keys.Code != http.StatusOK || !strings.Contains(keys.Body.String(), `"keys"`) {
			t.Fatalf("provider jwks = %d %s", keys.Code, keys.Body.String())
		}
	})
}
