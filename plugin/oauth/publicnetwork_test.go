package oauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ubgo/auth"
)

// fakeIssuer is an OpenID Connect issuer on this machine (loopback, a
// non-public address): discovery, token, userinfo, key set and revocation.
// hits counts every request it answered, so a test can show the guard
// refused before a byte reached it.
func fakeIssuer(t *testing.T, tls bool) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": srv.URL, "authorization_endpoint": srv.URL + "/authorize", "token_endpoint": srv.URL + "/token",
			"userinfo_endpoint": srv.URL + "/userinfo", "jwks_uri": srv.URL + "/jwks", "revocation_endpoint": srv.URL + "/revoke",
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "refresh_token": "rt", "expires_in": 3600})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": "u1", "email": "alice@example.com", "email_verified": true})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"keys":[]}`)) })
	mux.HandleFunc("/revoke", func(http.ResponseWriter, *http.Request) {})
	counted := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); mux.ServeHTTP(w, r) })
	if tls {
		srv = httptest.NewTLSServer(counted)
	} else {
		srv = httptest.NewServer(counted)
	}
	t.Cleanup(srv.Close)
	return srv, &hits
}

// An owner-set issuer that is, or resolves to, an internal address is
// refused at the connect under PublicNetworkOnly, and nothing reaches it.
// Without the option the same issuer is reached, which shows the fake is
// live and that the option is what refuses it.
func TestPublicNetworkOnly_InternalIssuerIsRefused(t *testing.T) {
	srv, hits := fakeIssuer(t, true)
	ctx := context.Background()

	open := New(WithHTTPClient(srv.Client()))
	if err := OIDC("corp", srv.URL, "cid", "sec").Discover(ctx, open.hc); err != nil || hits.Load() != 1 {
		t.Fatalf("without the option the loopback issuer must be reached: %v, %d hits", err, hits.Load())
	}

	guarded := New(WithHTTPClient(srv.Client()), PublicNetworkOnly())
	if err := guarded.OptionErr(); err != nil {
		t.Fatal(err)
	}
	port := srv.URL[strings.LastIndex(srv.URL, ":"):]
	for _, issuer := range []string{
		srv.URL,                        // 127.0.0.1
		"https://localhost" + port,     // a name that resolves to loopback
		"https://169.254.169.254",      // the cloud metadata address
		"https://10.0.0.5",             // RFC 1918
		"https://[::ffff:10.0.0.5]",    // the same written as IPv6
		"https://[64:ff9b::a9fe:a9fe]", // NAT64 of 169.254.169.254
		"https://100.64.0.1",           // carrier-grade NAT
		"https://[fd00::1]",            // IPv6 unique local
	} {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := OIDC("corp", issuer, "cid", "sec").Discover(cctx, guarded.hc)
		cancel()
		if !errors.Is(err, auth.ErrNonPublicAddress) {
			t.Errorf("%s: %v, want auth.ErrNonPublicAddress", issuer, err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("the guard let %d requests reach the issuer", hits.Load()-1)
	}
}

// Under PublicNetworkOnly a plain-http issuer is refused before any
// connection, even one the address check would let through.
func TestPublicNetworkOnly_PlainHTTPIsRefused(t *testing.T) {
	srv, hits := fakeIssuer(t, false)
	p := New(PublicNetworkOnly())
	for _, issuer := range []string{srv.URL, "http://login.example.com"} {
		if err := OIDC("corp", issuer, "cid", "sec").Discover(context.Background(), p.hc); !errors.Is(err, ErrInsecureProviderURL) {
			t.Errorf("%s: %v, want ErrInsecureProviderURL", issuer, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("a plain-http issuer was reached %d times", hits.Load())
	}
}

// Every server-side call of an OIDC provider goes through the guard, not
// discovery alone: a discovery document read from a public address may name
// token, userinfo, key-set and revocation endpoints on an internal one.
func TestPublicNetworkOnly_EveryProviderCall(t *testing.T) {
	srv, hits := fakeIssuer(t, true)
	o := OIDC("corp", srv.URL, "cid", "sec")
	// The document as a public issuer could serve it: every endpoint on the
	// internal fake. Set directly, as if discovery had passed.
	o.oauth = o.build(discoveryDoc{
		Issuer: srv.URL, AuthorizationEndpoint: srv.URL + "/authorize", TokenEndpoint: srv.URL + "/token",
		UserinfoEndpoint: srv.URL + "/userinfo", JWKSURI: srv.URL + "/jwks", RevocationEndpoint: srv.URL + "/revoke",
	})
	p := New(WithHTTPClient(srv.Client()), PublicNetworkOnly())
	ctx := context.Background()
	// A well-formed header naming a key, so the verifier fetches the key set.
	idToken := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"k1"}`)) + ".e30.c2ln"
	calls := map[string]func() error{
		"token": func() error {
			_, err := o.Exchange(ctx, p.hc, "code", "verifier", "https://app.example.com/cb")
			return err
		},
		"userinfo":   func() error { _, err := o.FetchProfileWith(ctx, p.hc, TokenSet{AccessToken: "at"}); return err },
		"refresh":    func() error { _, err := o.Refresh(ctx, p.hc, "rt"); return err },
		"revocation": func() error { return o.Revoke(ctx, p.hc, TokenSet{AccessToken: "at", RefreshToken: "rt"}) },
		"key set":    func() error { _, err := o.VerifyIDToken(ctx, p.hc, idToken, "n"); return err },
	}
	for name, call := range calls {
		if err := call(); !errors.Is(err, auth.ErrNonPublicAddress) {
			t.Errorf("%s: %v, want auth.ErrNonPublicAddress", name, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("the guard let %d requests reach the internal endpoints", hits.Load())
	}
}

// The guard keeps the app's client settings, never changes the app's client,
// works in either option order, and refuses a client it cannot guard.
func TestPublicNetworkOnly_ClientHandling(t *testing.T) {
	app := &http.Client{Timeout: 3 * time.Second}
	for _, p := range []*Plugin{New(WithHTTPClient(app), PublicNetworkOnly()), New(PublicNetworkOnly(), WithHTTPClient(app))} {
		if err := p.OptionErr(); err != nil {
			t.Fatal(err)
		}
		if p.hc.Timeout != 3*time.Second || p.hc.CheckRedirect == nil {
			t.Fatalf("timeout %v, redirect policy kept %v", p.hc.Timeout, p.hc.CheckRedirect != nil)
		}
		if _, ok := p.hc.Transport.(httpsOnly); !ok {
			t.Fatalf("transport %T is not guarded", p.hc.Transport)
		}
	}
	if app.Transport != nil || app.CheckRedirect != nil {
		t.Fatal("the app's client was changed")
	}
	if p := New(PublicNetworkOnly()); p.hc.Timeout != DefaultHTTPTimeout {
		t.Fatalf("default client timeout %v", p.hc.Timeout)
	}
	custom := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("unused") })}
	if err := New(WithHTTPClient(custom), PublicNetworkOnly()).OptionErr(); !errors.Is(err, auth.ErrUnguardableTransport) {
		t.Fatalf("custom transport: %v, want auth.ErrUnguardableTransport", err)
	}
	tlsDialer := &http.Client{Transport: &http.Transport{DialTLSContext: http.DefaultTransport.(*http.Transport).DialContext}}
	if err := New(WithHTTPClient(tlsDialer), PublicNetworkOnly()).OptionErr(); !errors.Is(err, auth.ErrUnguardableTransport) {
		t.Fatalf("own TLS dialer: %v, want auth.ErrUnguardableTransport", err)
	}
}

// roundTripFunc is an http.RoundTripper from a function.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
