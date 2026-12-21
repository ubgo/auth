package oidcclient

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// This file tests IDTokenVerifier, the resource server's check of an ID
// token an app's server forwards as a Bearer token. The login server here
// serves only discovery and a key set that a test can rotate.

// keyServer is a login server's discovery document and key set.
type keyServer struct {
	t       testing.TB
	srv     *httptest.Server
	clock   *testClock
	fetches atomic.Int32 // key set requests received
	down    atomic.Bool  // the key set answers 503

	mu   sync.Mutex
	kid  string
	alg  string
	keys []map[string]any
}

func newKeyServer(t testing.TB) *keyServer {
	ks := &keyServer{t: t, clock: newTestClock(), kid: "k1", alg: algRS256}
	ks.keys = []map[string]any{jwkOf(ks.kid, testKeys()[ks.alg])}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+wellKnownOpenID, func(w http.ResponseWriter, _ *http.Request) {
		iss := ks.srv.URL
		writeTestJSON(w, http.StatusOK, map[string]any{
			"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token", "jwks_uri": iss + "/jwks",
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		ks.fetches.Add(1)
		if ks.down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		ks.mu.Lock()
		keys := ks.keys
		ks.mu.Unlock()
		writeTestJSON(w, http.StatusOK, map[string]any{"keys": keys})
	})
	ks.srv = httptest.NewServer(mux)
	t.Cleanup(ks.srv.Close)
	return ks
}

// rotate publishes only the key of alg under kid, as a login server does
// when it retires its old key.
func (ks *keyServer) rotate(kid, alg string) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.kid, ks.alg = kid, alg
	ks.keys = []map[string]any{jwkOf(kid, testKeys()[alg])}
}

// claims are a valid ID token's members for client "app-a" (azp set).
func (ks *keyServer) claims() map[string]any {
	now := ks.clock.now()
	return map[string]any{
		"iss": ks.srv.URL, "sub": "user-alice", "aud": "app-a", "azp": "app-a", "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"email": "alice@example.com", "email_verified": true, "name": "Alice", "sid": "sid-1", "nonce": "from-the-sign-in",
		"groups": []string{"staff"},
	}
}

// mint signs claims with the published key; tamper edits header and
// claims first.
func (ks *keyServer) mint(tamper func(hdr, c map[string]any)) string {
	ks.mu.Lock()
	hdr := map[string]any{"alg": ks.alg, "kid": ks.kid, "typ": "JWT"}
	key := testKeys()[ks.alg]
	ks.mu.Unlock()
	c := ks.claims()
	if tamper != nil {
		tamper(hdr, c)
	}
	return signJWT(ks.t, hdr, c, key, nil)
}

func (ks *keyServer) verifier(t testing.TB, audiences ...string) *IDTokenVerifier {
	t.Helper()
	v, err := NewIDTokenVerifier(VerifierConfig{Issuer: ks.srv.URL, Audiences: audiences}, WithClock(ks.clock.now))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestIDTokenVerifier_Accepts: a valid ID token gives the person, the
// client it was issued to and every claim; the sign-in's nonce is not
// checked (the resource server has none).
func TestIDTokenVerifier_Accepts(t *testing.T) {
	ks := newKeyServer(t)
	got, err := ks.verifier(t, "app-a").Verify(t.Context(), ks.mint(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got.Subject != "user-alice" || got.Issuer != ks.srv.URL || got.Email != "alice@example.com" || !got.EmailVerified || got.Name != "Alice" ||
		got.ProviderSessionID != "sid-1" || got.AuthorizedParty != "app-a" || len(got.Audience) != 1 || got.Audience[0] != "app-a" {
		t.Fatalf("verified = %+v", got)
	}
	if groups, ok := got.Claims.Strings("groups"); !ok || len(groups) != 1 || groups[0] != "staff" {
		t.Fatalf("groups claim = %v %v", groups, ok)
	}
	if !got.ExpiresAt.Equal(ks.clock.now().Add(5*time.Minute)) || !got.IssuedAt.Equal(ks.clock.now()) {
		t.Fatalf("times = %v %v", got.IssuedAt, got.ExpiresAt)
	}
}

// TestIDTokenVerifier_Refuses: every token a resource server must not
// trust is ErrTokenInvalid, and the boundary cases it must accept are
// accepted. Each row changes one thing about an otherwise valid token.
func TestIDTokenVerifier_Refuses(t *testing.T) {
	ks := newKeyServer(t)
	v := ks.verifier(t, "app-a", "app-b")
	cases := []struct {
		name   string
		tamper func(hdr, c map[string]any)
		party  string // the AuthorizedParty when accepted; empty means refused
	}{
		{"valid", nil, "app-a"},
		{"no nonce", func(_, c map[string]any) { delete(c, "nonce") }, "app-a"},
		{"second accepted client", func(_, c map[string]any) { c["aud"], c["azp"] = "app-b", "app-b" }, "app-b"},
		{"one audience, no azp", func(_, c map[string]any) { delete(c, "azp") }, "app-a"},
		{"several audiences with azp", func(_, c map[string]any) { c["aud"] = []string{"app-a", "billing"} }, "app-a"},
		{"no typ", func(h, _ map[string]any) { delete(h, "typ") }, "app-a"},
		{"expired within leeway", func(_, c map[string]any) { c["exp"] = c["iat"].(int64) - 10 }, "app-a"},
		{"wrong audience", func(_, c map[string]any) { c["aud"], c["azp"] = "app-other", "app-other" }, ""},
		{"wrong audience, no azp", func(_, c map[string]any) { c["aud"] = "app-other"; delete(c, "azp") }, ""},
		{"azp not accepted", func(_, c map[string]any) { c["aud"], c["azp"] = []string{"app-a", "app-other"}, "app-other" }, ""},
		{"azp accepted but not an audience", func(_, c map[string]any) { c["aud"] = "app-other" }, ""},
		{"several audiences, no azp", func(_, c map[string]any) { c["aud"] = []string{"app-a", "app-b"}; delete(c, "azp") }, ""},
		{"no audience", func(_, c map[string]any) { delete(c, "aud"); delete(c, "azp") }, ""},
		{"wrong issuer", func(_, c map[string]any) { c["iss"] = "https://login.example.org" }, ""},
		{"issuer with trailing slash", func(_, c map[string]any) { c["iss"] = c["iss"].(string) + "/" }, ""},
		{"expired", func(_, c map[string]any) { c["exp"] = c["iat"].(int64) - 60 }, ""},
		{"no exp", func(_, c map[string]any) { delete(c, "exp") }, ""},
		{"no iat", func(_, c map[string]any) { delete(c, "iat") }, ""},
		{"iat in the future", func(_, c map[string]any) { c["iat"] = c["iat"].(int64) + 120 }, ""},
		{"nbf in the future", func(_, c map[string]any) { c["nbf"] = c["iat"].(int64) + 120 }, ""},
		{"no sub", func(_, c map[string]any) { delete(c, "sub") }, ""},
		{"typ at+jwt (an access token)", func(h, _ map[string]any) { h["typ"] = "at+jwt" }, ""},
		{"typ application/at+jwt", func(h, _ map[string]any) { h["typ"] = "application/AT+JWT" }, ""},
		{"typ logout+jwt", func(h, _ map[string]any) { h["typ"] = "logout+jwt" }, ""},
		{"a logout token without typ", func(h, c map[string]any) {
			delete(h, "typ")
			delete(c, "nonce")
			c["events"] = map[string]any{backchannelEvent: map[string]any{}}
			c["jti"] = "j1"
		}, ""},
		{"alg none", func(h, _ map[string]any) { h["alg"] = "none" }, ""},
		{"alg HS256", func(h, _ map[string]any) { h["alg"] = "HS256" }, ""},
		{"alg EdDSA on the RSA key", func(h, _ map[string]any) { h["alg"] = algEdDSA }, ""},
		{"unknown kid", func(h, _ map[string]any) { h["kid"] = "k-other" }, ""},
		{"crit header", func(h, _ map[string]any) { h["crit"] = []string{"exp"} }, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := v.Verify(t.Context(), ks.mint(tc.tamper))
			if tc.party != "" {
				if err != nil || got.AuthorizedParty != tc.party {
					t.Fatalf("Verify = %+v, %v; want accepted for %s", got, err, tc.party)
				}
				return
			}
			if !errors.Is(err, ErrTokenInvalid) {
				t.Fatalf("Verify err = %v; want ErrTokenInvalid", err)
			}
		})
	}
}

// TestIDTokenVerifier_BadSignature: a token whose payload was changed after
// signing, and anything that is not a compact JWS, is ErrTokenInvalid.
func TestIDTokenVerifier_BadSignature(t *testing.T) {
	ks := newKeyServer(t)
	v := ks.verifier(t, "app-a")
	alice := strings.Split(ks.mint(nil), ".")
	bob := strings.Split(ks.mint(func(_, c map[string]any) { c["sub"] = "user-bob" }), ".")
	for name, tok := range map[string]string{
		"payload swapped":     alice[0] + "." + bob[1] + "." + alice[2],
		"signature removed":   alice[0] + "." + alice[1] + ".",
		"two segments":        alice[0] + "." + alice[1],
		"padded base64":       alice[0] + "=." + alice[1] + "." + alice[2],
		"empty":               "",
		"not a token at all":  "hello",
		"header not JSON":     b64([]byte("x")) + "." + alice[1] + "." + alice[2],
		"payload not object":  alice[0] + "." + b64([]byte("[]")) + "." + alice[2],
		"signature of bob's":  alice[0] + "." + alice[1] + "." + bob[2],
		"four segments":       strings.Join(append(alice, "x"), "."),
		"space inside":        alice[0] + " ." + alice[1] + "." + alice[2],
		"other key, same kid": signJWT(t, map[string]any{"alg": algES256, "kid": "k1"}, ks.claims(), testKeys()[algES256], nil),
	} {
		if _, err := v.Verify(t.Context(), tok); !errors.Is(err, ErrTokenInvalid) {
			t.Errorf("%s: err = %v; want ErrTokenInvalid", name, err)
		}
	}
}

// TestIDTokenVerifier_KeyRotation: a token signed with a key the verifier
// has not seen refetches the key set, at most once a minute, so a login
// server's key rotation needs no restart and forged kids cannot make the
// verifier hammer the server.
func TestIDTokenVerifier_KeyRotation(t *testing.T) {
	ks := newKeyServer(t)
	v := ks.verifier(t, "app-a")
	if _, err := v.Verify(t.Context(), ks.mint(nil)); err != nil {
		t.Fatal(err)
	}
	if n := ks.fetches.Load(); n != 1 {
		t.Fatalf("key set fetched %d times; want 1", n)
	}
	ks.rotate("k2", algEdDSA)
	rotated := ks.mint(nil)
	if _, err := v.Verify(t.Context(), rotated); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("within a minute of the last fetch: err = %v; want ErrTokenInvalid", err)
	}
	if n := ks.fetches.Load(); n != 1 {
		t.Fatalf("key set fetched %d times within a minute; want 1", n)
	}
	ks.clock.advance(jwksMinRefresh + time.Second)
	rotated = ks.mint(nil)
	if _, err := v.Verify(t.Context(), rotated); err != nil {
		t.Fatalf("after a minute: %v", err)
	}
	if n := ks.fetches.Load(); n != 2 {
		t.Fatalf("key set fetched %d times; want 2", n)
	}
	// The retired key is gone from the set, so its tokens are refused.
	ks.rotate("k1", algRS256)
	ks.rotate("k2", algEdDSA)
	old := signJWT(t, map[string]any{"alg": algRS256, "kid": "k1"}, ks.claims(), testKeys()[algRS256], nil)
	if _, err := v.Verify(t.Context(), old); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("retired key: err = %v; want ErrTokenInvalid", err)
	}
}

// TestIDTokenVerifier_Unavailable: a key set that cannot be read is
// ErrProviderUnavailable, never ErrTokenInvalid, so an API answers 503 and
// not "signed out".
func TestIDTokenVerifier_Unavailable(t *testing.T) {
	ks := newKeyServer(t)
	ks.down.Store(true)
	_, err := ks.verifier(t, "app-a").Verify(t.Context(), ks.mint(nil))
	if !errors.Is(err, ErrProviderUnavailable) || errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("err = %v; want ErrProviderUnavailable only", err)
	}
}

// TestIDTokenVerifier_Config: every mistake is refused at start-up, naming
// the field.
func TestIDTokenVerifier_Config(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg  VerifierConfig
		opts []Option
		want error
		text string
	}{
		"no audiences":        {VerifierConfig{Issuer: "https://login.example.com"}, nil, ErrInvalidConfig, "Audiences"},
		"an empty audience":   {VerifierConfig{Issuer: "https://login.example.com", Audiences: []string{"app-a", ""}}, nil, ErrInvalidConfig, "Audiences"},
		"no issuer":           {VerifierConfig{Audiences: []string{"app-a"}}, nil, ErrInvalidConfig, "Issuer"},
		"http issuer":         {VerifierConfig{Issuer: "http://login.example.com", Audiences: []string{"app-a"}}, nil, ErrInvalidConfig, "Issuer"},
		"skew too large":      {VerifierConfig{Issuer: "https://login.example.com", Audiences: []string{"app-a"}}, []Option{WithClockSkew(time.Hour)}, ErrInvalidConfig, "WithClockSkew"},
		"nil HTTP client":     {VerifierConfig{Issuer: "https://login.example.com", Audiences: []string{"app-a"}}, []Option{WithHTTPClient(nil)}, ErrNilOption, "WithHTTPClient"},
		"discovery of others": {VerifierConfig{Issuer: "https://login.example.com", Audiences: []string{"app-a"}}, []Option{WithDiscovery(ProviderMetadata{Issuer: "https://login.example.org"})}, ErrInvalidConfig, "issuer"},
	} {
		_, err := NewIDTokenVerifier(tc.cfg, tc.opts...)
		if !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.text) {
			t.Errorf("%s: err = %v; want %v naming %s", name, err, tc.want, tc.text)
		}
	}
	// The audiences are copied: changing the caller's slice later changes nothing.
	ks := newKeyServer(t)
	aud := []string{"app-a"}
	v, err := NewIDTokenVerifier(VerifierConfig{Issuer: ks.srv.URL, Audiences: aud}, WithClock(ks.clock.now))
	if err != nil {
		t.Fatal(err)
	}
	aud[0] = "app-other"
	if _, err := v.Verify(t.Context(), ks.mint(nil)); err != nil {
		t.Fatalf("after the caller changed its slice: %v", err)
	}
}

// TestIDTokenVerifier_Require: the middleware lets through exactly the
// requests Verify accepts and answers the rest as RFC 6750 says.
func TestIDTokenVerifier_Require(t *testing.T) {
	ks := newKeyServer(t)
	v := ks.verifier(t, "app-a")
	h := v.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := VerifiedIDTokenFrom(r.Context())
		if !ok {
			t.Error("VerifiedIDTokenFrom: no token inside Require")
		}
		_, _ = w.Write([]byte(got.Subject))
	}))
	good := ks.mint(nil)
	cases := []struct {
		name      string
		headers   []string
		status    int
		challenge string
		body      string
	}{
		{"valid", []string{"Bearer " + good}, http.StatusOK, "", "user-alice"},
		{"scheme in lower case", []string{"bearer " + good}, http.StatusOK, "", "user-alice"},
		{"no header", nil, http.StatusUnauthorized, "Bearer", `{"error":"invalid_token"}`},
		{"Basic scheme", []string{"Basic " + good}, http.StatusUnauthorized, `Bearer error="invalid_token"`, `{"error":"invalid_token"}`},
		{"no token", []string{"Bearer "}, http.StatusUnauthorized, `Bearer error="invalid_token"`, `{"error":"invalid_token"}`},
		{"two spaces", []string{"Bearer  " + good}, http.StatusUnauthorized, `Bearer error="invalid_token"`, `{"error":"invalid_token"}`},
		{"two headers", []string{"Bearer " + good, "Bearer " + good}, http.StatusUnauthorized, `Bearer error="invalid_token"`, `{"error":"invalid_token"}`},
		{"an access token", []string{"Bearer " + ks.mint(func(h, _ map[string]any) { h["typ"] = "at+jwt" })}, http.StatusUnauthorized, `Bearer error="invalid_token"`, `{"error":"invalid_token"}`},
		{"another app's token", []string{"Bearer " + ks.mint(func(_, c map[string]any) { c["aud"], c["azp"] = "app-other", "app-other" })}, http.StatusUnauthorized, `Bearer error="invalid_token"`, `{"error":"invalid_token"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/orders", nil)
			for _, v := range tc.headers {
				r.Header.Add(headerAuthorization, v)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || w.Header().Get(headerWWWAuthenticate) != tc.challenge || strings.TrimSpace(w.Body.String()) != tc.body {
				t.Fatalf("got %d %q %q; want %d %q %q", w.Code, w.Header().Get(headerWWWAuthenticate), w.Body.String(), tc.status, tc.challenge, tc.body)
			}
			if tc.status != http.StatusOK && w.Header().Get(headerCacheControl) != cacheNoStore {
				t.Fatalf("refusal is cacheable: %q", w.Header().Get(headerCacheControl))
			}
		})
	}
	// The login server's keys cannot be read: 503, not 401.
	down := newKeyServer(t)
	down.down.Store(true)
	r := httptest.NewRequest(http.MethodGet, "/api/orders", nil)
	r.Header.Set(headerAuthorization, "Bearer "+down.mint(nil))
	w := httptest.NewRecorder()
	down.verifier(t, "app-a").Require(http.NotFoundHandler()).ServeHTTP(w, r)
	var body bearerBody
	if w.Code != http.StatusServiceUnavailable || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != errorUnavailable {
		t.Fatalf("down: %d %q", w.Code, w.Body.String())
	}
	if _, ok := VerifiedIDTokenFrom(r.Context()); ok {
		t.Fatal("VerifiedIDTokenFrom outside Require returned a token")
	}
}

// TestIDToken_RefusesOtherTokenKinds: the Client's own ID token check (a
// refresh carries no nonce) refuses an access token typed at+jwt and a
// logout token, whose claims otherwise pass every ID token check.
func TestIDToken_RefusesOtherTokenKinds(t *testing.T) {
	f := newFixture(t, algEdDSA)
	logout := f.op.logoutToken("alice", "sid-alice", nil)
	untypedLogout := signJWT(t, map[string]any{"alg": algEdDSA, "kid": f.op.kid}, map[string]any{
		"iss": f.op.issuer(), "aud": f.op.clientID, "sub": "alice", "iat": f.clock.now().Unix(), "exp": f.clock.now().Add(time.Minute).Unix(),
		"jti": "j1", "events": map[string]any{backchannelEvent: map[string]any{}},
	}, testKeys()[algEdDSA], nil)
	f.op.set(func(op *testOP) { op.tamperID = func(h, _ map[string]any) { h["typ"] = "at+jwt" } })
	access := f.op.idToken("alice", "", "sid-alice", "")
	for name, tok := range map[string]string{"logout token": logout, "logout token without typ": untypedLogout, "access token": access} {
		if _, err := f.c.provider.verifyIDToken(t.Context(), tok, idTokenCheck{subject: "alice"}); !errors.Is(err, ErrTokenInvalid) {
			t.Errorf("%s: err = %v; want ErrTokenInvalid", name, err)
		}
	}
}
