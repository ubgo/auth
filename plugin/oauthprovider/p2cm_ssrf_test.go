package oauthprovider

import (
	"context"
	"crypto"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/jwt"
)

// A client's backchannel_logout_uri cannot point the provider into its own
// network: registration refuses http (even on loopback), localhost and
// literal non-public addresses, and the default delivery client refuses a
// non-public address after DNS, so a POST to a loopback server never
// arrives. AllowPrivateBackchannel restores both for local development.
func TestBackchannel_PublicAddressesOnly(t *testing.T) {
	p := &Plugin{scopes: []string{ScopeOpenID}, grantTypes: []string{GrantAuthorizationCode}}
	meta := func(u string) ClientMetadata {
		return ClientMetadata{Name: "x", RedirectURIs: []string{"https://rp.example/cb"}, BackchannelLogoutURI: u}
	}
	for _, u := range []string{"http://127.0.0.1:6379/x", "http://localhost:8500/v1/agent", "https://localhost/x", "https://api.localhost./x",
		"https://10.0.0.5/admin", "https://169.254.169.254/latest", "https://[64:ff9b::a9fe:a9fe]/x", "https://[::1]/x", "http://rp.example/bc"} {
		if _, err := p.checkMetadata(meta(u)); !errors.Is(err, ErrInvalidClientMetadata) {
			t.Errorf("registration accepted %s: %v", u, err)
		}
	}
	if _, err := p.checkMetadata(meta("https://rp.example/bc")); err != nil {
		t.Fatalf("a public https URI: %v", err)
	}
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	p.backchannelTimeout = time.Second
	err := p.PostBackchannelLogout(context.Background(), BackchannelLogout{URI: srv.URL + "/internal", LogoutToken: "t"})
	if !errors.Is(err, auth.ErrNonPublicAddress) || hits.Load() != 0 {
		t.Fatalf("default delivery to loopback: %v, %d requests arrived", err, hits.Load())
	}
	open := &Plugin{scopes: []string{ScopeOpenID}, grantTypes: []string{GrantAuthorizationCode}, privateBackchannel: true, backchannelTimeout: time.Second}
	if _, err := open.checkMetadata(meta("http://127.0.0.1:6379/x")); err != nil {
		t.Fatalf("AllowPrivateBackchannel registration: %v", err)
	}
	if err := open.PostBackchannelLogout(context.Background(), BackchannelLogout{URI: srv.URL + "/internal", LogoutToken: "t"}); err != nil || hits.Load() != 1 {
		t.Fatalf("AllowPrivateBackchannel delivery: %v, %d", err, hits.Load())
	}
}

// A ResourceGuard missing Issuer or Audience refuses every token instead
// of accepting one issued for another resource; with both it accepts its
// own and refuses the other resource's.
func TestResourceGuard_FailsClosedWithoutIssuerAndAudience(t *testing.T) {
	_, j := wired(t, nil)
	sign := func(aud string) string {
		tok, err := j.Sign(context.Background(), jwt.SignRequest{Subject: "alice", Audience: []string{aud}, TTL: time.Minute, Type: AccessTokenType, Claims: map[string]any{"scope": "read"}})
		if err != nil {
			t.Fatal(err)
		}
		return tok.Token
	}
	keys := jwt.KeysFromJWKS(j.PublicKeys())
	lookup := func(kid string) (crypto.PublicKey, bool) { k, ok := keys[kid]; return k, ok }
	other, mine := sign("https://other-api.example"), sign("https://api.example")
	for name, g := range map[string]ResourceGuard{
		"no audience": {Issuer: testIssuer, Keys: lookup},
		"no issuer":   {Audience: "https://api.example", Keys: lookup},
		"neither":     {Keys: lookup},
	} {
		for _, tok := range []string{other, mine} {
			if _, err := g.verify(context.Background(), tok); !errors.Is(err, errGuardIncomplete) {
				t.Errorf("%s: %v, want errGuardIncomplete", name, err)
			}
		}
	}
	g := ResourceGuard{Issuer: testIssuer, Audience: "https://api.example", Keys: lookup}
	if _, err := g.verify(context.Background(), mine); err != nil {
		t.Fatalf("own token: %v", err)
	}
	if _, err := g.verify(context.Background(), other); err == nil {
		t.Fatal("another resource's token accepted")
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer "+other)
	ResourceGuard{Issuer: testIssuer, Keys: lookup}.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("reached the handler")
	})).ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("middleware without Audience: %d", rec.Code)
	}
}
