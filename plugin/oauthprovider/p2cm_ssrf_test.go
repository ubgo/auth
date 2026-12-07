package oauthprovider

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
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

// A ResourceGuard missing Issuer or Audience refuses every request instead
// of accepting a token issued for another resource: verify fails, and the
// middleware answers 500 to a valid token for another audience and to one
// for its own, never reaching the handler, and logs the reason once (not
// per request). With both it accepts its own token and refuses the other
// resource's.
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
			if _, err := g.verify(context.Background(), tok); !errors.Is(err, ErrBadResourceGuard) {
				t.Errorf("%s: %v, want ErrBadResourceGuard", name, err)
			}
		}
		logs := &bytes.Buffer{}
		g.Logger = slog.New(slog.NewTextHandler(logs, nil))
		h := g.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatalf("%s: reached the handler", name)
		}))
		for _, tok := range []string{other, mine, other} {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusInternalServerError {
				t.Errorf("%s: middleware answered %d, want 500", name, rec.Code)
			}
		}
		if n := strings.Count(logs.String(), "ResourceGuard refuses every request"); n != 1 {
			t.Errorf("%s: logged %d times, want once:\n%s", name, n, logs)
		}
		if name != "no issuer" && !strings.Contains(logs.String(), "Audience is empty") {
			t.Errorf("%s: the log does not name the empty Audience:\n%s", name, logs)
		}
		if name != "no audience" && !strings.Contains(logs.String(), "Issuer is empty") {
			t.Errorf("%s: the log does not name the empty Issuer:\n%s", name, logs)
		}
	}
	g := ResourceGuard{Issuer: testIssuer, Audience: "https://api.example", Keys: lookup}
	if _, err := g.verify(context.Background(), mine); err != nil {
		t.Fatalf("own token: %v", err)
	}
	if _, err := g.verify(context.Background(), other); err == nil {
		t.Fatal("another resource's token accepted")
	}
}

// Validate reports every reason a guard cannot check tokens as its fields
// promise, each wrapping ErrBadResourceGuard, so a resource server can fail
// at start; a complete guard (keys, or introspection) is nil.
func TestResourceGuard_Validate(t *testing.T) {
	keys := func(string) (crypto.PublicKey, bool) { return nil, false }
	for name, tc := range map[string]struct {
		g    ResourceGuard
		want []string
	}{
		"no audience":       {ResourceGuard{Issuer: testIssuer, Keys: keys}, []string{"Audience is empty"}},
		"no issuer":         {ResourceGuard{Audience: "https://api.example", Keys: keys}, []string{"Issuer is empty"}},
		"neither":           {ResourceGuard{Keys: keys}, []string{"Issuer is empty", "Audience is empty"}},
		"nothing to verify": {ResourceGuard{Issuer: testIssuer, Audience: "https://api.example"}, []string{"neither Keys nor IntrospectURL"}},
		"force without url": {ResourceGuard{Issuer: testIssuer, Audience: "https://api.example", Keys: keys, Force: true}, []string{"Force needs IntrospectURL"}},
	} {
		err := tc.g.Validate()
		if !errors.Is(err, ErrBadResourceGuard) {
			t.Errorf("%s: %v, want ErrBadResourceGuard", name, err)
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: %q does not say %q", name, err, w)
			}
		}
	}
	for name, g := range map[string]ResourceGuard{
		"keys":       {Issuer: testIssuer, Audience: "https://api.example", Keys: keys},
		"introspect": {Issuer: testIssuer, Audience: "https://api.example", IntrospectURL: "https://login.example/oauth2/introspect", Force: true},
	} {
		if err := g.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
