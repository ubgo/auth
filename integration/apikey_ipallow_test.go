package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/apikey"
)

// Addresses of the allowlist tests: the service's own servers sit in
// 203.0.113.0/24 and 2001:db8:a::/48; the other addresses are elsewhere.
const (
	ipAllowedV4 = "203.0.113.20"
	ipAllowedV6 = "2001:db8:a::20"
	ipOtherV4   = "198.51.100.9"
	ipOtherV6   = "2001:db8:b::9"
)

// ipServers is the allowlist of the service's servers.
var ipServers = []string{"203.0.113.0/24", "2001:db8:a::/48"}

// ipAt is a context for Verify whose request comes from ip.
func ipAt(a *auth.Auth, ip string) context.Context {
	return a.WithRequest(context.Background(), auth.Request{Transport: auth.TransportHTTP, Client: auth.Client{IP: ip}})
}

// TestAPIKeyIPAllow_Normalised: entries are CIDRs or addresses of either
// family, stored masked, single addresses as /32 or /128, mapped IPv4 as
// IPv4, sorted and once; a bad entry or too many is apikey.bad_cidr naming
// the entry, from Go and from the client operations alike.
func TestAPIKeyIPAllow_Normalised(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		a, ak, up := r6Keyed(t, e, apikey.Scopes("read"))
		bg := context.Background()
		made := must[apikey.CreateResult](t)(ak.CreateFor(bg, up.User.ID, apikey.CreateRequest{Name: "svc", AllowedCIDRs: []string{
			"203.0.113.5", " 2001:db8:a::1/48 ", "203.0.113.5/32", "::ffff:198.51.100.0/120", "2001:db8::7", "10.1.2.3/8",
		}}, apikey.Limits{}))
		want := []string{"10.0.0.0/8", "198.51.100.0/24", "2001:db8::7/128", "2001:db8:a::/48", "203.0.113.5/32"}
		if !slices.Equal(made.Key.AllowedCIDRs, want) {
			t.Fatalf("created list = %v, want %v", made.Key.AllowedCIDRs, want)
		}
		if got := must[apikey.Key](t)(ak.GetFor(bg, up.User.ID, made.Key.ID)); !slices.Equal(got.AllowedCIDRs, want) {
			t.Fatalf("stored list = %v, want %v", got.AllowedCIDRs, want)
		}
		plain := must[apikey.CreateResult](t)(ak.CreateFor(bg, up.User.ID, apikey.CreateRequest{Name: "any"}, apikey.Limits{}))
		if plain.Key.AllowedCIDRs == nil || len(plain.Key.AllowedCIDRs) != 0 {
			t.Fatalf("a key without a list = %#v", plain.Key.AllowedCIDRs)
		}
		for _, bad := range []string{"office", "203.0.113.0/33", "fe80::1%eth0", "::ffff:1.2.3.0/90", ""} {
			_, err := ak.CreateFor(bg, up.User.ID, apikey.CreateRequest{AllowedCIDRs: []string{"203.0.113.1", bad}}, apikey.Limits{})
			if !errors.Is(err, apikey.ErrBadCIDR) || !strings.Contains(auth.ErrorOf(err).Message, fmt.Sprintf("%q", bad)) {
				t.Errorf("%q: %v (message %q), want apikey.bad_cidr naming it", bad, err, auth.ErrorOf(err).Message)
			}
		}
		many := make([]string, apikey.MaxAllowedCIDRs+1)
		for i := range many {
			many[i] = fmt.Sprintf("10.0.%d.%d", i/250, i%250)
		}
		if _, err := ak.CreateFor(bg, up.User.ID, apikey.CreateRequest{AllowedCIDRs: many}, apikey.Limits{}); !errors.Is(err, apikey.ErrBadCIDR) {
			t.Fatalf("%d entries: %v", len(many), err)
		}
		if _, err := ak.CreateFor(bg, up.User.ID, apikey.CreateRequest{Name: "full", AllowedCIDRs: many[:apikey.MaxAllowedCIDRs]}, apikey.Limits{}); err != nil {
			t.Fatalf("%d entries: %v", apikey.MaxAllowedCIDRs, err)
		}
		// The client operations take the list too: it only narrows the key.
		ctx := request(a, up.Token)
		mine := must[apikey.CreateResult](t)(ak.Create(ctx, apikey.CreateRequest{Name: "client", AllowedCIDRs: []string{"203.0.113.9"}}))
		if !slices.Equal(mine.Key.AllowedCIDRs, []string{"203.0.113.9/32"}) {
			t.Fatalf("client create = %v", mine.Key.AllowedCIDRs)
		}
		if _, err := ak.Create(ctx, apikey.CreateRequest{AllowedCIDRs: []string{"x"}}); !errors.Is(err, apikey.ErrBadCIDR) {
			t.Fatalf("client create, bad entry: %v", err)
		}
		cleared := must[apikey.Key](t)(ak.Update(ctx, apikey.UpdateRequest{ID: mine.Key.ID, AllowedCIDRs: &[]string{}}))
		if len(cleared.AllowedCIDRs) != 0 {
			t.Fatalf("client update clear = %v", cleared.AllowedCIDRs)
		}
		if _, err := ak.Update(ctx, apikey.UpdateRequest{ID: mine.Key.ID, AllowedCIDRs: &[]string{"203.0.113.0/40"}}); !errors.Is(err, apikey.ErrBadCIDR) {
			t.Fatalf("client update, bad entry: %v", err)
		}
	})
}

// TestAPIKeyIPAllow_Bearer: over HTTP a key with a list works from an
// address inside it (IPv4 and IPv6) and answers 403 apikey.ip_not_allowed
// from any other, by default and under DistinctErrors alike; a key without a
// list works from anywhere.
func TestAPIKeyIPAllow_Bearer(t *testing.T) {
	for _, distinct := range []bool{false, true} {
		t.Run(fmt.Sprintf("distinct=%v", distinct), func(t *testing.T) {
			eachEngine(t, func(t *testing.T, e *env) {
				opts := []apikey.Option{apikey.Scopes("read")}
				if distinct {
					opts = append(opts, apikey.DistinctErrors())
				}
				a, ak, up := r6Keyed(t, e, opts...)
				bg := context.Background()
				fenced := must[apikey.CreateResult](t)(ak.CreateFor(bg, up.User.ID, apikey.CreateRequest{Name: "svc", AllowedCIDRs: ipServers}, apikey.Limits{}))
				open := must[apikey.CreateResult](t)(ak.CreateFor(bg, up.User.ID, apikey.CreateRequest{Name: "any"}, apikey.Limits{}))
				app := authhttp.Middleware(a)(authhttp.RequireUser(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})))
				call := func(secret, ip string) (int, string) {
					req := httptest.NewRequest(http.MethodGet, "/orders", nil)
					req.RemoteAddr = ipPort(ip)
					req.Header.Set("Authorization", "Bearer "+secret)
					rec := httptest.NewRecorder()
					app.ServeHTTP(rec, req)
					var body struct {
						Error struct {
							Code string `json:"code"`
						} `json:"error"`
					}
					_ = json.Unmarshal(rec.Body.Bytes(), &body)
					return rec.Code, body.Error.Code
				}
				for _, c := range []struct {
					secret, ip string
					code       int
				}{
					{fenced.Secret, ipAllowedV4, http.StatusOK},
					{fenced.Secret, ipAllowedV6, http.StatusOK},
					{fenced.Secret, ipOtherV4, http.StatusForbidden},
					{fenced.Secret, ipOtherV6, http.StatusForbidden},
					{open.Secret, ipOtherV4, http.StatusOK},
					{open.Secret, ipOtherV6, http.StatusOK},
				} {
					code, errCode := call(c.secret, c.ip)
					if code != c.code || (c.code == http.StatusForbidden && errCode != apikey.ErrIPNotAllowed.Code) {
						t.Errorf("key %s from %s: %d %s, want %d", c.secret[:8], c.ip, code, errCode, c.code)
					}
				}
			})
		})
	}
}

// ipPort is ip as a RemoteAddr.
func ipPort(ip string) string {
	if strings.Contains(ip, ":") {
		return "[" + ip + "]:4000"
	}
	return ip + ":4000"
}

// TestAPIKeyIPAllow_CountersUntouched: a refused address spends nothing:
// the quota and the rate-limit window stay as they were, however often it
// tries, and the key still serves its own servers its whole budget.
func TestAPIKeyIPAllow_CountersUntouched(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		a, ak, up := r6Keyed(t, e, apikey.Scopes("read"))
		bg := context.Background()
		made := must[apikey.CreateResult](t)(ak.CreateFor(bg, up.User.ID, apikey.CreateRequest{Name: "svc", AllowedCIDRs: ipServers},
			apikey.Limits{Remaining: intPtr(2), RateMax: 2, RateWindow: time.Hour}))
		for range 5 {
			v := must[apikey.Verification](t)(ak.Verify(ipAt(a, ipOtherV4), made.Secret))
			if v.Valid || !errors.Is(v.Reason, apikey.ErrIPNotAllowed) {
				t.Fatalf("from elsewhere: %+v", v)
			}
		}
		k := must[apikey.Key](t)(ak.GetFor(bg, up.User.ID, made.Key.ID))
		if k.Limits.Remaining == nil || *k.Limits.Remaining != 2 || k.LastUsedAt != nil {
			t.Fatalf("after refused uses: remaining %v, last used %v", k.Limits.Remaining, k.LastUsedAt)
		}
		for i := range 2 {
			if v := must[apikey.Verification](t)(ak.Verify(ipAt(a, ipAllowedV4), made.Secret)); !v.Valid {
				t.Fatalf("use %d from its own server: %+v", i+1, v)
			}
		}
		if v := must[apikey.Verification](t)(ak.Verify(ipAt(a, ipAllowedV4), made.Secret)); v.Valid {
			t.Fatal("the budget did not run out after two uses")
		}
	})
}

// intPtr is a pointer to n.
func intPtr(n int) *int { return &n }

// TestAPIKeyIPAllow_VerifyAddress: Verify takes the address of the request
// in its context; WithClientIP wins over it; no address, or one that does
// not parse, is refused when the key has a list (fail closed); a key
// without a list needs none. VerifyFor and VerifyPermissions check it too.
func TestAPIKeyIPAllow_VerifyAddress(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		a, ak, up := r6Keyed(t, e, apikey.Scopes("read"))
		bg := context.Background()
		fenced := must[apikey.CreateResult](t)(ak.CreateFor(bg, up.User.ID, apikey.CreateRequest{Name: "svc", AllowedCIDRs: ipServers}, apikey.Limits{}))
		open := must[apikey.CreateResult](t)(ak.CreateFor(bg, up.User.ID, apikey.CreateRequest{Name: "any"}, apikey.Limits{}))
		for _, c := range []struct {
			name  string
			ctx   context.Context
			valid bool
		}{
			{"request inside", ipAt(a, ipAllowedV4), true},
			{"request inside, v6", ipAt(a, ipAllowedV6), true},
			{"request inside, mapped", ipAt(a, "::ffff:"+ipAllowedV4), true},
			{"request outside", ipAt(a, ipOtherV4), false},
			{"no request", bg, false},
			{"request without an address", ipAt(a, ""), false},
			{"request with no address", ipAt(a, "unknown"), false},
			{"WithClientIP inside", apikey.WithClientIP(bg, ipAllowedV6), true},
			{"WithClientIP with a port", apikey.WithClientIP(bg, ipAllowedV4+":443"), true},
			{"WithClientIP wins over an outside request", apikey.WithClientIP(ipAt(a, ipOtherV4), ipAllowedV4), true},
			{"WithClientIP outside wins over an inside request", apikey.WithClientIP(ipAt(a, ipAllowedV4), ipOtherV4), false},
			{"WithClientIP garbage", apikey.WithClientIP(ipAt(a, ipAllowedV4), "garbage"), false},
		} {
			v := must[apikey.Verification](t)(ak.Verify(c.ctx, fenced.Secret))
			if v.Valid != c.valid || (!c.valid && !errors.Is(v.Reason, apikey.ErrIPNotAllowed)) {
				t.Errorf("%s: %+v, want valid %v", c.name, v, c.valid)
			}
			if v := must[apikey.Verification](t)(ak.Verify(c.ctx, open.Secret)); !v.Valid {
				t.Errorf("%s, key without a list: %+v", c.name, v)
			}
		}
		if v := must[apikey.Verification](t)(ak.VerifyFor(ipAt(a, ipOtherV4), apikey.DefaultConfig, fenced.Secret)); v.Valid || !errors.Is(v.Reason, apikey.ErrIPNotAllowed) {
			t.Fatalf("VerifyFor from elsewhere: %+v", v)
		}
		if v := must[apikey.Verification](t)(ak.VerifyFor(ipAt(a, ipAllowedV4), apikey.DefaultConfig, fenced.Secret)); !v.Valid {
			t.Fatalf("VerifyFor from inside: %+v", v)
		}
		if v := must[apikey.Verification](t)(ak.VerifyPermissions(ipAt(a, ipOtherV4), fenced.Secret, nil)); v.Valid || !errors.Is(v.Reason, apikey.ErrIPNotAllowed) {
			t.Fatalf("VerifyPermissions from elsewhere: %+v", v)
		}
	})
}

// TestAPIKeyIPAllow_UpdateAndCache: UpdateFor sets, keeps (nil) and clears
// (empty) the list; a cached key carries its list, and an update reaches the
// next use through the dropped cache entry.
func TestAPIKeyIPAllow_UpdateAndCache(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		a, ak, up := r6Keyed(t, e, apikey.Scopes("read"), apikey.WithCache(apikey.NewMemoryCacheAt(e.clock.Now), 10*time.Minute))
		bg := context.Background()
		made := must[apikey.CreateResult](t)(ak.CreateFor(bg, up.User.ID, apikey.CreateRequest{Name: "svc"}, apikey.Limits{}))
		valid := func(ip string) bool {
			return must[apikey.Verification](t)(ak.Verify(ipAt(a, ip), made.Secret)).Valid
		}
		if !valid(ipOtherV4) {
			t.Fatal("no list: refused")
		}
		k := must[apikey.Key](t)(ak.UpdateFor(bg, up.User.ID, apikey.UpdateRequest{ID: made.Key.ID, AllowedCIDRs: &[]string{"203.0.113.0/24"}}))
		if !slices.Equal(k.AllowedCIDRs, []string{"203.0.113.0/24"}) {
			t.Fatalf("set = %v", k.AllowedCIDRs)
		}
		if valid(ipOtherV4) || !valid(ipAllowedV4) {
			t.Fatal("the set list is not applied")
		}
		// From the cache now: still fenced.
		if valid(ipOtherV4) || !valid(ipAllowedV4) {
			t.Fatal("a cached key lost its list")
		}
		name := "renamed"
		k = must[apikey.Key](t)(ak.UpdateFor(bg, up.User.ID, apikey.UpdateRequest{ID: made.Key.ID, Name: &name}))
		if !slices.Equal(k.AllowedCIDRs, []string{"203.0.113.0/24"}) {
			t.Fatalf("an update without the field changed the list: %v", k.AllowedCIDRs)
		}
		if _, err := ak.UpdateFor(bg, up.User.ID, apikey.UpdateRequest{ID: made.Key.ID, AllowedCIDRs: &[]string{"nope"}}); !errors.Is(err, apikey.ErrBadCIDR) {
			t.Fatalf("a bad update: %v", err)
		}
		k = must[apikey.Key](t)(ak.UpdateFor(bg, up.User.ID, apikey.UpdateRequest{ID: made.Key.ID, AllowedCIDRs: &[]string{}}))
		if len(k.AllowedCIDRs) != 0 || !valid(ipOtherV4) {
			t.Fatalf("clear = %v", k.AllowedCIDRs)
		}
		if _, err := ak.UpdateFor(bg, up.User.ID, apikey.UpdateRequest{ID: made.Key.ID, AllowedCIDRs: nil}); !errors.Is(err, apikey.ErrNoChanges) {
			t.Fatalf("nothing to update: %v", err)
		}
	})
}

// TestAPIKeyIPAllow_LastUsedIP: the address of a use is recorded with
// last_used_at; within the minute a use from the same address writes
// nothing, a use from another address writes at once; under StampEveryUse
// every use writes it.
func TestAPIKeyIPAllow_LastUsedIP(t *testing.T) {
	for _, every := range []bool{false, true} {
		t.Run(fmt.Sprintf("stampEveryUse=%v", every), func(t *testing.T) {
			eachEngine(t, func(t *testing.T, e *env) {
				opts := []apikey.Option{apikey.Scopes("read")}
				if every {
					opts = append(opts, apikey.StampEveryUse())
				}
				a, ak, up := r6Keyed(t, e, opts...)
				bg := context.Background()
				made := must[apikey.CreateResult](t)(ak.CreateFor(bg, up.User.ID, apikey.CreateRequest{Name: "svc"}, apikey.Limits{}))
				use := func(ip string) apikey.Key {
					t.Helper()
					if v := must[apikey.Verification](t)(ak.Verify(ipAt(a, ip), made.Secret)); !v.Valid {
						t.Fatalf("use from %s: %+v", ip, v)
					}
					return must[apikey.Key](t)(ak.GetFor(bg, up.User.ID, made.Key.ID))
				}
				if k := must[apikey.Key](t)(ak.GetFor(bg, up.User.ID, made.Key.ID)); k.LastUsedIP != "" {
					t.Fatalf("a new key's last address = %q", k.LastUsedIP)
				}
				first := use(ipAllowedV4)
				if first.LastUsedIP != ipAllowedV4 || first.LastUsedAt == nil {
					t.Fatalf("first use: %q at %v", first.LastUsedIP, first.LastUsedAt)
				}
				e.clock.Advance(10 * time.Second)
				same := use(ipAllowedV4)
				if moved := !same.LastUsedAt.Equal(*first.LastUsedAt); moved != every {
					t.Fatalf("the same address within the minute: last used %v -> %v", first.LastUsedAt, same.LastUsedAt)
				}
				e.clock.Advance(10 * time.Second)
				other := use(ipAllowedV6)
				if other.LastUsedIP != ipAllowedV6 || other.LastUsedAt.Equal(*first.LastUsedAt) {
					t.Fatalf("another address within the minute: %q at %v", other.LastUsedIP, other.LastUsedAt)
				}
				// A use with no known address leaves the stored one.
				e.clock.Advance(2 * time.Minute)
				if v := must[apikey.Verification](t)(ak.Verify(bg, made.Secret)); !v.Valid {
					t.Fatalf("a use without an address: %+v", v)
				}
				if k := must[apikey.Key](t)(ak.GetFor(bg, up.User.ID, made.Key.ID)); k.LastUsedIP != ipAllowedV6 || !k.LastUsedAt.After(*other.LastUsedAt) {
					t.Fatalf("after a use without an address: %q at %v", k.LastUsedIP, k.LastUsedAt)
				}
			})
		})
	}
}

// TestAPIKeyIPAllow_OrganizationKey: an organization-owned key with a list
// verifies through Verify with WithClientIP from inside it and is refused
// from elsewhere, counters untouched.
func TestAPIKeyIPAllow_OrganizationKey(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		w := r36Setup(t, e)
		made := must[apikey.CreateResult](t)(w.ak.Create(w.alice, apikey.CreateRequest{Config: "org", Name: "ci", OrganizationID: w.org.ID, AllowedCIDRs: ipServers}))
		if !slices.Equal(made.Key.AllowedCIDRs, []string{"2001:db8:a::/48", "203.0.113.0/24"}) {
			t.Fatalf("org key list = %v", made.Key.AllowedCIDRs)
		}
		bg := context.Background()
		if v := must[apikey.Verification](t)(w.ak.Verify(apikey.WithClientIP(bg, ipOtherV6), made.Secret)); v.Valid || !errors.Is(v.Reason, apikey.ErrIPNotAllowed) {
			t.Fatalf("org key from elsewhere: %+v", v)
		}
		if v := must[apikey.Verification](t)(w.ak.Verify(bg, made.Secret)); v.Valid || !errors.Is(v.Reason, apikey.ErrIPNotAllowed) {
			t.Fatalf("org key without an address: %+v", v)
		}
		v := must[apikey.Verification](t)(w.ak.Verify(apikey.WithClientIP(bg, ipAllowedV6), made.Secret))
		if !v.Valid || v.OrganizationID != w.org.ID || v.Key.LastUsedIP != "" {
			t.Fatalf("org key from inside: %+v", v)
		}
		k := must[apikey.Key](t)(w.ak.GetFor(bg, w.aliceID, made.Key.ID))
		if k.LastUsedIP != ipAllowedV6 {
			t.Fatalf("org key last address = %q", k.LastUsedIP)
		}
		// The organization's members change the list like any other field.
		k = must[apikey.Key](t)(w.ak.Update(w.alice, apikey.UpdateRequest{ID: made.Key.ID, AllowedCIDRs: &[]string{ipOtherV6}}))
		if !slices.Equal(k.AllowedCIDRs, []string{ipOtherV6 + "/128"}) {
			t.Fatalf("org key update = %v", k.AllowedCIDRs)
		}
		if v := must[apikey.Verification](t)(w.ak.Verify(apikey.WithClientIP(bg, ipOtherV6), made.Secret)); !v.Valid {
			t.Fatalf("org key from its new address: %+v", v)
		}
	})
}
