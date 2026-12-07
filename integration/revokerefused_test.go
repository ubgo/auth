package integration

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"sync"
	"testing"

	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/auth/plugin/oauthprovider/storetest"
)

// The revoke loop: an app runs RevokeRefused every minute, so a person taken
// off a resource's list loses their refresh at once and their access at its
// expiry, without the operator naming them. The decision is asked once per
// client, person, resources and scopes; a resource filter, a batch size of
// one and a client's own token are covered too.
// ds:def id=testoauthprovider-revokerefusedloop-x3naja5e owner=@khanakia stability=stable
func TestOAuthProvider_RevokeRefusedLoop(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		l := newLists()
		x := newAccessEnv(t, e, oauthprovider.AccessRule(l.rule()))
		ctx := context.Background()
		agent, other := x.register(t), x.register(t)
		// Alice: one sign-in for docs, refreshed twice, so three live rows
		// (each access token lives on) share one decision.
		first := must[oauthprovider.TokenResponse](t)(x.exchange(agent, x.codeFor(t, x.token, agent, acmeDocs), ""))
		second := must[oauthprovider.TokenResponse](t)(x.refresh(agent, first.RefreshToken))
		aliceDocs := must[oauthprovider.TokenResponse](t)(x.refresh(agent, second.RefreshToken))
		bobDocs := must[oauthprovider.TokenResponse](t)(x.exchange(agent, x.codeFor(t, x.bobToken, agent, acmeDocs), ""))
		bobBilling := must[oauthprovider.TokenResponse](t)(x.exchange(agent, x.codeFor(t, x.bobToken, agent, acmeBilling), ""))
		bobOther := must[oauthprovider.TokenResponse](t)(x.exchange(other, x.codeFor(t, x.bobToken, other, acmeDocs), ""))
		own := must[oauthprovider.TokenResponse](t)(x.op.IssueTokens(ctx, oauthprovider.IssueRequest{GrantType: "urn:example:job", ClientID: agent.ClientID, Scopes: []string{acmeScope}, Resource: acmeDocs}))
		verify := func(name, token string, want error) {
			t.Helper()
			if _, err := x.op.VerifyAccessToken(ctx, token); !errors.Is(err, want) {
				t.Fatalf("%s: VerifyAccessToken = %v, want %v", name, err, want)
			}
		}

		res := must[oauthprovider.RevokeRefusedResult](t)(x.op.RevokeRefused(ctx, oauthprovider.RevokeRefusedRequest{}))
		if res.Checked != 6 || res.Revoked != 0 || len(res.Grants) != 0 {
			t.Fatalf("nobody refused: %+v; want 6 checked (the client's own token never), none revoked", res)
		}

		// Alice off docs, Bob off billing; a pass over docs only.
		l.set(acmeDocs, bobAddress)
		l.set(acmeBilling)
		asked := l.count()
		res = must[oauthprovider.RevokeRefusedResult](t)(x.op.RevokeRefused(ctx, oauthprovider.RevokeRefusedRequest{Resource: acmeDocs}))
		want := oauthprovider.RevokeRefusedResult{Checked: 5, Revoked: 3, ByResource: map[string]int64{acmeDocs: 3}, ByClient: map[string]int64{agent.ClientID: 3},
			Grants: []oauthprovider.RevokedGrant{{UserID: x.user.ID, ClientID: agent.ClientID, Resources: []string{acmeDocs}, Tokens: 3}}}
		if !reflect.DeepEqual(res, want) {
			t.Fatalf("docs pass = %+v, want %+v", res, want)
		}
		if n := l.count() - asked; n != 3 {
			t.Fatalf("the rule was asked %d times; want 3 (Alice once for her three rows, Bob once per client)", n)
		}
		if _, err := x.refresh(agent, aliceDocs.RefreshToken); !errors.Is(err, oauthprovider.ErrInvalidGrant) {
			t.Fatalf("Alice's refresh after the pass: %v", err)
		}
		verify("Bob's docs", bobDocs.AccessToken, nil)
		verify("Bob's docs at the other client", bobOther.AccessToken, nil)

		// Alice back on docs: her tokens stay revoked, not merely refused.
		l.set(acmeDocs, alice, bobAddress)
		for name, tok := range map[string]string{"first": first.AccessToken, "second": second.AccessToken, "third": aliceDocs.AccessToken} {
			verify("Alice's "+name+" docs token, allowed again", tok, oauthprovider.ErrInvalidToken)
		}

		// Every resource, one token per transaction.
		res = must[oauthprovider.RevokeRefusedResult](t)(x.op.RevokeRefused(ctx, oauthprovider.RevokeRefusedRequest{BatchSize: 1}))
		want = oauthprovider.RevokeRefusedResult{Checked: 3, Revoked: 1, ByResource: map[string]int64{acmeBilling: 1}, ByClient: map[string]int64{agent.ClientID: 1},
			Grants: []oauthprovider.RevokedGrant{{UserID: x.bob.ID, ClientID: agent.ClientID, Resources: []string{acmeBilling}, Tokens: 1}}}
		if !reflect.DeepEqual(res, want) {
			t.Fatalf("batched pass = %+v, want %+v", res, want)
		}
		l.set(acmeBilling, bobAddress)
		verify("Bob's billing, allowed again", bobBilling.AccessToken, oauthprovider.ErrInvalidToken)
		verify("Bob's docs", bobDocs.AccessToken, nil)
		verify("the client's own token", own.AccessToken, nil)

		res = must[oauthprovider.RevokeRefusedResult](t)(x.op.RevokeRefused(ctx, oauthprovider.RevokeRefusedRequest{}))
		if res.Checked != 2 || res.Revoked != 0 {
			t.Fatalf("a second pass = %+v; want Bob's two docs tokens checked, nothing revoked", res)
		}
	})
}

// The stale-token guard. An issuance for Alice is decided while she is
// allowed; before it stores its row, the operator takes her off docs and
// runs the revoke loop, which cannot see the row yet. The token is refused
// at every check while she stays off, and without the guard it comes back
// to life when she is let in again; RevokeRefused for her, called right
// before that change, revokes it for good. IssueTokens stands in for the
// racing refresh: it decides and then stores as a refresh does, outside a
// transaction, so the test can act inside the window on every engine.
// ds:def id=testoauthprovider-revokerefusedstaleguard-pwxx6nqh owner=@khanakia stability=stable
func TestOAuthProvider_RevokeRefusedStaleGuard(t *testing.T) {
	for _, guard := range []bool{false, true} {
		name := "without the guard the token comes back"
		if guard {
			name = "the guard revokes it"
		}
		t.Run(name, func(t *testing.T) {
			eachEngine(t, func(t *testing.T, e *env) {
				l := newLists()
				rule := l.rule()
				var inWindow func(ctx context.Context)
				x := newAccessEnv(t, e, oauthprovider.AccessRule(func(ctx context.Context, req oauthprovider.AccessRequest) error {
					err := rule(ctx, req)
					if w := inWindow; w != nil && req.Stage == oauthprovider.AccessStageIssueTokens {
						inWindow = nil
						w(ctx)
					}
					return err
				}))
				ctx := context.Background()
				agent := x.register(t)
				before := must[oauthprovider.TokenResponse](t)(x.exchange(agent, x.codeFor(t, x.token, agent, acmeDocs), ""))
				inWindow = func(ctx context.Context) {
					l.set(acmeDocs, bobAddress)
					res, err := x.op.RevokeRefused(ctx, oauthprovider.RevokeRefusedRequest{})
					if err != nil || res.Revoked != 1 {
						t.Fatalf("the revoke loop in the window = %+v, %v; want Alice's earlier token revoked", res, err)
					}
				}
				stale := must[oauthprovider.TokenResponse](t)(x.op.IssueTokens(ctx, oauthprovider.IssueRequest{GrantType: "urn:example:refresh", ClientID: agent.ClientID,
					UserID: x.user.ID, Scopes: []string{"offline_access", acmeScope}, Resource: acmeDocs}))
				if inWindow != nil || stale.RefreshToken == "" {
					t.Fatalf("the window was never reached or no refresh token: %+v", stale)
				}
				if _, err := x.op.VerifyAccessToken(ctx, stale.AccessToken); !errors.Is(err, oauthprovider.ErrInvalidToken) {
					t.Fatalf("the racing token while Alice is off docs: %v", err)
				}
				if guard {
					res := must[oauthprovider.RevokeRefusedResult](t)(x.op.RevokeRefused(ctx, oauthprovider.RevokeRefusedRequest{UserID: x.user.ID}))
					if res.Revoked != 1 || len(res.Grants) != 1 || res.Grants[0].UserID != x.user.ID {
						t.Fatalf("the guard = %+v; want the racing token revoked", res)
					}
				}
				l.set(acmeDocs, alice, bobAddress)
				_, verr := x.op.VerifyAccessToken(ctx, stale.AccessToken)
				_, rerr := x.refresh(agent, stale.RefreshToken)
				if guard && (!errors.Is(verr, oauthprovider.ErrInvalidToken) || !errors.Is(rerr, oauthprovider.ErrInvalidGrant)) {
					t.Fatalf("after the guard and the re-allow: access %v, refresh %v; want both refused", verr, rerr)
				}
				if !guard && (verr != nil || rerr != nil) {
					t.Fatalf("without the guard: access %v, refresh %v; the race should revive the token, or this test no longer reproduces it", verr, rerr)
				}
				if _, err := x.op.VerifyAccessToken(ctx, before.AccessToken); !errors.Is(err, oauthprovider.ErrInvalidToken) {
					t.Fatalf("the token revoked by the loop, allowed again: %v", err)
				}
			})
		})
	}
}

// An app keying its rules by client (ClientAccess with AllowListAccess):
// after Bob is taken off one client's list, RevokeRefused for that client
// finds him as the one who still holds a grant there and revokes it,
// leaving his grant at another client and Alice's alone. A token issued for
// no resource counts under "".
// ds:def id=testoauthprovider-revokerefusedclientaccess-x2qbpd5m owner=@khanakia stability=stable
func TestOAuthProvider_RevokeRefusedClientAccess(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		var mu sync.Mutex
		allow := map[string]oauthprovider.AllowList{}
		x := newAccessEnv(t, e, oauthprovider.ClientAccess(oauthprovider.AllowListAccess(func(_ context.Context, c oauthprovider.Client) (oauthprovider.AllowList, bool) {
			mu.Lock()
			defer mu.Unlock()
			v, ok := allow[c.ClientID]
			return v, ok
		})))
		set := func(clientID string, emails ...string) {
			mu.Lock()
			defer mu.Unlock()
			allow[clientID] = oauthprovider.AllowList{Emails: emails}
		}
		ctx := context.Background()
		hr, wiki := x.register(t), x.register(t)
		set(hr.ClientID, alice, bobAddress)
		set(wiki.ClientID, alice, bobAddress)
		aliceHR := must[oauthprovider.TokenResponse](t)(x.exchange(hr, x.codeFor(t, x.token, hr), ""))
		bobHR := must[oauthprovider.TokenResponse](t)(x.exchange(hr, x.codeFor(t, x.bobToken, hr, acmeDocs), ""))
		bobWiki := must[oauthprovider.TokenResponse](t)(x.exchange(wiki, x.codeFor(t, x.bobToken, wiki), ""))

		set(hr.ClientID, alice)
		res := must[oauthprovider.RevokeRefusedResult](t)(x.op.RevokeRefused(ctx, oauthprovider.RevokeRefusedRequest{ClientID: hr.ClientID}))
		want := oauthprovider.RevokeRefusedResult{Checked: 2, Revoked: 1, ByResource: map[string]int64{acmeDocs: 1}, ByClient: map[string]int64{hr.ClientID: 1},
			Grants: []oauthprovider.RevokedGrant{{UserID: x.bob.ID, ClientID: hr.ClientID, Resources: []string{acmeDocs}, Tokens: 1}}}
		if !reflect.DeepEqual(res, want) {
			t.Fatalf("pass at hr = %+v, want %+v", res, want)
		}
		if _, err := x.refresh(hr, bobHR.RefreshToken); !errors.Is(err, oauthprovider.ErrInvalidGrant) {
			t.Fatalf("Bob's refresh at hr: %v", err)
		}
		for name, tok := range map[string]string{"Alice at hr": aliceHR.AccessToken, "Bob at wiki": bobWiki.AccessToken} {
			if _, err := x.op.VerifyAccessToken(ctx, tok); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}

		set(wiki.ClientID, alice)
		res = must[oauthprovider.RevokeRefusedResult](t)(x.op.RevokeRefused(ctx, oauthprovider.RevokeRefusedRequest{}))
		if res.Revoked != 1 || !maps.Equal(res.ByResource, map[string]int64{"": 1}) || !maps.Equal(res.ByClient, map[string]int64{wiki.ClientID: 1}) {
			t.Fatalf("pass over every client = %+v; want Bob's token at wiki, issued for no resource", res)
		}
	})
}

// RevokeRefused refuses what it cannot do instead of reporting success: no
// rule to ask, or a store that cannot list live tokens.
func TestOAuthProvider_RevokeRefusedMisuse(t *testing.T) {
	t.Run("no rule", func(t *testing.T) {
		eachEngine(t, func(t *testing.T, e *env) {
			x := newAccessEnv(t, e)
			if _, err := x.op.RevokeRefused(context.Background(), oauthprovider.RevokeRefusedRequest{}); !errors.Is(err, oauthprovider.ErrNoAccessDecision) {
				t.Fatalf("no rule: %v", err)
			}
		})
	})
	t.Run("a store without LiveTokenLister", func(t *testing.T) {
		eachEngine(t, func(t *testing.T, e *env) {
			// Embedding the interface hides every method it does not name.
			old := struct{ oauthprovider.Store }{storetest.NewMemoryStore()}
			x := newAccessEnv(t, e, oauthprovider.AccessRule(newLists().rule()), oauthprovider.WithStore(old))
			if _, err := x.op.RevokeRefused(context.Background(), oauthprovider.RevokeRefusedRequest{}); !errors.Is(err, oauthprovider.ErrLiveTokensUnsupported) {
				t.Fatalf("a store without LiveTokens: %v", err)
			}
		})
	})
}

// Every database call of a RevokeRefused pass, failed in turn, reaches the
// caller; the batches committed before it stay revoked and are exactly the
// ones the result counts.
// ds:def id=testoauthprovider-revokerefusedfaults-kxpucrr3 owner=@khanakia stability=stable
func TestOAuthProvider_RevokeRefusedFaults(t *testing.T) {
	sweepFaults(t, func(t *testing.T, e *faultEnv) func(ctx context.Context) error {
		l := newLists()
		x := newAccessEnv(t, e.env, oauthprovider.AccessRule(l.rule()))
		agent := x.register(t)
		var toks []oauthprovider.TokenResponse
		for range 3 {
			toks = append(toks, must[oauthprovider.TokenResponse](t)(x.exchange(agent, x.codeFor(t, x.token, agent, acmeDocs), "")))
		}
		l.set(acmeDocs, bobAddress)
		return func(ctx context.Context) error {
			res, err := x.op.RevokeRefused(ctx, oauthprovider.RevokeRefusedRequest{BatchSize: 2})
			if err != nil {
				l.set(acmeDocs, alice, bobAddress)
				defer l.set(acmeDocs, bobAddress)
				var gone int64
				for _, tk := range toks {
					if _, verr := x.op.VerifyAccessToken(context.Background(), tk.AccessToken); verr != nil {
						gone++
					}
				}
				if gone != res.Revoked {
					t.Errorf("a failed pass reported %d revoked, %d are", res.Revoked, gone)
				}
			}
			return err
		}
	})
}
