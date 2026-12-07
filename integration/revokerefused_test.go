package integration

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strings"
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

// scriptedDecision is an access rule a test scripts: while a script is set,
// each decision takes the next answer from it; with none, everyone is let on.
type scriptedDecision struct {
	mu   sync.Mutex
	next []error
	on   bool
}

// script sets the answers of the next decisions, in order.
func (s *scriptedDecision) script(answers ...error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next, s.on = answers, true
}

// off lets everyone on again.
func (s *scriptedDecision) off() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next, s.on = nil, false
}

// decide is the next scripted answer, nil when no script is set.
func (s *scriptedDecision) decide() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.on {
		return nil
	}
	if len(s.next) == 0 {
		return errors.New("an unscripted decision")
	}
	answer := s.next[0]
	s.next = s.next[1:]
	return answer
}

// A rule that could not decide revokes nothing: RevokeRefused rolls the
// batch back, a definite refusal decided earlier in the same batch included,
// and returns an error wrapping ErrUndecided with the batches committed
// before it counted. A rule's plain error (neither ErrNoAccess nor
// ErrUndecided) is read the same way; only ErrNoAccess revokes. The same
// holds for ClientAccess. The order of the two decisions follows the token
// ids, so the script answers by position: the first decision refuses, the
// second cannot decide.
//
//ds:def id=testoauthprovider-revokerefusedundecided-7qn2wk4d owner=@khanakia stability=stable
func TestOAuthProvider_RevokeRefusedUndecided(t *testing.T) {
	directoryDown := fmt.Errorf("directory lookup timed out: %w", oauthprovider.ErrUndecided)
	t.Run("AccessRule", func(t *testing.T) {
		eachEngine(t, func(t *testing.T, e *env) {
			s := &scriptedDecision{}
			x := newAccessEnv(t, e, oauthprovider.AccessRule(func(context.Context, oauthprovider.AccessRequest) error { return s.decide() }))
			ctx := context.Background()
			agent := x.register(t)
			toks := []string{
				must[oauthprovider.TokenResponse](t)(x.exchange(agent, x.codeFor(t, x.token, agent, acmeDocs), "")).AccessToken,
				must[oauthprovider.TokenResponse](t)(x.exchange(agent, x.codeFor(t, x.bobToken, agent, acmeDocs), "")).AccessToken,
			}
			live := func() int {
				t.Helper()
				n := 0
				for _, tk := range toks {
					if _, err := x.op.VerifyAccessToken(ctx, tk); err == nil {
						n++
					}
				}
				return n
			}
			pass := func(batch int, answers ...error) (oauthprovider.RevokeRefusedResult, error) {
				s.script(answers...)
				defer s.off()
				return x.op.RevokeRefused(ctx, oauthprovider.RevokeRefusedRequest{BatchSize: batch})
			}

			// One batch: the refusal decided first is rolled back with it.
			res, err := pass(0, oauthprovider.ErrNoAccess, directoryDown)
			if !errors.Is(err, oauthprovider.ErrUndecided) || res.Revoked != 0 || res.Checked != 0 {
				t.Fatalf("undecided in the only batch = %+v, %v; want ErrUndecided and nothing revoked", res, err)
			}
			if n := live(); n != 2 {
				t.Fatalf("after an undecided batch %d of 2 tokens are live, want both", n)
			}

			// Batches of one: the first commits its refusal, the second is
			// undecided; the result counts the committed one.
			res, err = pass(1, oauthprovider.ErrNoAccess, directoryDown)
			if !errors.Is(err, oauthprovider.ErrUndecided) || res.Revoked != 1 || res.Checked != 1 {
				t.Fatalf("undecided in the second batch = %+v, %v; want ErrUndecided and the first batch's one revoke", res, err)
			}
			if n := live(); n != 1 {
				t.Fatalf("after one committed refusal %d tokens are live, want 1", n)
			}

			// A plain error is not a refusal either.
			res, err = pass(0, errors.New("directory unreachable"))
			if !errors.Is(err, oauthprovider.ErrUndecided) || !strings.Contains(err.Error(), "directory unreachable") || res.Revoked != 0 {
				t.Fatalf("a plain error = %+v, %v; want ErrUndecided naming it and nothing revoked", res, err)
			}
			if n := live(); n != 1 {
				t.Fatalf("after a plain error %d tokens are live, want 1", n)
			}

			// A definite refusal, wrapped, revokes.
			res, err = pass(0, fmt.Errorf("banned: %w", oauthprovider.ErrNoAccess))
			if err != nil || res.Revoked != 1 {
				t.Fatalf("a definite refusal = %+v, %v; want the last token revoked", res, err)
			}
			if n := live(); n != 0 {
				t.Fatalf("after the refusal %d tokens are live", n)
			}
		})
	})
	t.Run("ClientAccess", func(t *testing.T) {
		eachEngine(t, func(t *testing.T, e *env) {
			s := &scriptedDecision{}
			x := newAccessEnv(t, e, oauthprovider.ClientAccess(func(context.Context, oauthprovider.Client, oauthprovider.AccessUser) error { return s.decide() }))
			ctx := context.Background()
			agent := x.register(t)
			tok := must[oauthprovider.TokenResponse](t)(x.exchange(agent, x.codeFor(t, x.token, agent, acmeDocs), "")).AccessToken
			s.script(directoryDown)
			res, err := x.op.RevokeRefused(ctx, oauthprovider.RevokeRefusedRequest{})
			s.off()
			if !errors.Is(err, oauthprovider.ErrUndecided) || res.Revoked != 0 {
				t.Fatalf("ClientAccess undecided = %+v, %v; want ErrUndecided and nothing revoked", res, err)
			}
			if _, err := x.op.VerifyAccessToken(ctx, tok); err != nil {
				t.Fatalf("the token after an undecided pass: %v", err)
			}
			s.script(oauthprovider.ErrNoAccess)
			res, err = x.op.RevokeRefused(ctx, oauthprovider.RevokeRefusedRequest{})
			s.off()
			if err != nil || res.Revoked != 1 {
				t.Fatalf("ClientAccess refusal = %+v, %v; want the token revoked", res, err)
			}
			if _, err := x.op.VerifyAccessToken(ctx, tok); !errors.Is(err, oauthprovider.ErrInvalidToken) {
				t.Fatalf("the token after the refusal: %v", err)
			}
		})
	})
}

// RevokeOnRuleError restores the old reading for a rule that refuses with
// errors of its own: a plain error revokes in RevokeRefused, as before
// ErrUndecided existed, while ErrUndecided still rolls the batch back and
// revokes nothing.
//
//ds:def id=testoauthprovider-revokeonruleerror-3kw9nq2v owner=@khanakia stability=stable
func TestOAuthProvider_RevokeOnRuleError(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		s := &scriptedDecision{}
		x := newAccessEnv(t, e, oauthprovider.AccessRule(func(context.Context, oauthprovider.AccessRequest) error { return s.decide() }), oauthprovider.RevokeOnRuleError())
		ctx := context.Background()
		agent := x.register(t)
		alice := must[oauthprovider.TokenResponse](t)(x.exchange(agent, x.codeFor(t, x.token, agent, acmeDocs), "")).AccessToken
		bob := must[oauthprovider.TokenResponse](t)(x.exchange(agent, x.codeFor(t, x.bobToken, agent, acmeDocs), "")).AccessToken
		pass := func(answers ...error) (oauthprovider.RevokeRefusedResult, error) {
			s.script(answers...)
			defer s.off()
			return x.op.RevokeRefused(ctx, oauthprovider.RevokeRefusedRequest{})
		}
		live := func() int {
			t.Helper()
			n := 0
			for _, tk := range []string{alice, bob} {
				if _, err := x.op.VerifyAccessToken(ctx, tk); err == nil {
					n++
				}
			}
			return n
		}

		// A plain error then ErrUndecided in one batch: still nothing.
		res, err := pass(errors.New("banned"), fmt.Errorf("directory down: %w", oauthprovider.ErrUndecided))
		if !errors.Is(err, oauthprovider.ErrUndecided) || res.Revoked != 0 || live() != 2 {
			t.Fatalf("RevokeOnRuleError with an undecided answer = %+v, %v, %d live; want ErrUndecided and nothing revoked", res, err, live())
		}
		// Plain errors only: each is a refusal and revokes.
		res, err = pass(errors.New("banned"), errors.New("banned"))
		if err != nil || res.Revoked != 2 || live() != 0 {
			t.Fatalf("RevokeOnRuleError with plain errors = %+v, %v, %d live; want both revoked", res, err, live())
		}
	})
}

// A rule that cannot decide refuses at a token check, as any error a rule
// returns does: ErrUndecided never lets anyone in.
func TestOAuthProvider_UndecidedRefusesAtACheck(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		s := &scriptedDecision{}
		x := newAccessEnv(t, e, oauthprovider.AccessRule(func(context.Context, oauthprovider.AccessRequest) error { return s.decide() }))
		agent := x.register(t)
		tok := must[oauthprovider.TokenResponse](t)(x.exchange(agent, x.codeFor(t, x.token, agent, acmeDocs), ""))
		if tok.RefreshToken == "" {
			t.Fatal("no refresh token to try")
		}
		s.script(oauthprovider.ErrUndecided)
		defer s.off()
		if _, err := x.op.VerifyAccessToken(context.Background(), tok.AccessToken); !errors.Is(err, oauthprovider.ErrInvalidToken) {
			t.Fatalf("a token check the rule could not decide: %v, want invalid_token", err)
		}
		s.script(oauthprovider.ErrUndecided)
		if _, err := x.refresh(agent, tok.RefreshToken); !errors.Is(err, oauthprovider.ErrInvalidGrant) {
			t.Fatalf("a refresh the rule could not decide: %v, want invalid_grant", err)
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
