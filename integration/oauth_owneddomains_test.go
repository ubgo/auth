package integration

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/oauth"
)

// workspaceRefusalLog collects what OnWorkspaceRefused hears, and proves the
// hook runs after the call's transaction: it reads through the pool, which
// the test pool's guard refuses while a request's transaction is held.
type workspaceRefusalLog struct {
	mu  sync.Mutex
	evs []oauth.WorkspaceRefusalEvent
	a   *auth.Auth
}

func (l *workspaceRefusalLog) hook(ctx context.Context, _ *auth.Call, ev oauth.WorkspaceRefusalEvent) error {
	var one int
	if err := l.a.DB().QueryRowContext(ctx, "SELECT 1").Scan(&one); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.evs = append(l.evs, ev)
	return nil
}

func (l *workspaceRefusalLog) take() []oauth.WorkspaceRefusalEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	evs := l.evs
	l.evs = nil
	return evs
}

// TestOAuthGoogleOwnedDomains_WhoSignsIn: a provider source builds
// GoogleOwnedDomains from the app's current owned-domains setting. A
// Workspace account of an owned domain signs in; a personal Google account
// whose verified address is at an owned domain is refused with
// oauth.not_workspace_account, and so is an account whose hd is another
// domain, another owned domain's included; a partner's address and a
// personal Gmail sign in, unchecked here; every refusal reaches
// OnWorkspaceRefused with who was refused and why, after the transaction;
// a change of the setting applies to the next sign-in.
func TestOAuthGoogleOwnedDomains_WhoSignsIn(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		fake := newFakeGoogle(t)
		var mu sync.Mutex
		owned := []string{"example.com", "example.org"}
		hosted := ""
		src := oauth.ProviderSourceFunc(func(context.Context, string) (oauth.Provider, bool, error) {
			mu.Lock()
			defer mu.Unlock()
			if hosted != "" {
				return oauth.GoogleWorkspace("client", "secret", hosted), true, nil
			}
			return oauth.GoogleOwnedDomains("client", "secret", owned...), true, nil
		})
		log := &workspaceRefusalLog{}
		op := oauth.New(oauth.WithProviderSource(src, "google"), oauth.WithHTTPClient(fake.client()), oauth.OnWorkspaceRefused(log.hook))
		a := e.newAuth(t, nil, e.emailPlugin(), op)
		log.a = a

		signIn := func(account map[string]any) (oauth.CallbackResult, error) {
			fake.set(account)
			b := &tokensBrowser{a: a}
			tokensMust(t, b.start("google", oauth.StartRequest{}))
			return b.finish("google")
		}
		admitted := map[string]map[string]any{
			"a Workspace account of the domain": {"sub": "g-alice", "email": "alice@example.com", "email_verified": true, "hd": "example.com"},
			"the address in another case":       {"sub": "g-olivia", "email": "Olivia@Example.ORG", "email_verified": true, "hd": "EXAMPLE.org"},
			"a partner's address":               {"sub": "g-carol", "email": "carol@partner.example", "email_verified": true},
			"a partner's Workspace":             {"sub": "g-dan", "email": "dan@partner.example", "email_verified": true, "hd": "partner.example"},
			"a personal Gmail":                  {"sub": "g-dave", "email": "dave@gmail.com", "email_verified": true},
			"a subdomain not listed":            {"sub": "g-erin", "email": "erin@eu.example.com", "email_verified": true},
		}
		for name, account := range admitted {
			if res, err := signIn(account); err != nil || !res.Created {
				t.Fatalf("%s: %+v, %v", name, res, err)
			}
		}
		if evs := log.take(); len(evs) != 0 {
			t.Fatalf("admitted accounts reached the hook: %+v", evs)
		}

		users := countRows(t, e, a, auth.TableUser)
		refused := []struct {
			name    string
			account map[string]any
			hd      string
		}{
			{"a personal account with the domain's address", map[string]any{"sub": "g-bob", "email": "bob@example.com", "email_verified": true}, ""},
			{"another owned domain's Workspace", map[string]any{"sub": "g-bob-2", "email": "bob@example.com", "email_verified": true, "hd": "example.org"}, "example.org"},
			{"another organisation's Workspace", map[string]any{"sub": "g-bob-3", "email": "bob@example.com", "email_verified": true, "hd": "evil.example"}, "evil.example"},
		}
		for _, c := range refused {
			_, err := signIn(c.account)
			ae := auth.ErrorOf(err)
			if !errors.Is(err, oauth.ErrNotWorkspaceAccount) || ae.Code != oauth.CodeNotWorkspaceAccount || ae.Status != http.StatusForbidden {
				t.Fatalf("%s: %v", c.name, err)
			}
			evs := log.take()
			want := oauth.WorkspaceRefusalEvent{Provider: "google", Rule: oauth.WorkspaceRuleOwnedDomain, Code: oauth.CodeNotWorkspaceAccount,
				Subject: c.account["sub"].(string), Email: "bob@example.com", EmailVerified: true, HostedDomain: c.hd, Domain: "example.com"}
			if len(evs) != 1 || evs[0] != want {
				t.Fatalf("%s: hook heard %+v, want %+v", c.name, evs, want)
			}
		}
		// Nobody refused became a user.
		if n := countRows(t, e, a, auth.TableUser); n != users {
			t.Fatalf("refused accounts left users: %d, want %d", n, users)
		}

		// The setting changes while the app runs: example.com is no longer
		// owned, so its personal accounts are the access rules' business.
		mu.Lock()
		owned = []string{"example.org"}
		mu.Unlock()
		if _, err := signIn(refused[0].account); err != nil {
			t.Fatalf("after example.com left the list: %v", err)
		}

		// The hook hears of a hosted-domain refusal too, with its own rule
		// and code.
		mu.Lock()
		hosted = "example.com"
		mu.Unlock()
		if _, err := signIn(admitted["a partner's address"]); !errors.Is(err, oauth.ErrNotInHostedDomain) {
			t.Fatalf("a partner under a hosted domain: %v", err)
		}
		evs := log.take()
		if len(evs) != 1 || evs[0].Rule != oauth.WorkspaceRuleHostedDomain || evs[0].Code != oauth.ErrNotInHostedDomain.Code || evs[0].Domain != "example.com" || evs[0].Email != "carol@partner.example" || evs[0].IDToken {
			t.Fatalf("hosted-domain refusal: hook heard %+v", evs)
		}
	})
}

// TestOAuthGoogleOwnedDomains_IDTokenRoute: the ID-token route holds the
// same rule with IDTokenConfig.OwnedDomains, answers the same code and tells
// the same hook (IDToken set); a hosted-domain refusal there keeps its one
// answer for every refused token, oauth.id_token_invalid, and is reported
// with that code.
func TestOAuthGoogleOwnedDomains_IDTokenRoute(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		s := newEdSigner(t)
		prov := s.provider()
		prov.IDToken.OwnedDomains = []string{"example.com"}
		hosted := newEdSigner(t)
		hp := hosted.provider()
		hp.ID = "hosted"
		hp.IDToken.HostedDomain = "example.com"
		log := &workspaceRefusalLog{}
		a := e.newAuth(t, nil, e.emailPlugin(), oauth.New(oauth.WithProviders(prov, hp), oauth.OnWorkspaceRefused(log.hook)))
		log.a = a
		s.bind(a)

		b := &tokensBrowser{a: a}
		if _, err := b.idToken(edProviderN, oauth.IDTokenRequest{IDToken: s.sign(t, "alice", map[string]any{"email": "alice@example.com", "email_verified": true, "hd": "example.com"})}); err != nil {
			t.Fatalf("a Workspace account of the domain: %v", err)
		}
		pb := &tokensBrowser{a: a}
		if _, err := pb.idToken(edProviderN, oauth.IDTokenRequest{IDToken: s.sign(t, "carol", map[string]any{"email": "carol@partner.example", "email_verified": true})}); err != nil {
			t.Fatalf("a partner's address: %v", err)
		}
		for _, hd := range []any{nil, "evil.example"} {
			over := map[string]any{"email": "bob@example.com", "email_verified": true, "hd": hd}
			_, err := (&tokensBrowser{a: a}).idToken(edProviderN, oauth.IDTokenRequest{IDToken: s.sign(t, "bob", over)})
			if !errors.Is(err, oauth.ErrNotWorkspaceAccount) || auth.ErrorOf(err).Code != oauth.CodeNotWorkspaceAccount {
				t.Fatalf("hd %v: %v", hd, err)
			}
			evs := log.take()
			want, _ := hd.(string)
			if len(evs) != 1 || evs[0].Rule != oauth.WorkspaceRuleOwnedDomain || !evs[0].IDToken || evs[0].Subject != "bob" || evs[0].HostedDomain != want || evs[0].Code != oauth.CodeNotWorkspaceAccount {
				t.Fatalf("hd %v: hook heard %+v", hd, evs)
			}
		}

		// The hosted-domain check comes before the nonce, so a token signed
		// without one (hosted is not bound to the app) is refused for its hd.
		_, err := (&tokensBrowser{a: a}).idToken("hosted", oauth.IDTokenRequest{IDToken: hosted.sign(t, "frank", map[string]any{"email": "frank@example.com", "email_verified": true})})
		if !errors.Is(err, oauth.ErrIDTokenInvalid) {
			t.Fatalf("hosted domain on the ID-token route: %v", err)
		}
		evs := log.take()
		if len(evs) != 1 || evs[0].Rule != oauth.WorkspaceRuleHostedDomain || evs[0].Code != oauth.ErrIDTokenInvalid.Code || evs[0].Provider != "hosted" || !evs[0].IDToken {
			t.Fatalf("hosted refusal: hook heard %+v", evs)
		}
	})
}
