package integration

import (
	"context"
	"testing"
	"time"

	"github.com/ubgo/auth/plugin/oauth"
)

// TestOAuthUnlink_RevokesTheRemovedAccountsTokens: a user with two accounts
// of one provider unlinks the second; the provider is asked to revoke that
// account's tokens, never the kept account's, and Tokens keeps answering
// the kept (first linked) account's. Before, both read one arbitrary row,
// so the kept grant could be revoked and the removed one stay live.
func TestOAuthUnlink_RevokesTheRemovedAccountsTokens(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		alpha := &tokensProvider{name: "alpha", profile: oauth.Profile{Subject: "a-1"}}
		rev := &tokensRevoker{tokensProvider: &tokensProvider{name: "rev", profile: oauth.Profile{Subject: "work", Tokens: oauth.TokenSet{AccessToken: "at-work", RefreshToken: "rt-work"}}}}
		oa := oauth.New(oauth.WithProviders(alpha, rev), oauth.StoreTokens(tokensKey))
		a := e.newAuth(t, nil, oa)
		b, _ := tokensSignIn(t, a, "alpha")
		uid := mustUser(t, b).ID
		tokensLink(t, b, "rev")
		e.clock.Advance(time.Second)
		rev.profile = oauth.Profile{Subject: "personal", Tokens: oauth.TokenSet{AccessToken: "at-personal", RefreshToken: "rt-personal"}}
		tokensLink(t, b, "rev")

		if ts := must[oauth.TokenSet](t)(oa.Tokens(context.Background(), uid, "rev")); ts.AccessToken.Reveal() != "at-work" {
			t.Fatalf("Tokens with two accounts = %q, want the first linked one's", ts.AccessToken.Reveal())
		}
		var personal string
		for _, acc := range must[[]oauth.Account](t)(oa.Accounts(context.Background(), uid)) {
			if acc.Provider == "rev" && acc.Subject == "personal" {
				personal = acc.ID
			}
		}
		if personal == "" {
			t.Fatal("the second account is not listed")
		}
		tokensMust(t, oa.UnlinkAccount(b.ctx(), "rev", personal))
		if len(rev.revoked) != 1 || rev.revoked[0].AccessToken.Reveal() != "at-personal" || rev.revoked[0].RefreshToken.Reveal() != "rt-personal" {
			t.Fatalf("revoked = %+v, want the removed account's tokens", rev.revoked)
		}
		if ts := must[oauth.TokenSet](t)(oa.Tokens(context.Background(), uid, "rev")); ts.AccessToken.Reveal() != "at-work" {
			t.Fatalf("Tokens after the unlink = %q", ts.AccessToken.Reveal())
		}
	})
}
