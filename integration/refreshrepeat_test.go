package integration

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/email"
)

// RefreshTokens.RepeatInGrace: a browser page that is reloaded while it
// refreshes loses the answer, and the next page holds only the replaced
// refresh token. Within the grace it is answered with the current pair. The
// tests also play what the option must not open: a replaced token used after
// the grace, one from two refreshes ago, one of a session that ended, and
// one replaced before the option or under a key that is gone.

// repeating is pairWorld's option with RepeatInGrace on.
func repeating(keys ...[]byte) auth.Option {
	return auth.WithRefreshTokens(auth.RefreshTokens{AccessTTL: 5 * time.Minute, RepeatInGrace: true, Keys: keys})
}

// worksOn reports the status of the app's own route for an access token.
func worksOn(t *testing.T, web *app, access auth.Token) int {
	t.Helper()
	res, _ := modeCall(t, web, http.MethodGet, "/app/me", "", access, nil)
	return res.StatusCode
}

// TestRefreshRepeat_LostAnswerIsGivenAgain: the answer of a refresh never
// reaches the client; the next page refreshes with the replaced token and
// gets the same refresh token and a working access token, as often as it
// asks within the grace, and that pair goes on refreshing.
func TestRefreshRepeat_LostAnswerIsGivenAgain(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		_, web, _, _ := pairWorld(t, e, repeating())
		kept := signInPair(t, web)
		res, body := refreshPair(t, web, kept.refresh)
		lost := pairOf(t, res, body)

		for range 2 {
			e.clock.Advance(10 * time.Second)
			res, body = refreshPair(t, web, kept.refresh)
			again := pairOf(t, res, body)
			if again.refresh != lost.refresh {
				t.Fatal("the repeated answer carries another refresh token than the one the session holds")
			}
			if code := worksOn(t, web, again.access); code != http.StatusOK {
				t.Fatalf("access token of the repeated answer: %d", code)
			}
		}
		if code := worksOn(t, web, lost.access); code != http.StatusOK {
			t.Fatalf("a repeat ended the first answer's access token: %d", code)
		}
		e.clock.Advance(auth.DefaultTokenRotationGrace + time.Second)
		res, body = refreshPair(t, web, lost.refresh)
		if next := pairOf(t, res, body); next.refresh == lost.refresh {
			t.Fatal("the next refresh did not replace the refresh token")
		}
	})
}

// TestRefreshRepeat_AfterTheGraceIsTheft: a repeat does not lengthen the
// grace; past it the replaced token ends the session for every holder and is
// reported.
func TestRefreshRepeat_AfterTheGraceIsTheft(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		mem := &auth.MemorySecuritySink{}
		a, web, _, _ := pairWorld(t, e, repeating(), auth.WithSecuritySink(mem, auth.SecurityQueue{}))
		stolen := signInPair(t, web)
		res, body := refreshPair(t, web, stolen.refresh)
		pairOf(t, res, body)
		e.clock.Advance(auth.DefaultTokenRotationGrace - time.Second)
		res, body = refreshPair(t, web, stolen.refresh)
		current := pairOf(t, res, body)
		e.clock.Advance(2 * time.Second)
		if res, _ := refreshPair(t, web, stolen.refresh); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("replaced token after the grace: %d", res.StatusCode)
		}
		if code := worksOn(t, web, current.access); code != http.StatusUnauthorized {
			t.Fatalf("the reused token left the session alive: %d", code)
		}
		if err := a.FlushSecurity(context.Background()); err != nil {
			t.Fatal(err)
		}
		if n := len(mem.OfKind(auth.SecuritySessionTokenReuse)); n != 1 {
			t.Fatalf("%d %s events, want 1", n, auth.SecuritySessionTokenReuse)
		}
	})
}

// TestRefreshRepeat_OnlyTheTokenJustReplaced: a token from two refreshes ago
// is refused although both refreshes are within the grace.
func TestRefreshRepeat_OnlyTheTokenJustReplaced(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		_, web, _, _ := pairWorld(t, e, repeating())
		first := signInPair(t, web)
		res, body := refreshPair(t, web, first.refresh)
		second := pairOf(t, res, body)
		res, body = refreshPair(t, web, second.refresh)
		third := pairOf(t, res, body)
		if res, _ := refreshPair(t, web, first.refresh); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("token from two refreshes ago: %d", res.StatusCode)
		}
		if code := worksOn(t, web, third.access); code != http.StatusOK {
			t.Fatalf("the current pair stopped working: %d", code)
		}
	})
}

// TestRefreshRepeat_EndedSessionGivesNothing: a session signed out, or ended
// everywhere, within the grace is not given back to a replaced token.
func TestRefreshRepeat_EndedSessionGivesNothing(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		a, web, _, _ := pairWorld(t, e, repeating())
		ctx := context.Background()
		userID := must[auth.Identity](t)(a.FindIdentity(ctx, email.KindEmail, aliceRaw, false)).UserID
		for name, end := range map[string]func(current pair) error{
			"sign-out": func(current pair) error {
				modeCall(t, web, http.MethodPost, "/auth/sign-out", "", current.access, map[string]string{})
				return nil
			},
			"everywhere": func(pair) error { return a.DeleteUserSessions(ctx, userID, "") },
		} {
			old := signInPair(t, web)
			res, body := refreshPair(t, web, old.refresh)
			if err := end(pairOf(t, res, body)); err != nil {
				t.Fatal(err)
			}
			if res, _ := refreshPair(t, web, old.refresh); res.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s: the replaced token still answers: %d", name, res.StatusCode)
			}
			e.clock.Advance(time.Minute)
		}
	})
}

// TestRefreshRepeat_SettingAndKeysChange: over one database, a token
// replaced while the option was off is told so and ends nothing once it is
// on; one replaced under a key still in the ring is answered; one whose key
// is gone is told so.
func TestRefreshRepeat_SettingAndKeysChange(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		oldKey, newKey := []byte(strings.Repeat("o", auth.SealKeySize)), []byte(strings.Repeat("n", auth.SealKeySize))
		_, off, _, _ := pairWorld(t, e, auth.WithRefreshTokens(auth.RefreshTokens{Keys: [][]byte{oldKey}}))
		deploy := func(keys ...[]byte) *app {
			return newApp(t, e.newAuth(t, []auth.Option{auth.WithSecret(refreshSecret), repeating(keys...)}, e.emailPlugin(), e.passwordPlugin()))
		}
		on, rotated, dropped := deploy(oldKey), deploy(newKey, oldKey), deploy(newKey)

		before := signInPair(t, off)
		res, body := refreshPair(t, off, before.refresh)
		current := pairOf(t, res, body)
		if res, body := refreshPair(t, on, before.refresh); res.StatusCode != http.StatusConflict || !strings.Contains(body, auth.ErrRefreshTokenSuperseded.Code) {
			t.Fatalf("token replaced before the option was on: %d %s", res.StatusCode, body)
		}
		res, body = refreshPair(t, on, current.refresh)
		derived := pairOf(t, res, body)
		res, body = refreshPair(t, rotated, current.refresh)
		if again := pairOf(t, res, body); again.refresh != derived.refresh {
			t.Fatal("a token replaced under the previous key was not answered with the current pair")
		}
		if res, _ := refreshPair(t, dropped, current.refresh); res.StatusCode != http.StatusConflict {
			t.Fatalf("token replaced under a dropped key: %d", res.StatusCode)
		}
		res, body = refreshPair(t, dropped, derived.refresh)
		pairOf(t, res, body)
	})
}

// TestRefreshRepeat_DatabaseFailureReachesTheCaller fails each database call
// of a repeated answer in turn: none is taken for "no such token", which
// would tell the client to drop a live session.
func TestRefreshRepeat_DatabaseFailureReachesTheCaller(t *testing.T) {
	sweepFaults(t, func(t *testing.T, e *faultEnv) func(context.Context) error {
		a, web, _, _ := pairWorld(t, e.env, repeating())
		old := signInPair(t, web)
		res, body := refreshPair(t, web, old.refresh)
		pairOf(t, res, body)
		return func(ctx context.Context) error {
			_, err := a.RefreshToken(a.WithRequest(ctx, auth.Request{
				Transport: auth.TransportHTTP, Delivery: auth.DeliveryRefresh,
				Client: auth.Client{IP: "203.0.113.7", UserAgent: "test", Origin: testBaseURL},
			}), old.refresh)
			return err
		}
	})
}

// TestRefreshRepeat_ConcurrentRefreshesShareOnePair: refreshes of one token
// at once never split the session: whoever is answered holds the same
// refresh token, and one not answered is told to ask again, which then works.
func TestRefreshRepeat_ConcurrentRefreshesShareOnePair(t *testing.T) {
	eachRaceEngine(t, func(t *testing.T, e *env) {
		_, web, _, _ := pairWorld(t, e, repeating())
		p := signInPair(t, web)
		const n = 4
		answers := make([]*http.Response, n)
		bodies := make([]string, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() { answers[i], bodies[i] = refreshPair(t, web, p.refresh) })
		}
		wg.Wait()
		var shared auth.Token
		for i, res := range answers {
			if res.StatusCode == http.StatusConflict {
				continue
			}
			got := pairOf(t, res, bodies[i])
			if shared != "" && got.refresh != shared {
				t.Fatal("two refreshes at once gave two refresh tokens")
			}
			shared = got.refresh
		}
		if shared == "" {
			t.Fatal("no refresh was answered")
		}
		res, body := refreshPair(t, web, p.refresh)
		if again := pairOf(t, res, body); again.refresh != shared {
			t.Fatal("asking again gave another refresh token")
		}
	})
}
