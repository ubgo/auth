package integration

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
)

// TestLoginCSRF_TextPlainSignInFromAnotherSite replays login CSRF on the
// default wiring: a hostile page auto-submits a text/plain form whose field
// name and value join into a JSON body, so the victim's browser posts the
// attacker's credentials with no cookie yet. The answer must be a refusal
// with no session cookie, for an untrusted origin and for the opaque "null"
// origin the page can make its own POST send. The calls that must keep
// working sign in: the app's own page, and a client that sends no Origin (a
// native app, curl).
func TestLoginCSRF_TextPlainSignInFromAnotherSite(t *testing.T) {
	eachEngine(t, func(t *testing.T, e *env) {
		em, pw := e.emailPlugin(), e.passwordPlugin()
		a := e.newAuth(t, nil, em, pw)
		web := newApp(t, a)
		signUpVerified(t, e, a, pw, em)

		// A text/plain form posts "name=value": the name carries the JSON up
		// to the password's last character, the value closes it.
		body := `{"identifier":"` + aliceRaw + `","password":"` + secret + `"}`
		post := func(origin, fetchSite string) (*http.Response, string) {
			t.Helper()
			req, _ := http.NewRequest(http.MethodPost, web.srv.URL+"/auth/password/sign-in", strings.NewReader(body))
			req.Header.Set("Content-Type", "text/plain")
			if origin != "" {
				req.Header.Set("Origin", origin)
			}
			if fetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", fetchSite)
			}
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = res.Body.Close() }()
			b, _ := io.ReadAll(res.Body)
			return res, string(b)
		}
		sessionCookie := func(res *http.Response) bool {
			for _, c := range res.Cookies() {
				if c.Name == authhttp.CookieName && c.Value != "" {
					return true
				}
			}
			return false
		}

		for _, origin := range []string{"https://evil.example", auth.OpaqueOrigin} {
			res, out := post(origin, auth.FetchSiteCrossSite)
			if res.StatusCode != http.StatusForbidden || !strings.Contains(out, auth.ErrOriginNotTrusted.Code) {
				t.Fatalf("cross-site sign-in from %q: %d %s, want 403 %s", origin, res.StatusCode, out, auth.ErrOriginNotTrusted.Code)
			}
			if sessionCookie(res) {
				t.Fatalf("cross-site sign-in from %q set a session cookie", origin)
			}
		}
		for _, origin := range []string{testBaseURL, ""} {
			res, out := post(origin, "")
			if res.StatusCode != http.StatusOK || !sessionCookie(res) {
				t.Fatalf("sign-in with origin %q: %d %s, want 200 and a session cookie", origin, res.StatusCode, out)
			}
		}
	})
}
