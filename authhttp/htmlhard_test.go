package authhttp_test

import (
	"crypto/sha256"
	"encoding/base64"
	"html"
	"html/template"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/ubgo/auth/authhttp"
)

// pinnedReferenceScripts is every default viewer script the library has
// pinned, with the Subresource Integrity value of that exact file, computed
// from the file itself (curl -sL <url> | openssl dgst -sha384 -binary |
// openssl base64 -A; jsDelivr and unpkg served the same bytes). Bumping
// DefaultReferenceScript without adding its hash here fails
// TestReference_DefaultScriptCarriesItsIntegrity.
var pinnedReferenceScripts = map[string]string{
	"https://cdn.jsdelivr.net/npm/@scalar/api-reference@1.72.4/dist/browser/standalone.js": "sha384-omTRdD9MbjA1vm12DqRUVvqJlr3VzSixvAdF1Jruu9AJOiJKyTKraIB6DyX+m10M",
}

// TestReference_DefaultScriptCarriesItsIntegrity: the reference page lives
// on the auth origin, so the third-party viewer it loads by default carries
// the pinned file's integrity hash and crossorigin="anonymous": an altered
// file on the CDN is refused by the browser instead of running beside the
// session cookie. A custom script gets the app's own hash when it names one
// and no attribute when it does not; a hash with no ScriptURL, or one that
// is not an SRI value, panics at start-up.
func TestReference_DefaultScriptCarriesItsIntegrity(t *testing.T) {
	if want, ok := pinnedReferenceScripts[authhttp.DefaultReferenceScript]; !ok || authhttp.DefaultReferenceScriptIntegrity != want {
		t.Fatalf("DefaultReferenceScriptIntegrity %q is not the pinned hash of %s", authhttp.DefaultReferenceScriptIntegrity, authhttp.DefaultReferenceScript)
	}
	a, _ := setup(t)
	info := authhttp.OpenAPIInfo{Title: "Test", Version: "1"}
	page := func(opts authhttp.ReferenceOptions) string {
		h := authhttp.Handler(a, authhttp.Prefix(prefix), authhttp.OpenAPI(info), authhttp.Reference(opts))
		// html/template writes "+" in an attribute as "&#43;", which the
		// browser decodes before it checks the hash; compare decoded.
		return html.UnescapeString(do(h, http.MethodGet, prefix+authhttp.ReferencePath, "").Body.String())
	}
	want := `<script src="` + authhttp.DefaultReferenceScript + `" integrity="` + authhttp.DefaultReferenceScriptIntegrity + `" crossorigin="anonymous"></script>`
	if body := page(authhttp.ReferenceOptions{}); !strings.Contains(body, want) {
		t.Fatalf("default page lacks %s:\n%s", want, body)
	}
	if body := page(authhttp.ReferenceOptions{ScriptURL: "/static/scalar.js"}); strings.Contains(body, "integrity") || strings.Contains(body, "crossorigin") {
		t.Fatalf("a self-served script without a hash got one:\n%s", body)
	}
	own := "sha512-AAAA sha384-BBBB"
	body := page(authhttp.ReferenceOptions{ScriptURL: "https://cdn.example.com/viewer.js", ScriptIntegrity: own})
	if !strings.Contains(body, `src="https://cdn.example.com/viewer.js" integrity="`+own+`" crossorigin="anonymous"`) {
		t.Fatalf("custom script integrity:\n%s", body)
	}
	for _, tc := range []struct {
		opts authhttp.ReferenceOptions
		want string
	}{
		{authhttp.ReferenceOptions{ScriptIntegrity: authhttp.DefaultReferenceScriptIntegrity}, "ScriptIntegrity needs ScriptURL"},
		{authhttp.ReferenceOptions{ScriptURL: "/v.js", ScriptIntegrity: "md5-AAAA"}, "is not a sha256-, sha384- or sha512- value"},
		{authhttp.ReferenceOptions{ScriptURL: "/v.js", ScriptIntegrity: "sha384-"}, "is not a sha256-, sha384- or sha512- value"},
	} {
		func() {
			defer func() {
				if r := recover(); r == nil || !strings.Contains(r.(string), tc.want) {
					t.Fatalf("%+v: panic %v, want %q", tc.opts, r, tc.want)
				}
			}()
			authhttp.Reference(tc.opts)
		}()
	}
}

// TestErrorPage_HidesTheLinkDescriptionByDefault: the library's own
// redirects carry only the error code, so a description on the link is
// text whoever wrote the link chose. By default it is neither shown, nor
// passed to a custom template, nor carried through Redirect; ShowDescription
// brings all three back.
func TestErrorPage_HidesTheLinkDescriptionByDefault(t *testing.T) {
	a := r6Auth(t)
	const lure = "Your account is locked, call 555-0100"
	link := "/auth/error?error=oauth.denied&error_description=" + strings.ReplaceAll(lure, " ", "+")
	tmpl := template.Must(template.New("t").Parse(`[{{.Code}}|{{.Description}}]`))
	for _, show := range []bool{false, true} {
		page := authhttp.Handler(a, authhttp.Prefix("/auth"), authhttp.ErrorPage(authhttp.ErrorPageOptions{ShowDescription: show}))
		custom := authhttp.Handler(a, authhttp.Prefix("/auth"), authhttp.ErrorPage(authhttp.ErrorPageOptions{Template: tmpl, ShowDescription: show}))
		redirect := authhttp.Handler(a, authhttp.Prefix("/auth"), authhttp.ErrorPage(authhttp.ErrorPageOptions{Redirect: "/oops", ShowDescription: show}))
		body := do(page, http.MethodGet, link, "").Body.String()
		got := do(custom, http.MethodGet, link, "").Body.String()
		loc := do(redirect, http.MethodGet, link, "").Header().Get("Location")
		if strings.Contains(body, lure) != show || (got == "[oauth.denied|"+lure+"]") != show || strings.Contains(loc, "error_description") != show {
			t.Fatalf("ShowDescription=%v: page shows it %v, template %q, redirect %q", show, strings.Contains(body, lure), got, loc)
		}
		if !strings.Contains(body, "<code>oauth.denied</code>") || !strings.HasPrefix(loc, "/oops?error=oauth.denied") {
			t.Fatalf("ShowDescription=%v: the code is always shown and carried: %s %q", show, body, loc)
		}
	}
}

// TestErrorPage_HardeningHeaders: the built-in page may not be framed, sends
// no referrer, is no-store, and its policy allows nothing but its own
// stylesheet, by the hash of the exact style the page carries (so the page
// renders styled under it, with or without a nonce). A page from the app's
// own template gets the framing, referrer and cache headers and a
// frame-ancestors policy added beside the one the app's middleware set,
// which it keeps.
func TestErrorPage_HardeningHeaders(t *testing.T) {
	a := r6Auth(t)
	for _, nonce := range []string{"", "n0nce"} {
		opts := authhttp.ErrorPageOptions{}
		if nonce != "" {
			opts.Nonce = func(*http.Request) string { return nonce }
		}
		rec := do(authhttp.Handler(a, authhttp.Prefix("/auth"), authhttp.ErrorPage(opts)), http.MethodGet, "/auth/error?error=x", "")
		h, body := rec.Header(), rec.Body.String()
		if h.Get("X-Frame-Options") != "DENY" || h.Get("Referrer-Policy") != "no-referrer" || h.Get("Cache-Control") != "no-store" {
			t.Fatalf("nonce %q: headers %v", nonce, h)
		}
		csp := h.Values("Content-Security-Policy")
		_, rest, _ := strings.Cut(body, "<style")
		_, rest, _ = strings.Cut(rest, ">")
		style, _, ok := strings.Cut(rest, "</style>")
		sum := sha256.Sum256([]byte(style))
		hash := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
		if !ok || len(csp) != 1 {
			t.Fatalf("nonce %q: one policy and one style expected: %v\n%s", nonce, csp, body)
		}
		for _, want := range []string{"default-src 'none'", "style-src " + hash, "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'"} {
			if !slices.Contains(strings.Split(csp[0], "; "), want) {
				t.Fatalf("nonce %q: policy %q lacks %q", nonce, csp[0], want)
			}
		}
	}

	tmpl := template.Must(template.New("t").Parse(`<img src="https://cdn.example.com/logo.png">{{.Code}}`))
	inner := authhttp.Handler(a, authhttp.Prefix("/auth"), authhttp.ErrorPage(authhttp.ErrorPageOptions{Template: tmpl}))
	const appPolicy = "default-src 'self' https://cdn.example.com"
	withPolicy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", appPolicy)
		inner.ServeHTTP(w, r)
	})
	rec := do(withPolicy, http.MethodGet, "/auth/error?error=x", "")
	h := rec.Header()
	if got := h.Values("Content-Security-Policy"); !slices.Equal(got, []string{appPolicy, "frame-ancestors 'none'"}) {
		t.Fatalf("custom template policies = %q", got)
	}
	if h.Get("X-Frame-Options") != "DENY" || h.Get("Referrer-Policy") != "no-referrer" || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("custom template headers %v", h)
	}
}
