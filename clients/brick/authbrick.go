// Package authbrick is ubgo/auth's component library for brick
// (github.com/ubgo/brick): sign-in, sign-up, password reset, email
// verification, magic links, the two-factor step and setup, the user button
// and account settings, as brick components an app writes as tags
// (<SignInForm />, <UserButton />, <AccountSettings />).
//
// brick renders on the server, so the components call the library's typed
// Go API (password.SignIn, a.RevokeSession, …) from their actions, through
// one script global, ubauth. Every call runs the real operation pipeline:
// rate limits, hooks, audit, the login CSRF check and the session cookies.
// brick never sets cookies itself; Handler wraps brick's action handler and
// the app's pages with authhttp.Middleware, which attaches the request to
// the core and writes the session cookies an operation recorded before the
// first byte of the response.
//
// The components follow the plugin list: a component whose plugin is not
// registered renders nothing, and a part of one (the magic-link link, the
// terms box) is hidden. Nothing here is required at auth.New.
//
// The module needs brick, which is not released yet; see the README.
package authbrick

import (
	"context"
	"embed"
	"io/fs"
	"net/http"
	"strings"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/admin"
	"github.com/ubgo/auth/plugin/apikey"
	"github.com/ubgo/auth/plugin/audit"
	"github.com/ubgo/auth/plugin/captcha"
	"github.com/ubgo/auth/plugin/deviceauth"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/emailchallenge"
	"github.com/ubgo/auth/plugin/invite"
	"github.com/ubgo/auth/plugin/magiclink"
	"github.com/ubgo/auth/plugin/oauth"
	"github.com/ubgo/auth/plugin/oauthprovider"
	"github.com/ubgo/auth/plugin/organization"
	"github.com/ubgo/auth/plugin/passkey"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/auth/plugin/phone"
	"github.com/ubgo/auth/plugin/siwe"
	"github.com/ubgo/auth/plugin/terms"
	"github.com/ubgo/auth/plugin/twofactor"
	"github.com/ubgo/auth/plugin/username"
	"github.com/ubgo/brick"
	"github.com/ubgo/brick/kit"
	bricksite "github.com/ubgo/brick/site"
)

// LibraryName is the library's name: what brick.yaml picks it by and its
// mount (brick_libs/ubgo-auth/). It matches lib/brick-library.yaml.
const LibraryName = "ubgo-auth"

// GlobalName is the script global the components call (ubauth.sign_in(…)).
const GlobalName = "ubauth"

// The default paths match the links the plugins mail (/verify-email,
// /reset-password, /magic-link), as authui's do, so a mailed link lands on
// the component with no configuration.
const (
	defaultSignIn        = "/sign-in"
	defaultSignUp        = "/sign-up"
	defaultForgot        = "/forgot-password"
	defaultReset         = "/reset-password"
	defaultVerifyEmail   = "/verify-email"
	defaultMagicLink     = "/magic-link"
	defaultMagicSend     = "/magic-link-send"
	defaultTwoFactor     = "/two-factor"
	defaultAccount       = "/account"
	defaultConfirmChange = "/confirm-email-change"
	defaultSetupMFA      = "/setup-two-factor"
	defaultOrganization  = "/organization"
	defaultCreateOrg     = "/create-organization"
	defaultInvitations   = "/invitations"
	defaultAdminUsers    = "/admin/users"
	defaultAdminUser     = "/admin/user"
	defaultAfterSignIn   = "/"
	defaultAppName       = "Account"
)

// Paths are where the components send people and link to. Every field is a
// path on this site; an empty field keeps its default.
type Paths struct {
	SignIn             string // default /sign-in
	SignUp             string // default /sign-up
	ForgotPassword     string // default /forgot-password
	ResetPassword      string // default /reset-password (the mailed reset link)
	VerifyEmail        string // default /verify-email (the mailed verification link)
	MagicLink          string // default /magic-link (the mailed sign-in link)
	MagicLinkSend      string // default /magic-link-send (the form that mails one)
	TwoFactor          string // default /two-factor (the second step of a sign-in)
	Account            string // default /account
	ConfirmEmailChange string // default /confirm-email-change
	SetupMFA           string // default /setup-two-factor (a sign-in whose session must set up a second factor first, auth.TaskSetupMFA)
	Organization       string // default /organization (the active organization's members, invitations and domains)
	CreateOrganization string // default /create-organization
	Invitations        string // default /invitations (organization.DefaultInvitePage, where invitation mails link)
	AdminUsers         string // default /admin/users (AdminUsersTable; where stopping an impersonation lands)
	AdminUser          string // default /admin/user (AdminUserDetail; a row links to it with ?id=<user id>)
}

// Options configure the client. The zero value is complete.
type Options struct {
	// AppName is shown in the components' titles where one names the app.
	// Default "Account".
	AppName string
	// AfterSignIn is where a finished sign-in or sign-up lands, a path on
	// this site. It is fixed at startup and never read from the request,
	// so no link can turn a sign-in form into an open redirect. Default "/".
	AfterSignIn string
	// AfterSignOut is where signing out lands. Default Paths.SignIn.
	AfterSignOut string
	// Paths are the component pages; empty fields keep their defaults.
	Paths Paths
	// TrailingSlash ends every default path with a slash (/sign-in/), the
	// folder URL at which brick's site layer serves content/sign-in, so a
	// link or redirect to a page costs no extra 301. Paths you set are kept
	// as written. Default false: /sign-in, for pages on their own routes
	// (Handle).
	TrailingSlash bool
	// OrganizationNoun is what the organization components call an
	// organization in their English text ("workspace", "team"); the zero
	// value keeps "organization". Texts translations always win.
	OrganizationNoun Noun
	// Texts translates the components' text in the request's locale: every
	// key of DefaultTexts is looked up in it, and a key it lacks shows its
	// English. One auth.Messages map can hold the error codes and these
	// keys, and be passed to both auth.WithMessages and here.
	Texts auth.MessageCatalog
	// APIPrefix is where the app mounted authhttp.Handler, such as "/auth"
	// (the authhttp.Prefix given to it). The routes a browser must visit
	// itself link under it: an OAuth provider's start. Default "", authhttp's
	// own default, as authui's APIPrefix.
	APIPrefix string
	// Captcha is the public half of the captcha widget (provider, site
	// key) the Captcha component draws in a form whose operation the
	// captcha plugin guards. Without the captcha plugin it is unused.
	Captcha CaptchaOptions
	// HTTPOptions are authhttp options (authhttp.CookieDomain, …). They
	// must match those given to authhttp.Handler.
	HTTPOptions []authhttp.Option
}

// Client is the brick client of one *auth.Auth. Build it once with New and
// share it; it is safe for concurrent use.
type Client struct {
	a     *auth.Auth
	opts  Options
	paths Paths
	// english is the English text, with OrganizationNoun applied.
	english map[string]string
	pw      *password.Plugin
	em      *email.Plugin
	ml      *magiclink.Plugin
	tf      *twofactor.Plugin
	oa      *oauth.Plugin
	pk      *passkey.Plugin
	org     *organization.Plugin
	ak      *apikey.Plugin
	adm     *admin.Plugin
	au      *audit.Plugin
	ph      *phone.Plugin
	un      *username.Plugin
	cp      *captcha.Plugin
	sw      *siwe.Plugin
	dv      *deviceauth.Plugin
	op      *oauthprovider.Plugin
	ec      *emailchallenge.Plugin
	tm      *terms.Plugin
	inv     *invite.Plugin
	mw      func(http.Handler) http.Handler
}

//go:embed all:lib
var files embed.FS

// New returns the client of a. It looks the plugins up once: a component
// whose plugin is missing renders nothing, so no plugin is required.
func New(a *auth.Auth, opts Options) *Client {
	c := &Client{a: a, opts: opts, paths: withDefaults(opts.Paths, opts.TrailingSlash), english: englishFor(opts.OrganizationNoun)}
	if c.opts.AppName == "" {
		c.opts.AppName = defaultAppName
	}
	if c.opts.AfterSignIn == "" || !auth.IsSameSitePath(c.opts.AfterSignIn) {
		c.opts.AfterSignIn = defaultAfterSignIn
	}
	if c.opts.AfterSignOut == "" || !auth.IsSameSitePath(c.opts.AfterSignOut) {
		c.opts.AfterSignOut = c.paths.SignIn
	}
	c.pw, _ = auth.PluginOf[*password.Plugin](a)
	c.em, _ = auth.PluginOf[*email.Plugin](a)
	c.ml, _ = auth.PluginOf[*magiclink.Plugin](a)
	c.tf, _ = auth.PluginOf[*twofactor.Plugin](a)
	c.tm, _ = auth.PluginOf[*terms.Plugin](a)
	c.inv, _ = auth.PluginOf[*invite.Plugin](a)
	c.oa, _ = auth.PluginOf[*oauth.Plugin](a)
	c.pk, _ = auth.PluginOf[*passkey.Plugin](a)
	c.org, _ = auth.PluginOf[*organization.Plugin](a)
	c.ak, _ = auth.PluginOf[*apikey.Plugin](a)
	c.adm, _ = auth.PluginOf[*admin.Plugin](a)
	c.au, _ = auth.PluginOf[*audit.Plugin](a)
	c.ph, _ = auth.PluginOf[*phone.Plugin](a)
	c.un, _ = auth.PluginOf[*username.Plugin](a)
	c.cp, _ = auth.PluginOf[*captcha.Plugin](a)
	c.sw, _ = auth.PluginOf[*siwe.Plugin](a)
	c.dv, _ = auth.PluginOf[*deviceauth.Plugin](a)
	c.op, _ = auth.PluginOf[*oauthprovider.Plugin](a)
	c.ec, _ = auth.PluginOf[*emailchallenge.Plugin](a)
	if c.opts.Captcha.Provider == "" {
		c.opts.Captcha.Provider = "turnstile"
	}
	c.opts.APIPrefix = strings.TrimSuffix(c.opts.APIPrefix, "/")
	if c.opts.APIPrefix != "" && !auth.IsSameSitePath(c.opts.APIPrefix) {
		// Not one path on this site: the links would leave it.
		c.opts.APIPrefix = ""
	}
	c.mw = authhttp.Middleware(a, opts.HTTPOptions...)
	return c
}

// withDefaults fills the empty paths; a path that is not one same-site
// path keeps its default, so a typo never sends people off the site. With
// slash, each default ends in "/".
func withDefaults(p Paths, slash bool) Paths {
	pick := func(v, d string) string {
		if v == "" || !auth.IsSameSitePath(v) {
			if slash {
				return d + "/"
			}
			return d
		}
		return v
	}
	return Paths{
		SignIn:             pick(p.SignIn, defaultSignIn),
		SignUp:             pick(p.SignUp, defaultSignUp),
		ForgotPassword:     pick(p.ForgotPassword, defaultForgot),
		ResetPassword:      pick(p.ResetPassword, defaultReset),
		VerifyEmail:        pick(p.VerifyEmail, defaultVerifyEmail),
		MagicLink:          pick(p.MagicLink, defaultMagicLink),
		MagicLinkSend:      pick(p.MagicLinkSend, defaultMagicSend),
		TwoFactor:          pick(p.TwoFactor, defaultTwoFactor),
		Account:            pick(p.Account, defaultAccount),
		ConfirmEmailChange: pick(p.ConfirmEmailChange, defaultConfirmChange),
		SetupMFA:           pick(p.SetupMFA, defaultSetupMFA),
		Organization:       pick(p.Organization, defaultOrganization),
		CreateOrganization: pick(p.CreateOrganization, defaultCreateOrg),
		Invitations:        pick(p.Invitations, defaultInvitations),
		AdminUsers:         pick(p.AdminUsers, defaultAdminUsers),
		AdminUser:          pick(p.AdminUser, defaultAdminUser),
	}
}

// Library is the component library, named LibraryName. It uses the kit's
// components by tag, so the engine also needs kit.Library(); Apply adds
// both.
func (c *Client) Library() brick.Library { return Library() }

// Library is the component library on its own, for a host that builds its
// options by hand.
func Library() brick.Library { return brick.Library{Name: LibraryName, FS: FS()} }

// FS is the library folder, with brick-library.yaml at its root.
func FS() fs.FS {
	sub, err := fs.Sub(files, "lib")
	if err != nil {
		// fs.Sub fails only for an invalid path, and "lib" is a constant.
		panic(err)
	}
	return sub
}

// Apply sets what the engine needs: the library (before the others, and
// the kit after it when the host did not list the kit), ActionRequest (the
// host's own options are kept and come first), and Sessions when the host
// set none, binding each stateful instance to the signed-in user so an
// instance rendered for one user is "not found" for another. It also wraps
// AllowRedirectHost (the host's own check is kept and asked first), so
// SSOSignIn and OAuthConsent redirect to the identity provider or client
// the plugin chose for this request, and to no other host.
func (c *Client) Apply(o *brick.Options) {
	hasKit := false
	for _, l := range o.Libraries {
		if l.Name == LibraryName {
			return
		}
		if l.Name == kit.Name {
			hasKit = true
		}
	}
	libs := []brick.Library{c.Library()}
	libs = append(libs, o.Libraries...)
	if !hasKit {
		libs = append(libs, kit.Library())
	}
	o.Libraries = libs
	prev := o.ActionRequest
	o.ActionRequest = func(r *http.Request) []brick.RenderOption {
		var out []brick.RenderOption
		if prev != nil {
			out = prev(r)
		}
		return append(out, c.localeOption(r))
	}
	if o.Sessions == nil {
		o.Sessions = brick.SessionFunc(c.session)
	}
	// An identity provider or OAuth client is registered while the app
	// runs, so no fixed RedirectHosts can name it: the host's own check
	// runs first, then the one host an action of this request chose from
	// the plugin's records (awayTo). Nothing the browser sent picks it.
	prevAllow := o.AllowRedirectHost
	o.AllowRedirectHost = func(ctx context.Context, host string) bool {
		if prevAllow != nil && prevAllow(ctx, host) {
			return true
		}
		return scratchOf(ctx).allowsAway(host)
	}
	// A native OAuth client's redirect URI is on the app's own scheme
	// (com.example.app:/cb): the same, for the one scheme an action of
	// this request chose from the client's registration (awayTo).
	prevScheme := o.AllowRedirectScheme
	o.AllowRedirectScheme = func(ctx context.Context, scheme string) bool {
		if prevScheme != nil && prevScheme(ctx, scheme) {
			return true
		}
		return scratchOf(ctx).allowsAwayScheme(scheme)
	}
}

// session is the Sessions binder: the signed-in user's id, "" when signed
// out. It reads the core's session from the request Handler attached.
func (c *Client) session(r *http.Request) (string, error) {
	res, err := c.a.Session(r.Context())
	if err != nil {
		return "", nil
	}
	return res.User.ID, nil
}

// RenderOptions are the per-request options of a page render: the
// request's locale and the session binding Apply's Sessions checks. The
// request must have passed through Handler.
func (c *Client) RenderOptions(r *http.Request) []brick.RenderOption {
	id, _ := c.session(r)
	return []brick.RenderOption{c.localeOption(r), brick.WithSession(id)}
}

func (c *Client) localeOption(r *http.Request) brick.RenderOption {
	return brick.WithLocale(c.a.Locale(r.Context()))
}

// Handler attaches each request to the core and writes the effects its
// operations recorded (the session cookies) before the first byte, around
// brick's action handler and the app's pages:
//
//	mux.Handle(brick.DefaultAssetBase+brick.ActionEndpoint, ab.Handler(eng.ActionHandler()))
//	mux.Handle("/", ab.Handler(pages))
//
// A POST whose Origin the core does not trust is refused with 403 before
// anything runs: a sign-in has no session cookie for the pipeline's CSRF
// check to rest on, and without this a hostile page could sign a visitor
// into the attacker's account (authui refuses the same way).
func (c *Client) Handler(next http.Handler) http.Handler {
	inner := c.mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(withScratch(r.Context())))
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			req := authhttp.RequestOf(r, c.opts.HTTPOptions...)
			if !c.a.TrustsOrigin(req.Client.Origin) {
				http.Error(w, "cross-site request refused", http.StatusForbidden)
				return
			}
		}
		inner.ServeHTTP(w, r)
	})
}

// Page answers one page that holds auth components, on its own route: a GET
// renders it, a POST is brick's no-JavaScript form post (Engine.FormPost),
// answered with POST-redirect-GET, or with the page itself when the action
// failed (status 422, or 429 with Retry-After when the core rate-limited
// it) or left something to show once, such as a new
// authenticator's QR code, which is never stored to survive a redirect.
// Wrap it in Handler, or use Handle, which does.
func (c *Client) Page(eng *brick.Engine, page string) http.Handler {
	write := func(w http.ResponseWriter, r *http.Request, status int, opts ...brick.RenderOption) {
		html, err := eng.Render(r.Context(), page, nil, append(c.RenderOptions(r), opts...)...)
		if err != nil {
			c.a.Logger().Error("authbrick: render", "page", page, "error", err)
			http.Error(w, "render failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_, _ = w.Write(html)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			write(w, r, http.StatusOK, eng.FormResumeOption(w, r))
		case http.MethodPost:
			if !eng.IsFormPost(r) {
				http.Error(w, "not a form post", http.StatusBadRequest)
				return
			}
			out, err := eng.FormPost(r)
			if err != nil {
				eng.FormError(w, r, err)
				return
			}
			ans := c.OnFormPost(w, r, out)
			if !out.Failed && !ans.Show && (out.Resume.Handle == "" || eng.SetFormResume(w, r, out.Resume)) {
				http.Redirect(w, r, out.Location, http.StatusSeeOther)
				return
			}
			status := http.StatusOK
			if out.Failed {
				status = http.StatusUnprocessableEntity
			}
			if ans.Status != 0 {
				status = ans.Status
			}
			write(w, r, status, brick.WithFormResume(out.Resume))
		default:
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

// OnFormPost is how a form post without JavaScript is answered, for
// brick's site layer (site.Options.OnFormPost; ApplySite sets it) and for
// Page: the page itself when the action left something to show once (a
// new authenticator's QR code, recovery codes, an API key's secret), and
// 429 with Retry-After when the core rate-limited the call, as the JSON
// API answers, with the coded message in the form. The request must have
// passed through Handler.
func (c *Client) OnFormPost(w http.ResponseWriter, r *http.Request, out *brick.FormPostResult) bricksite.FormPostAnswer {
	sc := scratchOf(r.Context())
	ans := bricksite.FormPostAnswer{Show: sc.holdsOnce()}
	if out != nil && out.Failed {
		if err, st := sc.refusal(); st == http.StatusTooManyRequests {
			ans.Status = st
			authhttp.SetRetryAfter(w, err)
		}
	}
	return ans
}

// ApplySite is Apply for a site built with brick's site layer: Apply on
// its engine options, the per-request render options (RenderOptions,
// after the host's own Request), and OnFormPost (the host's own hook is
// kept: its Status wins, and either may ask to show the page). The site's
// handler must still be wrapped in Handler, and a page that shows a
// signed-in user's data must be rendered per request (brick:
// {per_request: true}).
func (c *Client) ApplySite(o *bricksite.Options) {
	c.Apply(&o.Engine)
	prevReq := o.Request
	o.Request = func(r *http.Request) []brick.RenderOption {
		var out []brick.RenderOption
		if prevReq != nil {
			out = prevReq(r)
		}
		return append(out, c.RenderOptions(r)...)
	}
	prevPost := o.OnFormPost
	o.OnFormPost = func(w http.ResponseWriter, r *http.Request, out *brick.FormPostResult) bricksite.FormPostAnswer {
		var host bricksite.FormPostAnswer
		if prevPost != nil {
			host = prevPost(w, r, out)
		}
		ans := c.OnFormPost(w, r, out)
		ans.Show = ans.Show || host.Show
		if host.Status != 0 {
			ans.Status = host.Status
		}
		return ans
	}
}

// Handle is Handler(Page(eng, page)).
func (c *Client) Handle(eng *brick.Engine, page string) http.Handler {
	return c.Handler(c.Page(eng, page))
}

// Paths returns the configured paths, defaults filled in.
func (c *Client) Paths() Paths { return c.paths }

// has reports whether the plugin named is registered.
func (c *Client) has(name string) bool {
	switch strings.ToLower(name) {
	case password.PluginName:
		return c.pw != nil
	case email.PluginName:
		return c.em != nil
	case magiclink.PluginName:
		return c.ml != nil
	case twofactor.PluginName:
		return c.tf != nil
	case terms.PluginName:
		return c.tm != nil
	case organization.PluginName:
		return c.org != nil
	case apikey.PluginName:
		return c.ak != nil
	case invite.PluginName:
		return c.inv != nil
	}
	for _, p := range c.a.Plugins() {
		if p.Name() == name {
			return true
		}
	}
	return false
}
