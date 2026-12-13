package authbrick

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	scriptstarlark "github.com/ubgo/brick/contrib/script-starlark"
	"go.starlark.net/starlark"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/authhttp"
	"github.com/ubgo/auth/plugin/email"
	"github.com/ubgo/auth/plugin/password"
	"github.com/ubgo/auth/plugin/terms"
	"github.com/ubgo/brick"
)

// fn is one ubauth function: the action's (or render's) context, then the
// script's positional and keyword arguments.
type fn = func(ctx context.Context, args []any, kw map[string]any) (any, error)

// Globals returns the ubauth script global, for a host that assembles its
// own scriptstarlark.Options.Globals.
func (c *Client) Globals() starlark.StringDict {
	return starlark.StringDict{GlobalName: scriptstarlark.ContextModule(GlobalName, c.funcs())}
}

// WithGlobals adds ubauth to o.Globals. A global the host already set under
// that name wins, as kitstarlark.WithKit's rule is.
func (c *Client) WithGlobals(o scriptstarlark.Options) scriptstarlark.Options {
	g := make(starlark.StringDict, len(o.Globals)+1)
	for k, v := range c.Globals() {
		g[k] = v
	}
	for k, v := range o.Globals {
		g[k] = v
	}
	o.Globals = g
	return o
}

// funcs is every ubauth function. The ones that change who is signed in
// end the action with a redirect to a path fixed at startup.
func (c *Client) funcs() map[string]fn {
	return map[string]fn{
		"has":     c.fnHas,
		"session": c.fnSession,
		"texts":   c.fnTexts,
		// role_label is one role id's label (texts.go roleLabel).
		"role_label": c.fnRoleLabel,
		"paths":      c.fnPaths,
		"notice":     c.fnNotice,
		"token":      c.fnToken,
		"app":        func(context.Context, []any, map[string]any) (any, error) { return c.opts.AppName, nil },
		"locale":     func(ctx context.Context, _ []any, _ map[string]any) (any, error) { return c.a.Locale(ctx), nil },
		"terms_version": func(context.Context, []any, map[string]any) (any, error) {
			if c.tm == nil {
				return "", nil
			}
			return c.tm.Version(), nil
		},

		"sign_in":              c.fnSignIn,
		"sign_up":              c.fnSignUp,
		"forgot":               c.fnForgot,
		"reset":                c.fnReset,
		"verify_email":         c.fnVerifyEmail,
		"magic_send":           c.fnMagicSend,
		"magic_sign_in":        c.fnMagicSignIn,
		"sign_out":             c.fnSignOut,
		"sign_out_all":         c.fnSignOutAll,
		"update_profile":       c.fnUpdateProfile,
		"change_password":      c.fnChangePassword,
		"sessions":             c.fnSessions,
		"revoke_session":       c.fnRevokeSession,
		"confirm_email_change": c.fnConfirmEmailChange,
		// email_addresses and email_resend_verification serve
		// VerifyEmailNotice (verifyemail.go).
		"email_addresses":           c.fnEmailAddresses,
		"email_resend_verification": c.fnEmailResendVerification,

		"two_factor_verify":       c.fnTwoFactorVerify,
		"providers":               c.fnProviders,
		"last_method":             c.fnLastMethod,
		"connected_accounts":      c.fnConnectedAccounts,
		"unlink_account":          c.fnUnlinkAccount,
		"passkey_login_begin":     c.fnPasskeyLoginBegin,
		"passkey_login_finish":    c.fnPasskeyLoginFinish,
		"passkeys":                c.fnPasskeys,
		"passkey_register_begin":  c.fnPasskeyRegisterBegin,
		"passkey_register_finish": c.fnPasskeyRegisterFinish,
		"passkey_rename":          c.fnPasskeyRename,
		"passkey_remove":          c.fnPasskeyRemove,
		"security_keys":           c.fnSecurityKeys,
		"security_key_begin":      c.fnSecurityKeyBegin,
		"security_key_finish":     c.fnSecurityKeyFinish,
		"security_key_remove":     c.fnSecurityKeyRemove,
		"orgs":                    c.fnOrgs,
		"org_set_active":          c.fnOrgSetActive,
		"org_create":              c.fnOrgCreate,
		"org_members":             c.fnOrgMembers,
		"org_set_role":            c.fnOrgSetRole,
		"org_remove_member":       c.fnOrgRemoveMember,
		"org_invite":              c.fnOrgInvite,
		"org_invitations":         c.fnOrgInvitations,
		"org_resend_invitation":   c.fnOrgResendInvitation,
		"org_cancel_invitation":   c.fnOrgCancelInvitation,
		"my_invitations":          c.fnMyInvitations,
		"invitation_accept":       c.fnInvitationAccept,
		"invitation_reject":       c.fnInvitationReject,
		"org_domains":             c.fnOrgDomains,
		"org_add_domain":          c.fnOrgAddDomain,
		"org_verify_domain":       c.fnOrgVerifyDomain,
		"org_update_domain":       c.fnOrgUpdateDomain,
		"org_remove_domain":       c.fnOrgRemoveDomain,
		"org_decide_request":      c.fnOrgDecideRequest,
		"domain_suggestions":      c.fnDomainSuggestions,
		"accept_suggestion":       c.fnAcceptSuggestion,
		"invites":                 c.fnInvites,
		"invite_create":           c.fnInviteCreate,
		"invite_code":             c.fnInviteCode,
		"invite_cancel":           c.fnInviteCancel,
		"invite_query":            c.fnInviteQuery,
		"api_keys":                c.fnAPIKeys,
		"api_key_create":          c.fnAPIKeyCreate,
		"api_key_secret":          c.fnAPIKeySecret,
		"api_key_revoke":          c.fnAPIKeyRevoke,
		"two_factor_status":       c.fnTwoFactorStatus,
		"two_factor_enroll":       c.fnTwoFactorEnroll,
		"two_factor_pending":      c.fnTwoFactorPending,
		"two_factor_confirm":      c.fnTwoFactorConfirm,
		"two_factor_disable":      c.fnTwoFactorDisable,
		"two_factor_regenerate":   c.fnTwoFactorRegenerate,
		"recovery_codes":          c.fnRecoveryCodes,
		"admin_users":             c.fnAdminUsers,
		"admin_can":               c.fnAdminCan,
		"admin_user":              c.fnAdminUser,
		"admin_notice":            c.fnAdminNotice,
		"admin_ban":               c.fnAdminBan,
		"admin_unban":             c.fnAdminUnban,
		"admin_set_role":          c.fnAdminSetRole,
		"admin_revoke_session":    c.fnAdminRevokeSession,
		"admin_revoke_sessions":   c.fnAdminRevokeSessions,
		"admin_two_factor":        c.fnAdminTwoFactor,
		"admin_set_password":      c.fnAdminSetPassword,
		"admin_remove":            c.fnAdminRemove,
		"admin_impersonate":       c.fnAdminImpersonate,
		"impersonation":           c.fnImpersonation,
		"stop_impersonating":      c.fnStopImpersonating,
		"audit_events":            c.fnAuditEvents,
		"phone_signs_in":          c.fnPhoneSignsIn,
		"phone_send_code":         c.fnPhoneSendCode,
		"phone_sent":              c.fnPhoneSent,
		"phone_sign_in":           c.fnPhoneSignIn,
		"phone_numbers":           c.fnPhoneNumbers,
		"phone_add":               c.fnPhoneAdd,
		"phone_verify":            c.fnPhoneVerify,
		"phone_resend":            c.fnPhoneResend,
		"phone_remove":            c.fnPhoneRemove,
		"phone_primary":           c.fnPhonePrimary,
		"username":                c.fnUsername,
		"username_available":      c.fnUsernameAvailable,
		"username_set":            c.fnUsernameSet,
		"terms_pending":           c.fnTermsPending,
		"terms_accept":            c.fnTermsAccept,
		"captcha":                 c.fnCaptcha,
		"continue_step":           c.fnContinueStep,
		"sso_signs_in":            c.fnSSOSigns,
		"sso_sign_in":             c.fnSSOSignIn,
		"siwe_begin":              c.fnSIWEBegin,
		"siwe_verify":             c.fnSIWEVerify,
		"device":                  c.fnDevice,
		"device_decide":           c.fnDeviceDecide,
		"consent":                 c.fnConsent,
		"consent_answer":          c.fnConsentAnswer,
		"challenge_start":         c.fnChallengeStart,
		"challenge_started":       c.fnChallengeStarted,
		"challenge_finish":        c.fnChallengeFinish,
		"challenge":               c.fnChallenge,
		"challenge_approve":       c.fnChallengeApprove,
	}
}

// str reads a keyword (or the first positional) argument as a string.
func str(args []any, kw map[string]any, name string) string {
	if v, ok := kw[name]; ok {
		if s, ok := v.(string); ok {
			return s
		}
		return fmt.Sprint(v)
	}
	if len(args) > 0 {
		if s, ok := args[0].(string); ok {
			return s
		}
	}
	return ""
}

// flag reads a keyword argument as a boolean: a checkbox posts "on", a
// script passes True.
func flag(kw map[string]any, name string) bool {
	switch v := kw[name].(type) {
	case bool:
		return v
	case string:
		return v != "" && v != "false" && v != "0"
	}
	return false
}

// ok is a success answer with extra fields.
func ok(extra map[string]any) map[string]any {
	out := map[string]any{"ok": true}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

// fail is a refused call: its code, its message in the request's locale
// (the server's catalogue, never a string in a template) and its status.
func (c *Client) fail(ctx context.Context, err error) map[string]any {
	if errors.Is(err, auth.ErrOperationNotWired) {
		// A part of a plugin the app did not turn on (organization's
		// Domains, say): not available, which hides the component, rather
		// than an internal error.
		err = auth.ErrUnknownOperation
	}
	info := c.a.ErrorInfo(ctx, err)
	scratchOf(ctx).refused(err, info.Status)
	if info.Code == auth.ErrInternal.Code {
		c.a.Logger().Error("authbrick: call failed", "error", err)
	}
	return map[string]any{"ok": false, "code": info.Code, "error": info.Message, "status": int64(info.Status)}
}

// missing answers a call whose plugin is not registered.
func (c *Client) missing(ctx context.Context) map[string]any {
	return c.fail(ctx, auth.ErrUnknownOperation)
}

// redirect ends the action at path: the browser navigates there, and a
// no-JavaScript post is answered with a 303 to it.
func redirect(ctx context.Context, path string) error {
	if eff := brick.EffectsFrom(ctx); eff != nil {
		return eff.Redirect(path)
	}
	return nil
}

func (c *Client) fnHas(_ context.Context, args []any, kw map[string]any) (any, error) {
	return c.has(str(args, kw, "name")), nil
}

// fnSession is who is signed in, for templates: {signedIn, user: {id,
// name, image, initials}, tasks}. A signed-out or pending session is
// signedIn False.
func (c *Client) fnSession(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	res, err := c.a.Session(ctx)
	if err != nil {
		return map[string]any{"signedIn": false}, nil
	}
	user := map[string]any{"id": res.User.ID, "name": res.User.Name, "image": res.User.Image, "initials": initials(res.User.Name), "email": ""}
	if ids, err := c.a.Identities(ctx, res.User.ID); err == nil {
		for _, id := range ids {
			if id.Kind == email.KindEmail && (user["email"] == "" || id.IsPrimary) {
				user["email"] = id.Value
			}
		}
	}
	if user["initials"] == "" {
		// An account with no name shows the first letter of its address.
		user["initials"] = initials(user["email"].(string))
	}
	tasks := make([]any, 0, len(res.Tasks))
	for _, t := range res.Tasks {
		tasks = append(tasks, string(t))
	}
	return map[string]any{"signedIn": true, "user": user, "tasks": tasks}, nil
}

// initials: "Ada Lovelace" → "AL", "ada" → "A".
func initials(name string) string {
	parts := strings.Fields(name)
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return strings.ToUpper(string([]rune(parts[0])[:1]))
	}
	return strings.ToUpper(string([]rune(parts[0])[:1]) + string([]rune(parts[len(parts)-1])[:1]))
}

func (c *Client) fnPaths(context.Context, []any, map[string]any) (any, error) {
	p := c.paths
	return map[string]any{
		"signIn": p.SignIn, "signUp": p.SignUp, "forgotPassword": p.ForgotPassword, "resetPassword": p.ResetPassword,
		"verifyEmail": p.VerifyEmail, "magicLink": p.MagicLink, "magicLinkSend": p.MagicLinkSend, "twoFactor": p.TwoFactor, "account": p.Account,
		"confirmEmailChange": p.ConfirmEmailChange, "setupMFA": p.SetupMFA, "organization": p.Organization, "createOrganization": p.CreateOrganization, "invitations": p.Invitations, "adminUsers": p.AdminUsers, "adminUser": p.AdminUser, "afterSignIn": c.opts.AfterSignIn, "afterSignOut": c.opts.AfterSignOut,
	}, nil
}

// query is the page's query string: the request a page render or an action
// runs for (the action's is the posting page's, sent by the runtime).
func query(ctx context.Context) url.Values {
	if r, ok := authhttp.HTTPRequest(ctx); ok {
		if r.URL.Path == brick.DefaultAssetBase+brick.ActionEndpoint {
			if u, err := url.Parse(brick.CurrentURLFrom(ctx)); err == nil {
				return u.Query()
			}
			return url.Values{}
		}
		return r.URL.Query()
	}
	return url.Values{}
}

// fnNotice is the text of the page's ?notice= key, from a fixed set, so a
// link can never make a page show text the app did not write.
func (c *Client) fnNotice(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	key, ok := notices[query(ctx).Get(queryNotice)]
	if !ok {
		return "", nil
	}
	return c.text(ctx, key), nil
}

// fnToken is the ?token= of a mailed link, rendered into the one-button
// confirm form: only the POST spends it, since mail scanners open links.
func (c *Client) fnToken(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	return query(ctx).Get("token"), nil
}

// withNotice is path with a ?notice= key.
func withNotice(path, notice string) string {
	return path + "?" + queryNotice + "=" + url.QueryEscape(notice)
}

func (c *Client) fnSignIn(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.pw == nil {
		return c.missing(ctx), nil
	}
	remember := flag(kw, "remember")
	c.passCaptcha(ctx, kw)
	res, err := c.pw.SignIn(ctx, password.SignInRequest{Identifier: str(args, kw, "identifier"), Password: password.Secret(str(nil, kw, "password")), Remember: &remember})
	if err != nil {
		return c.fail(ctx, err), nil
	}
	to := c.next(ctx, res.Token, res.SecondFactorRequired)
	return ok(map[string]any{"next": to}), redirect(ctx, to)
}

func (c *Client) fnSignUp(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.pw == nil {
		return c.missing(ctx), nil
	}
	if c.tm != nil {
		if str(nil, kw, "terms") != c.tm.Version() {
			return c.fail(ctx, terms.ErrNotAccepted), nil
		}
		// The terms plugin reads the version from this header when the user
		// row is created; a form cannot set headers, so the client does.
		if r, ok := authhttp.HTTPRequest(ctx); ok {
			r.Header.Set(terms.TermsHeader, c.tm.Version())
		}
	}
	c.setInviteHeader(ctx, str(nil, kw, "invite"))
	c.passCaptcha(ctx, kw)
	res, err := c.pw.SignUp(ctx, password.SignUpRequest{Identifier: str(args, kw, "identifier"), Password: password.Secret(str(nil, kw, "password")), Name: str(nil, kw, "name")})
	if err != nil {
		return c.fail(ctx, err), nil
	}
	if res.VerificationRequired {
		to := withNotice(c.paths.SignIn, noticeCheck)
		return ok(map[string]any{"next": to}), redirect(ctx, to)
	}
	to := c.next(ctx, res.Token, res.SecondFactorRequired)
	return ok(map[string]any{"next": to}), redirect(ctx, to)
}

// fnForgot always answers the same, whether the account exists or not.
func (c *Client) fnForgot(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.pw == nil {
		return c.missing(ctx), nil
	}
	c.passCaptcha(ctx, kw)
	if _, err := c.pw.Forgot(ctx, str(args, kw, "identifier")); err != nil {
		return c.fail(ctx, err), nil
	}
	to := withNotice(c.paths.SignIn, noticeCheck)
	return ok(map[string]any{"next": to}), redirect(ctx, to)
}

func (c *Client) fnReset(ctx context.Context, _ []any, kw map[string]any) (any, error) {
	if c.pw == nil {
		return c.missing(ctx), nil
	}
	if err := c.pw.Reset(ctx, password.ResetRequest{Token: auth.WireToken(str(nil, kw, "token")), Password: password.Secret(str(nil, kw, "password"))}); err != nil {
		return c.fail(ctx, err), nil
	}
	to := withNotice(c.paths.SignIn, noticeReset)
	return ok(map[string]any{"next": to}), redirect(ctx, to)
}

func (c *Client) fnVerifyEmail(ctx context.Context, _ []any, kw map[string]any) (any, error) {
	if c.em == nil {
		return c.missing(ctx), nil
	}
	if _, err := c.em.Verify(ctx, auth.Token(str(nil, kw, "token"))); err != nil {
		return c.fail(ctx, err), nil
	}
	to := withNotice(c.paths.SignIn, noticeVerified)
	if _, err := c.a.Session(ctx); err == nil {
		to = withNotice(c.paths.Account, noticeVerified)
	}
	return ok(map[string]any{"next": to}), redirect(ctx, to)
}

func (c *Client) fnConfirmEmailChange(ctx context.Context, _ []any, kw map[string]any) (any, error) {
	if c.em == nil {
		return c.missing(ctx), nil
	}
	if _, err := c.em.ConfirmChange(ctx, auth.Token(str(nil, kw, "token"))); err != nil {
		return c.fail(ctx, err), nil
	}
	to := withNotice(c.paths.Account, noticeEmailChanged)
	return ok(map[string]any{"next": to}), redirect(ctx, to)
}

func (c *Client) fnMagicSend(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if c.ml == nil {
		return c.missing(ctx), nil
	}
	c.passCaptcha(ctx, kw)
	if err := c.ml.Send(ctx, str(args, kw, "identifier")); err != nil {
		return c.fail(ctx, err), nil
	}
	to := withNotice(c.paths.SignIn, noticeCheck)
	return ok(map[string]any{"next": to}), redirect(ctx, to)
}

func (c *Client) fnMagicSignIn(ctx context.Context, _ []any, kw map[string]any) (any, error) {
	if c.ml == nil {
		return c.missing(ctx), nil
	}
	res, err := c.ml.SignIn(ctx, auth.Token(str(nil, kw, "token")))
	if err != nil {
		return c.fail(ctx, err), nil
	}
	to := c.next(ctx, res.Token, res.SecondFactorRequired)
	return ok(map[string]any{"next": to}), redirect(ctx, to)
}

func (c *Client) fnSignOut(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if err := c.a.SignOut(ctx); err != nil && !errors.Is(err, auth.ErrSignedOut) {
		return c.fail(ctx, err), nil
	}
	to := withNotice(c.opts.AfterSignOut, noticeSignedOut)
	return ok(map[string]any{"next": to}), redirect(ctx, to)
}

func (c *Client) fnSignOutAll(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	if err := c.a.SignOutAll(ctx); err != nil && !errors.Is(err, auth.ErrSignedOut) {
		return c.fail(ctx, err), nil
	}
	to := withNotice(c.opts.AfterSignOut, noticeSignedOut)
	return ok(map[string]any{"next": to}), redirect(ctx, to)
}

func (c *Client) fnUpdateProfile(ctx context.Context, args []any, kw map[string]any) (any, error) {
	name := strings.TrimSpace(str(args, kw, "name"))
	if _, err := c.a.UpdateProfile(ctx, auth.ProfileRequest{Name: &name}); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(map[string]any{"notice": c.text(ctx, TextProfileSaved)}), nil
}

// fnChangePassword signs the other sessions out (the plugin's default).
func (c *Client) fnChangePassword(ctx context.Context, _ []any, kw map[string]any) (any, error) {
	if c.pw == nil {
		return c.missing(ctx), nil
	}
	if err := c.pw.Change(ctx, password.ChangeRequest{Current: password.Secret(str(nil, kw, "current")), New: password.Secret(str(nil, kw, "new"))}); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(map[string]any{"notice": c.text(ctx, TextPasswordChanged)}), nil
}

// fnSessions lists the user's sessions in the row shape the kit's
// SessionList draws. Last active is lastSeconds (seconds from now), which
// the list writes in the request's locale (the component passes
// ubauth.locale()), so the client keeps no words of its own for it.
func (c *Client) fnSessions(ctx context.Context, _ []any, _ map[string]any) (any, error) {
	res, err := c.a.ListSessions(ctx)
	if err != nil {
		return c.fail(ctx, err), nil
	}
	rows := make([]any, 0, len(res.Sessions))
	now := c.a.Now()
	for _, s := range res.Sessions {
		browser, os := describeAgent(s.UserAgent)
		rows = append(rows, map[string]any{
			// The core keeps no place name, so location stays empty.
			"id": s.ID, "device": os, "browser": browser, "os": os, "ip": s.IP, "location": "",
			"lastSeconds": int64(s.LastSeenAt.Sub(now) / time.Second), "current": s.Current,
			"icon": "monitor",
		})
	}
	return ok(map[string]any{"sessions": rows}), nil
}

func (c *Client) fnRevokeSession(ctx context.Context, args []any, kw map[string]any) (any, error) {
	if err := c.a.RevokeSession(ctx, str(args, kw, "id")); err != nil {
		return c.fail(ctx, err), nil
	}
	return ok(nil), nil
}

// describeAgent turns a User-Agent into a browser and a system name; an
// unknown agent is "Browser" on "Unknown device".
func describeAgent(ua string) (browser, os string) {
	browser, os = "Browser", "Unknown device"
	for _, b := range [][2]string{{"Edg/", "Edge"}, {"Firefox/", "Firefox"}, {"Chrome/", "Chrome"}, {"Safari/", "Safari"}} {
		if strings.Contains(ua, b[0]) {
			browser = b[1]
			break
		}
	}
	for _, o := range [][2]string{{"iPhone", "iPhone"}, {"iPad", "iPad"}, {"Android", "Android"}, {"Mac OS X", "macOS"}, {"Windows", "Windows"}, {"Linux", "Linux"}} {
		if strings.Contains(ua, o[0]) {
			os = o[1]
			break
		}
	}
	return browser, os
}

// scratch holds what an action shows once and never stores: a new
// authenticator's secret and QR address, fresh recovery codes, a new API
// key's secret. The re-render
// of the same request reads it; a reload or a redirect does not find it.
type scratch struct {
	mu      sync.Mutex
	values  map[string]any
	failure error
	status  int
	// away is the one other site's host an action of this request may
	// redirect to (awayTo): kept apart from values, so a redirect is not
	// mistaken for something the page must show once.
	away string
	// awayScheme is the one native app's scheme an action of this request
	// may redirect to (awayTo), lower case.
	awayScheme string
}

type scratchKey struct{}

func withScratch(ctx context.Context) context.Context {
	return context.WithValue(ctx, scratchKey{}, &scratch{values: map[string]any{}})
}

func scratchOf(ctx context.Context) *scratch {
	s, _ := ctx.Value(scratchKey{}).(*scratch)
	return s
}

func (s *scratch) set(k string, v any) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values[k] = v
}

func (s *scratch) get(k string) any {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.values[k]
}

// allowAway lets this request's redirect go to host (awayTo).
func (s *scratch) allowAway(host string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.away = host
}

// allowsAway reports whether an action of this request chose host.
func (s *scratch) allowsAway(host string) bool {
	if s == nil || host == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.away == host
}

// allowAwayScheme lets this request's redirect go to a native app's
// scheme (awayTo).
func (s *scratch) allowAwayScheme(scheme string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.awayScheme = strings.ToLower(scheme)
}

// allowsAwayScheme reports whether an action of this request chose scheme.
func (s *scratch) allowsAwayScheme(scheme string) bool {
	if s == nil || scheme == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.awayScheme == scheme
}

// refused keeps the first refused call of this request and its status, so
// Page answers a rate-limited form post with 429 and Retry-After instead of
// the plain 422 of a refused form.
func (s *scratch) refused(err error, status int) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failure == nil {
		s.failure, s.status = err, status
	}
}

// refusal is the first refused call of this request, and its status.
func (s *scratch) refusal() (error, int) {
	if s == nil {
		return nil, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failure, s.status
}

// holdsOnce reports whether this request has something to show once, so
// Page renders the answer instead of redirecting it away.
func (s *scratch) holdsOnce() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.values) > 0
}
