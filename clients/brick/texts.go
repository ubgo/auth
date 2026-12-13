package authbrick

import (
	"context"
	"maps"
	"strings"
)

// Text keys every component reads through ubauth.texts("<component>"),
// which answers the keys under "authbrick.<component>." with the prefix cut
// off. They are looked up in Options.Texts in the request's locale, and a
// key it lacks shows its English (DefaultTexts).
const (
	textPrefix = "authbrick."

	TextProfileSaved    = "authbrick.account.profileSaved"
	TextPasswordChanged = "authbrick.account.passwordChanged"
)

// The ?notice= keys a redirect may carry, and the texts they select: a fixed
// set, so a link can never make a page show text the app did not write.
const (
	queryNotice        = "notice"
	noticeCheck        = "check"
	noticeReset        = "reset"
	noticeVerified     = "verified"
	noticeSignedOut    = "signedout"
	noticeEmailChanged = "emailchanged"
)

var notices = map[string]string{
	noticeCheck:        "authbrick.notice.check",
	noticeReset:        "authbrick.notice.reset",
	noticeVerified:     "authbrick.notice.verified",
	noticeSignedOut:    "authbrick.notice.signedOut",
	noticeEmailChanged: "authbrick.notice.emailChanged",
}

// english is every text key with its English.
var english = map[string]string{
	"authbrick.notice.check":        "Check your inbox for the next step.",
	"authbrick.notice.reset":        "Your password was changed. Sign in with the new one.",
	"authbrick.notice.verified":     "Your email address is verified.",
	"authbrick.notice.signedOut":    "You are signed out.",
	"authbrick.notice.emailChanged": "Your email address was changed.",

	"authbrick.signIn.title":       "Sign in",
	"authbrick.signIn.description": "Welcome back. Sign in to continue.",
	"authbrick.signIn.identifier":  "Email",
	"authbrick.signIn.password":    "Password",
	"authbrick.signIn.remember":    "Keep me signed in",
	"authbrick.signIn.submit":      "Sign in",
	"authbrick.signIn.forgot":      "Forgot your password?",
	"authbrick.signIn.magicLink":   "Email me a sign-in link",
	"authbrick.signIn.noAccount":   "No account yet?",
	"authbrick.signIn.signUp":      "Create one",
	"authbrick.signIn.or":          "or",

	"authbrick.signUp.title":       "Create your account",
	"authbrick.signUp.description": "It takes less than a minute.",
	"authbrick.signUp.name":        "Name",
	"authbrick.signUp.identifier":  "Email",
	"authbrick.signUp.password":    "Password",
	"authbrick.signUp.terms":       "I accept the terms",
	"authbrick.signUp.submit":      "Create account",
	"authbrick.signUp.haveAccount": "Already have an account?",
	"authbrick.signUp.signIn":      "Sign in",

	"authbrick.forgot.title":       "Reset your password",
	"authbrick.forgot.description": "Enter your email and we will send you a link to choose a new password.",
	"authbrick.forgot.identifier":  "Email",
	"authbrick.forgot.submit":      "Send the link",
	"authbrick.forgot.back":        "Back to sign in",

	"authbrick.reset.title":       "Choose a new password",
	"authbrick.reset.description": "Pick a password you do not use anywhere else.",
	"authbrick.reset.password":    "New password",
	"authbrick.reset.submit":      "Save the password",
	"authbrick.reset.noToken":     "This link is incomplete. Ask for a new one.",
	"authbrick.reset.again":       "Ask for a new link",

	"authbrick.verify.title":       "Verify your email",
	"authbrick.verify.description": "Confirm that this address is yours.",
	"authbrick.verify.submit":      "Verify my email",
	"authbrick.verify.noToken":     "This link is incomplete. Open the link from the email again.",

	"authbrick.verifyNotice.title":       "Verify your email address",
	"authbrick.verifyNotice.description": "Open the link we sent to {email} to confirm the address.",
	"authbrick.verifyNotice.resend":      "Send the link again",
	"authbrick.verifyNotice.sent":        "We sent a new link. It can take a minute to arrive.",
	"authbrick.verifyNotice.none":        "Your email address is verified.",
	"authbrick.verifyNotice.tryLater":    "You asked for a new link a few times already. Try again later.",

	"authbrick.confirmChange.title":       "Confirm your new email",
	"authbrick.confirmChange.description": "Confirm the change of your sign-in address.",
	"authbrick.confirmChange.submit":      "Confirm the change",

	"authbrick.magic.title":       "Sign in with a link",
	"authbrick.magic.description": "We will email you a link that signs you in.",
	"authbrick.magic.identifier":  "Email",
	"authbrick.magic.submit":      "Email me a link",
	"authbrick.magic.back":        "Sign in with a password",

	"authbrick.magicCallback.title":       "Finish signing in",
	"authbrick.magicCallback.description": "Continue to sign in on this device.",
	"authbrick.magicCallback.submit":      "Sign me in",

	"authbrick.twoFactor.title":       "Two-step verification",
	"authbrick.twoFactor.description": "Enter the code from your authenticator app, or one of your recovery codes.",
	"authbrick.twoFactor.code":        "Code",
	"authbrick.twoFactor.submit":      "Verify",

	"authbrick.twoFactorSetup.title":       "Two-step verification",
	"authbrick.twoFactorSetup.off":         "Add a second step to your sign-in with an authenticator app.",
	"authbrick.twoFactorSetup.on":          "Two-step verification is on.",
	"authbrick.twoFactorSetup.start":       "Turn on",
	"authbrick.twoFactorSetup.scan":        "Scan this code with your authenticator app, or enter the key by hand.",
	"authbrick.twoFactorSetup.key":         "Setup key",
	"authbrick.twoFactorSetup.code":        "Code from the app",
	"authbrick.twoFactorSetup.confirm":     "Confirm",
	"authbrick.twoFactorSetup.restart":     "Start again",
	"authbrick.twoFactorSetup.lost":        "The setup code is shown only once. Start again to get a new one.",
	"authbrick.twoFactorSetup.recovery":    "Save these recovery codes. Each signs you in once if you lose your device; they are shown only now.",
	"authbrick.twoFactorSetup.disable":     "Turn off",
	"authbrick.twoFactorSetup.regenerate":  "New recovery codes",
	"authbrick.twoFactorSetup.currentCode": "Current code",

	"authbrick.userButton.account": "Account",
	"authbrick.userButton.signOut": "Sign out",
	"authbrick.userButton.signIn":  "Sign in",
	"authbrick.userButton.menu":    "Account menu",

	"authbrick.signOut.submit":     "Sign out",
	"authbrick.signOut.everywhere": "Sign out everywhere",

	"authbrick.account.title":           "Account",
	"authbrick.account.description":     "Your profile, how you sign in, and where you are signed in.",
	"authbrick.account.profile":         "Profile",
	"authbrick.account.name":            "Name",
	"authbrick.account.save":            "Save",
	"authbrick.account.profileSaved":    "Your profile was saved.",
	"authbrick.account.email":           "Email",
	"authbrick.account.verified":        "Verified",
	"authbrick.account.notVerified":     "Not verified",
	"authbrick.account.password":        "Password",
	"authbrick.account.current":         "Current password",
	"authbrick.account.new":             "New password",
	"authbrick.account.change":          "Change password",
	"authbrick.account.passwordChanged": "Your password was changed. Your other sessions were signed out.",
	"authbrick.account.sessions":        "Sessions",
	"authbrick.account.sessionsHint":    "Devices signed in to your account.",
	"authbrick.account.thisDevice":      "This device",
	"authbrick.account.on":              "on",
	"authbrick.account.revoke":          "Sign out",
	"authbrick.account.revokeQuestion":  "Sign this device out?",
	"authbrick.account.signOutAll":      "Sign out everywhere",
	"authbrick.account.cancel":          "Cancel",

	"authbrick.signIn.passkey":      "Sign in with a passkey",
	"authbrick.signIn.continueWith": "Continue with",
	"authbrick.signIn.lastUsed":     "Last used",

	"authbrick.webauthn.cancelled":   "The request was cancelled or no key answered. Try again.",
	"authbrick.webauthn.unsupported": "This browser cannot use passkeys or security keys.",
	"authbrick.webauthn.exists":      "This key is already registered to your account.",

	"authbrick.passkeys.title":           "Passkeys",
	"authbrick.passkeys.description":     "Sign in with your fingerprint, face or screen lock instead of a password.",
	"authbrick.passkeys.empty":           "No passkeys yet.",
	"authbrick.passkeys.add":             "Add a passkey",
	"authbrick.passkeys.name":            "Name",
	"authbrick.passkeys.namePlaceholder": "Laptop",
	"authbrick.passkeys.rename":          "Rename",
	"authbrick.passkeys.remove":          "Remove",
	"authbrick.passkeys.added":           "Added",
	"authbrick.passkeys.lastUsed":        "last used",
	"authbrick.passkeys.synced":          "Synced",

	"authbrick.roles.owner":  "Owner",
	"authbrick.roles.admin":  "Admin",
	"authbrick.roles.member": "Member",

	"authbrick.orgSwitcher.label":    "Switch organization",
	"authbrick.orgSwitcher.none":     "No organization",
	"authbrick.orgSwitcher.settings": "Organization settings",
	"authbrick.orgSwitcher.create":   "Create organization",

	"authbrick.createOrg.title":       "Create an organization",
	"authbrick.createOrg.description": "Invite your team and work together.",
	"authbrick.createOrg.name":        "Name",
	"authbrick.createOrg.slug":        "URL name",
	"authbrick.createOrg.slugHint":    "Lowercase letters, numbers and dashes.",
	"authbrick.createOrg.submit":      "Create organization",

	"authbrick.organization.title":       "Organization",
	"authbrick.organization.description": "Its members, invitations and settings.",
	"authbrick.organization.noneHint":    "Create one to invite your team, or ask for an invitation.",
	"authbrick.organization.none":        "You are not in an organization yet.",
	"authbrick.organization.choose":      "Choose the organization to open.",
	"authbrick.organization.open":        "Open",
	"authbrick.organization.create":      "Create organization",

	"authbrick.members.title":          "Members",
	"authbrick.members.description":    "People who belong to this organization.",
	"authbrick.members.you":            "You",
	"authbrick.members.role":           "Role",
	"authbrick.members.change":         "Change",
	"authbrick.members.remove":         "Remove",
	"authbrick.members.leave":          "Leave",
	"authbrick.members.joined":         "Joined",
	"authbrick.members.member":         "Member",
	"authbrick.members.actions":        "Actions",
	"authbrick.members.actionsFor":     "Actions for",
	"authbrick.members.roleFor":        "Role for",
	"authbrick.members.ask":            "Remove…",
	"authbrick.members.cancel":         "Cancel",
	"authbrick.members.confirm":        "Confirm removal",
	"authbrick.members.removeQuestion": "Remove {name} from this organization? They lose access right away.",
	"authbrick.members.leaveQuestion":  "Leave this organization? You lose access right away.",
	"authbrick.members.empty":          "No members.",

	"authbrick.invitations.title":         "Invitations",
	"authbrick.invitations.description":   "Invite people by email; they join with the role you choose.",
	"authbrick.invitations.email":         "Email addresses",
	"authbrick.invitations.role":          "Role",
	"authbrick.invitations.send":          "Send invitation",
	"authbrick.invitations.sent":          "Invitation sent.",
	"authbrick.invitations.sentMany":      "{count} invitations sent.",
	"authbrick.invitations.listHint":      "Separate several addresses with commas.",
	"authbrick.invitations.maxHint":       "Up to {max} at a time.",
	"authbrick.invitations.problemsLabel": "Not sent:",
	"authbrick.invitations.invalid":       "Not a valid email address",
	"authbrick.invitations.duplicate":     "Already invited or listed twice",
	"authbrick.invitations.over":          "Over the limit of {max} per invite",
	"authbrick.invitations.fix":           "Nothing was sent. Fix the addresses below.",
	"authbrick.invitations.none":          "Add at least one email address.",
	"authbrick.invitations.expires":       "expires",
	"authbrick.invitations.resend":        "Resend",
	"authbrick.invitations.cancel":        "Cancel",
	"authbrick.invitations.empty":         "No pending invitations.",
	"authbrick.invitations.pending":       "Pending invitations",
	"authbrick.invitations.actionsFor":    "Actions for",

	"authbrick.myInvitations.title":       "Invitations",
	"authbrick.myInvitations.description": "Organizations that invited you.",
	"authbrick.myInvitations.as":          "as",
	"authbrick.myInvitations.accept":      "Accept",
	"authbrick.myInvitations.decline":     "Decline",
	"authbrick.myInvitations.empty":       "No invitations are waiting for you.",
	"authbrick.myInvitations.emptyHint":   "When an organization invites you, it shows up here.",
	"authbrick.myInvitations.suggested":   "Organizations at your email domain",
	"authbrick.myInvitations.join":        "Join",
	"authbrick.myInvitations.requested":   "Requested",

	"authbrick.domains.title":                "Domains",
	"authbrick.domains.description":          "People with an address at a verified domain can join this organization.",
	"authbrick.domains.domain":               "Domain",
	"authbrick.domains.add":                  "Add domain",
	"authbrick.domains.verified":             "Verified",
	"authbrick.domains.unverified":           "Not verified",
	"authbrick.domains.record":               "Add this TXT record to the domain's DNS, then verify:",
	"authbrick.domains.verify":               "Verify",
	"authbrick.domains.remove":               "Remove",
	"authbrick.domains.empty":                "No domains yet.",
	"authbrick.domains.enrollment":           "Sign-ups at this domain",
	"authbrick.domains.role":                 "Role",
	"authbrick.domains.save":                 "Save",
	"authbrick.domains.manual_invitation":    "Invite by hand",
	"authbrick.domains.automatic_invitation": "Invite them",
	"authbrick.domains.automatic_suggestion": "Let them ask to join",
	"authbrick.domains.automatic_join":       "Add them as members",
	"authbrick.domains.requests":             "Requests to join",
	"authbrick.domains.approve":              "Approve",
	"authbrick.domains.reject":               "Reject",

	"authbrick.apiKeys.title":           "API keys",
	"authbrick.apiKeys.description":     "Keys let your scripts and services call the API as you.",
	"authbrick.apiKeys.name":            "Name",
	"authbrick.apiKeys.namePlaceholder": "Deploy script",
	"authbrick.apiKeys.days":            "Expires after (days)",
	"authbrick.apiKeys.daysHint":        "Leave empty for the default.",
	"authbrick.apiKeys.create":          "Create key",
	"authbrick.apiKeys.created":         "Created",
	"authbrick.apiKeys.lastUsed":        "last used",
	"authbrick.apiKeys.expires":         "expires",
	"authbrick.apiKeys.disabled":        "Disabled",
	"authbrick.apiKeys.revoke":          "Revoke",
	"authbrick.apiKeys.empty":           "No API keys yet.",
	"authbrick.apiKeys.newKey":          "Copy this key now: it is not shown again.",
	"authbrick.apiKeys.copy":            "Copy key",
	"authbrick.apiKeys.copied":          "Copied",
	"authbrick.apiKeys.copyFailed":      "Copy failed",

	"authbrick.securityKeys.title":           "Security keys",
	"authbrick.securityKeys.description":     "Use a hardware key as your second step when you sign in.",
	"authbrick.securityKeys.empty":           "No security keys yet.",
	"authbrick.securityKeys.add":             "Add a security key",
	"authbrick.securityKeys.name":            "Name",
	"authbrick.securityKeys.namePlaceholder": "Blue key",
	"authbrick.securityKeys.code":            "Current code",
	"authbrick.securityKeys.codeHint":        "A code from your authenticator app, or a recovery code.",
	"authbrick.securityKeys.remove":          "Remove",
	"authbrick.securityKeys.added":           "Added",
	"authbrick.securityKeys.lastUsed":        "last used",

	"authbrick.connected.title":              "Connected accounts",
	"authbrick.connected.description":        "Sign in with these instead of a password.",
	"authbrick.connected.connect":            "Connect",
	"authbrick.connected.disconnect":         "Disconnect",
	"authbrick.connected.disconnectQuestion": "Disconnect this account?",
	"authbrick.connected.notConnected":       "Not connected",
	"authbrick.connected.connected":          "connected",
	"authbrick.connected.cancel":             "Cancel",

	"authbrick.setupMFA.title":       "Set up two-step verification",
	"authbrick.setupMFA.description": "Your account needs a second step at sign-in before you can go on.",
	"authbrick.setupMFA.continue":    "Continue",
}

// DefaultTexts returns every text key with its English: the template to
// translate into an auth.Messages map for Options.Texts.
func DefaultTexts() map[string]string { return maps.Clone(english) }

// Noun is the word the organization components use for an organization in
// their English text, such as "workspace" or "team". One is the singular;
// Many defaults to One+"s"; A, the singular with its article, defaults to
// "a "+One, or "an "+One when One starts with a vowel letter. The
// capitalized forms ("Workspace settings") are derived.
type Noun struct {
	One  string
	Many string
	A    string
}

// nounExempt are keys whose "organization" is the user's company, not the
// plugin's organization: they keep the word.
var nounExempt = map[string]bool{"authbrick.sso.description": true}

// englishFor is the English text with n in place of "organization" in
// every key the organization components show; the zero Noun keeps it.
func englishFor(n Noun) map[string]string {
	out := maps.Clone(english)
	one := strings.TrimSpace(n.One)
	if one == "" {
		return out
	}
	many := strings.TrimSpace(n.Many)
	if many == "" {
		many = one + "s"
	}
	a := strings.TrimSpace(n.A)
	if a == "" {
		a = "a " + one
		if strings.ContainsRune("aeiouAEIOU", rune(one[0])) {
			a = "an " + one
		}
	}
	r := strings.NewReplacer(
		"an organization", a, "An organization", upperFirst(a),
		"organizations", many, "Organizations", upperFirst(many),
		"organization", one, "Organization", upperFirst(one),
	)
	for k, v := range out {
		if !nounExempt[k] {
			out[k] = r.Replace(v)
		}
	}
	return out
}

// upperFirst capitalizes the first letter of s.
func upperFirst(s string) string {
	for i, c := range s {
		return strings.ToUpper(string(c)) + s[i+len(string(c)):]
	}
	return s
}

// text is key in the request's locale.
func (c *Client) text(ctx context.Context, key string) string {
	if c.opts.Texts != nil {
		if s, ok := c.opts.Texts.Message(c.a.Locale(ctx), key); ok {
			return s
		}
	}
	return c.english[key]
}

// rolePrefix is the text key of a role's label: authbrick.roles.<role id>.
const rolePrefix = textPrefix + "roles."

// roleLabel is a role id as people read it, wherever a component shows
// one (members, invitations, domains, the invitations page): the app's
// own text for authbrick.roles.<id> in the request's locale (Options.Texts,
// any id, so a role the app added gets its own label and translations),
// else the English of a built-in role, else the id itself with its first
// letter capitalised and _ or - read as spaces ("viewer" is "Viewer",
// "billing_admin" "Billing admin"), so a role nobody labelled never shows
// as a raw lower-case id beside "Admin".
func (c *Client) roleLabel(ctx context.Context, id string) string {
	if id == "" {
		return ""
	}
	if c.opts.Texts != nil {
		if s, ok := c.opts.Texts.Message(c.a.Locale(ctx), rolePrefix+id); ok {
			return s
		}
	}
	if s, ok := c.english[rolePrefix+id]; ok {
		return s
	}
	return upperFirst(strings.NewReplacer("_", " ", "-", " ").Replace(id))
}

// fnRoleLabel answers ubauth.role_label("viewer").
func (c *Client) fnRoleLabel(ctx context.Context, args []any, kw map[string]any) (any, error) {
	return c.roleLabel(ctx, str(args, kw, "role")), nil
}

// fnTexts answers ubauth.texts("signIn"): every key of that component, its
// prefix cut, in the request's locale.
func (c *Client) fnTexts(ctx context.Context, args []any, kw map[string]any) (any, error) {
	prefix := textPrefix + str(args, kw, "component") + "."
	out := map[string]any{}
	for k := range english {
		if name, ok := strings.CutPrefix(k, prefix); ok {
			out[name] = c.text(ctx, k)
		}
	}
	return out, nil
}
