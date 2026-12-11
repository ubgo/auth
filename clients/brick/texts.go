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
	"authbrick.account.profile":         "Profile",
	"authbrick.account.name":            "Name",
	"authbrick.account.save":            "Save",
	"authbrick.account.profileSaved":    "Your profile was saved.",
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
}

// DefaultTexts returns every text key with its English: the template to
// translate into an auth.Messages map for Options.Texts.
func DefaultTexts() map[string]string { return maps.Clone(english) }

// text is key in the request's locale.
func (c *Client) text(ctx context.Context, key string) string {
	if c.opts.Texts != nil {
		if s, ok := c.opts.Texts.Message(c.a.Locale(ctx), key); ok {
			return s
		}
	}
	return english[key]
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
