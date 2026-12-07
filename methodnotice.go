package auth

import (
	"context"
	"errors"
	"strings"
	"time"
)

// Sign-in method notices. Whoever holds a user's session can add a way in of
// their own: an email address or a phone number they verify, a provider
// account they link. From then on they can sign in as the user from
// anywhere, whatever happens to the session. So when a plugin adds one, the
// user's other verified identities are told (PurposeSignInMethodAdded), each
// one, so the owner sees it in the inbox or on the phone they already use.
// On by default wherever a kind can carry a message (a sign-in or recovery
// kind with a delivering plugin: email with a mailer, phone with an SMS
// sender); WithoutSignInMethodNotices turns it off.

// PurposeSignInMethodAdded is the purpose of the message that tells a user a
// way to sign in was added to their account. Its Data is
// SignInMethodAddedData, and it carries English DefaultSubject and
// DefaultText, so every delivering plugin has wording; an app's own
// templates, per locale through the delivering plugin, win over them.
//
//ds:def id=core-purposesigninmethodadded-4wq9nk2v owner=@khanakia stability=stable
const PurposeSignInMethodAdded Purpose = "sign_in_method_added"

// SignInMethodAddedData is Message.Data for PurposeSignInMethodAdded: what
// was added, when, and from where.
//
//ds:def id=core-signinmethodaddeddata-7nk3wq5v owner=@khanakia stability=stable
type SignInMethodAddedData struct {
	// Method is the plugin that added it: "email", "phone", "oauth", "sso",
	// "ldap".
	Method string `json:"method"`
	// Value is what was added: the address or the number, or for a provider
	// account the address the provider gave ("" when it gave none).
	Value string `json:"value,omitempty"`
	// Provider names the provider of a linked account; "" otherwise.
	Provider string    `json:"provider,omitempty"`
	At       time.Time `json:"at"`
	// IP and UserAgent are the request's; IP is "" under WithoutIPTracking.
	IP        string `json:"ip,omitempty"`
	UserAgent string `json:"userAgent,omitempty"`
}

// WithoutSignInMethodNotices turns the sign-in method notice off: adding a
// verified address or number, or linking a provider, SSO or directory
// account, then tells nobody. For an app that tells its users itself (from the audit log, a
// data hook), or that adds identities in bulk from server-side code.
//
//ds:def id=opt-withoutsigninmethodnotices-2kq8wn5v owner=@khanakia stability=stable
func WithoutSignInMethodNotices() Option {
	return func(s *settings) { s.noMethodNotice = true }
}

// SignInMethodNotices reports whether NotifySignInMethodAdded sends.
func (a *Auth) SignInMethodNotices() bool { return a.methodNotice }

// signInMethodSubject is the English subject of the notice.
const signInMethodSubject = "A new way to sign in was added to your account"

// NotifySignInMethodAdded tells userID's verified identities of every kind
// that signs in or recovers (CanLogin or CanRecover), except the one
// whose id is except (the identity just added, or "" for a provider
// account), that d was added. A plugin calls it in the operation's
// transaction once the new way in is in place; each message is sent after
// the commit, like every Deliver, so a rolled-back add tells nobody. A kind
// with no delivering plugin is skipped. Nothing is sent under
// WithoutSignInMethodNotices, in a Quiet context, or when the user has no
// other verified identity (an account that signed in only with a provider
// has nowhere to be told; the audit log still records the operation). At
// defaults to now; IP is blanked under WithoutIPTracking.
//
//ds:def id=core-notifysigninmethodadded-9vw3kq7n owner=@khanakia stability=stable
func (a *Auth) NotifySignInMethodAdded(ctx context.Context, userID, except string, d SignInMethodAddedData) error {
	if !a.methodNotice || isQuiet(ctx) {
		return nil
	}
	if d.At.IsZero() {
		d.At = a.now()
	}
	if !a.trackIP {
		d.IP = ""
	}
	m := Message{Purpose: PurposeSignInMethodAdded, Data: d, DefaultSubject: signInMethodSubject, DefaultText: signInMethodText(d)}
	for _, k := range a.cfg.Identifiers {
		if !k.CanLogin && !k.CanRecover {
			continue
		}
		ids, err := a.VerifiedIdentities(ctx, userID, k.Name)
		if err != nil {
			return err
		}
		for _, idn := range ids {
			if idn.ID == except {
				continue
			}
			if err := a.Deliver(ctx, idn, m); err != nil {
				if errors.Is(err, ErrNoDeliverer) {
					break
				}
				return err
			}
		}
	}
	return nil
}

// signInMethodText is the English body: what was added, when, from where,
// and what to do if it was not the user.
func signInMethodText(d SignInMethodAddedData) string {
	var what string
	switch {
	case d.Provider != "" && d.Value != "":
		what = "a " + d.Provider + " account (" + d.Value + ")"
	case d.Provider != "":
		what = "a " + d.Provider + " account"
	case d.Method == "phone":
		what = "the phone number " + d.Value
	case d.Value != "":
		what = "the email address " + d.Value
	default:
		what = "a new sign-in method"
	}
	var b strings.Builder
	b.WriteString("A new way to sign in was added to your account: " + what + ". It can now be used to sign in as you.\n\n")
	if d.UserAgent != "" {
		b.WriteString("Device: " + d.UserAgent + "\n")
	}
	if d.IP != "" {
		b.WriteString("IP address: " + d.IP + "\n")
	}
	b.WriteString("Time: " + d.At.UTC().Format(time.RFC1123) + "\n\n")
	b.WriteString("If this was you, you can ignore this message. If it was not, sign in, remove it from your account, change your password and sign out every other session.")
	return b.String()
}
