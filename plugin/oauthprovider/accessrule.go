package oauthprovider

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/ubgo/auth"
	"github.com/ubgo/auth/plugin/email"
)

// The whole-request access rule. ClientAccess decides from the client and
// the person only, which cannot express "Alice may use the docs API, only Bob
// may use the billing API" when every person's client is new (dynamic client
// registration, as MCP clients do): the rule has to see the resources (RFC
// 8707) the token is for. AccessRule is that rule, and it sees everything a
// decision could depend on, so a rule on scopes or on the step being taken
// needs no further hook.

// AccessStage names where an access decision is asked. The browser steps
// (authorize, continue, consent, code issue) refuse with the no-access page
// or ErrNoAccess; the token steps answer invalid_grant; the token check
// answers an inactive token.
type AccessStage string

// The stages, one per place the provider asks for an access decision.
const (
	// AccessStageAuthorize is an authorization request of a signed-in
	// person, before any gate or consent.
	AccessStageAuthorize AccessStage = "authorize"
	// AccessStageContinue is an authorization resumed after a gate's page
	// (Continue).
	AccessStageContinue AccessStage = "continue"
	// AccessStageConsent is the consent page's answer, asked before it is
	// recorded; Scopes are the ones asked for (the person may grant fewer,
	// and AccessStageCodeIssue then asks with those).
	AccessStageConsent AccessStage = "consent"
	// AccessStageCodeIssue is the last word before an authorization code is
	// stored, whatever route led there; Scopes are the ones granted.
	AccessStageCodeIssue AccessStage = "code_issue"
	// AccessStageCodeExchange is the token endpoint redeeming a code.
	AccessStageCodeExchange AccessStage = "code_exchange"
	// AccessStageRefresh is the token endpoint rotating a refresh token, so
	// a person removed from a resource gets no new token from it.
	AccessStageRefresh AccessStage = "refresh"
	// AccessStageExtensionGrant is an extension grant (ExtensionGrants) that
	// issues tokens for a person.
	AccessStageExtensionGrant AccessStage = "extension_grant"
	// AccessStageIssueTokens is IssueTokens minting tokens for a person from
	// Go.
	AccessStageIssueTokens AccessStage = "issue_tokens"
	// AccessStageTokenCheck is an issued access or refresh token checked by
	// introspection, or an access token by VerifyAccessToken (RequireToken,
	// userinfo): a refusal makes it inactive at once. A JWT access token a
	// resource server verifies by signature alone is never asked; it lives
	// until it expires.
	AccessStageTokenCheck AccessStage = "token_check"
)

// AccessStages lists every AccessStage, in the order a sign-in meets them.
var AccessStages = []AccessStage{
	AccessStageAuthorize, AccessStageContinue, AccessStageConsent, AccessStageCodeIssue,
	AccessStageCodeExchange, AccessStageRefresh, AccessStageExtensionGrant, AccessStageIssueTokens,
	AccessStageTokenCheck,
}

// AccessRequest is one access decision: may this person get (or keep using)
// a token through this client, for these resources and scopes.
type AccessRequest struct {
	// Client is the client as Client returns it.
	Client Client
	// User is the person, with their verified addresses (never an
	// unverified one).
	User AccessUser
	// Resources are the resources (RFC 8707) the token is for, resolved
	// from the registry: a resource declared only with ProtectedResource
	// has its Identifier alone. Empty when the request named none: the
	// provider applies no default resource, so such a token is opaque, has
	// no audience, and every RequireToken route that names its Resource
	// refuses it. At the code exchange and a refresh they are the ones that
	// request narrowed to.
	Resources []Resource
	// Scopes are the scopes as they will be granted (after a resource's
	// AllowedScopes narrowed them); at consent, the ones asked for.
	Scopes []string
	// Stage is where the decision is asked.
	Stage AccessStage
}

// HasResource reports whether the request is for resource, one of its
// Resources' identifiers.
func (r AccessRequest) HasResource(identifier string) bool {
	return slices.ContainsFunc(r.Resources, func(res Resource) bool { return res.Identifier == identifier })
}

// AccessRuleFunc decides one AccessRequest: nil lets the person on, any
// error refuses. Return ErrNoAccess (or an error wrapping it) for a refusal,
// and ErrUndecided (or an error wrapping it) when the rule could not decide,
// such as a lookup of its own that failed: every request and token check
// refuses on either, but RevokeRefused revokes only on ErrNoAccess (see
// ErrUndecided). It refuses the whole request: allowed for some of several
// resources and not all is a refusal, never a token narrowed in silence.
// An error the rule returns is never shown to anyone: the browser steps
// answer ErrNoAccess (or the NoAccessPage), the token endpoint
// invalid_grant (never invalid_target, which would tell a person which
// resources exist), and a token check an inactive token.
//
// Where ClientAccess runs inside the request's transaction, so does this
// rule (the token endpoint, continue, consent, introspection), so read and
// write the database through auth.Conn(ctx), or the library's Go API with
// this ctx, never through a *sql.DB of the app's own: that takes a second
// pool connection while this one is held, and enough concurrent requests
// doing it exhaust the pool and deadlock it (docs/concepts/transactions.md,
// "Hooks run inside the transaction").
type AccessRuleFunc func(ctx context.Context, req AccessRequest) error

// AccessRule installs the whole-request access rule; see AccessRuleFunc. It
// is asked at every place ClientAccess is (AccessStages, for every grant that
// acts for a person; never for client_credentials, which has none) and
// also when an issued token is checked (AccessStageTokenCheck). With
// ClientAccess also set, both must allow; ClientAccess is asked first. Off by
// default. Like ClientAccess it runs inside the request's transaction and
// reads through auth.Conn(ctx) (see AccessRuleFunc). A nil fn is a
// configuration error reported by auth.New.
func AccessRule(fn AccessRuleFunc) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauthprovider.AccessRule", fn) {
			return
		}
		p.accessRule = fn
	}
}

// ResourceAllowList builds an AccessRuleFunc from a lookup of each
// resource's list, the sibling of AllowListAccess keyed by resource instead
// of client: the person is let on when every resource of the request has a
// list and one of their verified addresses is on each. A resource the lookup
// does not know (found false) lets nobody in, so a new resource is closed
// until someone writes its list. A request for no resource is not this
// rule's to refuse: its token has no audience, which every RequireToken route
// that names its Resource refuses; pair it with ClientAccess to decide who
// may sign in to each client. The lookup runs on every decision, so it may
// read a list the app reloads at run time.
func ResourceAllowList(lookup func(ctx context.Context, resource Resource) (AllowList, bool)) AccessRuleFunc {
	return func(ctx context.Context, req AccessRequest) error {
		for _, r := range req.Resources {
			l, found := lookup(ctx, r)
			if !found || !l.AllowsUser(req.User) {
				return ErrNoAccess
			}
		}
		return nil
	}
}

// accessCheck is what a decision covers beyond the client and the person:
// the stage, the resources as a joined Resource field, and the scopes.
type accessCheck struct {
	stage     AccessStage
	resources string
	scopes    []string
}

// gated reports whether any access rule is set, so a decision needs the
// person loaded.
func (p *Plugin) gated() bool { return p.clientAccess != nil || p.accessRule != nil }

// accessUser loads the person a decision is about: the stored user and the
// verified addresses. A user that no longer exists is ErrNoAccess: a rule
// cannot vouch for nobody.
func (p *Plugin) accessUser(ctx context.Context, userID string) (AccessUser, error) {
	u, err := p.core.User(ctx, userID)
	if errors.Is(err, auth.ErrUserNotFound) {
		return AccessUser{}, ErrNoAccess
	}
	if err != nil {
		return AccessUser{}, err
	}
	ids, err := p.core.VerifiedIdentities(ctx, userID, email.KindEmail)
	if err != nil {
		return AccessUser{}, err
	}
	au := AccessUser{User: u, VerifiedEmails: make([]string, 0, len(ids))}
	for _, id := range ids {
		au.VerifiedEmails = append(au.VerifiedEmails, id.Value)
	}
	return au, nil
}

// ruleAllows asks AccessRule about one request; nil without a rule. A
// refusal is logged, annotated for the audit log and answered ErrNoAccess,
// whatever the rule returned. A database error resolving the resources is
// passed on as it is.
func (p *Plugin) ruleAllows(ctx context.Context, client Client, au AccessUser, chk accessCheck) error {
	decision, err := p.askRule(ctx, client, au, chk)
	if err != nil {
		return err
	}
	if decision != nil {
		p.ruleRefused(ctx, client, au, chk)
		return ErrNoAccess
	}
	return nil
}

// askRule is what AccessRule returned about one request, as it returned it
// (decision), or a database error resolving the resources (err); both nil
// without a rule. RevokeRefused tells a refusal from "could not decide" by
// decision.
func (p *Plugin) askRule(ctx context.Context, client Client, au AccessUser, chk accessCheck) (decision, err error) {
	if p.accessRule == nil {
		return nil, nil
	}
	resources, err := p.accessResources(ctx, chk.resources)
	if err != nil {
		return nil, err
	}
	req := AccessRequest{Client: client, User: au, Resources: resources, Scopes: slices.Clone(chk.scopes), Stage: chk.stage}
	return p.accessRule(ctx, req), nil
}

// ruleRefused logs and annotates an AccessRule refusal.
func (p *Plugin) ruleRefused(ctx context.Context, client Client, au AccessUser, chk accessCheck) {
	p.core.Logger().InfoContext(ctx, "oauthprovider: access rule refused", "client_id", client.ClientID, "user_id", au.User.ID, "stage", string(chk.stage), "resources", chk.resources)
	p.annotateRefusal(ctx, client.ClientID, au.User.ID, chk.resources)
}

// accessResources resolves a joined Resource field for a decision: each
// identifier's registry row (disabled or not: whether a resource still
// issues tokens is resourcePolicy's to say, before the rule is asked), or a
// Resource with the identifier alone for one declared only in code or
// deleted since a token named it.
func (p *Plugin) accessResources(ctx context.Context, joined string) ([]Resource, error) {
	ids := splitResources(joined)
	out := make([]Resource, 0, len(ids))
	for _, id := range ids {
		r, err := p.lookupResource(ctx, id)
		switch {
		case err == nil:
		case errors.Is(err, ErrInvalidTarget):
			r = Resource{Identifier: id}
		default:
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// annotateRefusal names the client, the person and the resources of a
// refused decision on the operation running in ctx, so the audit log's row
// for the refusal carries them. Outside an operation (IssueTokens from a
// job) nothing is recorded.
func (p *Plugin) annotateRefusal(ctx context.Context, clientID, userID, resources string) {
	auth.Annotate(ctx, auth.AnnotationClient, clientID)
	auth.Annotate(ctx, auth.AnnotationSubject, userID)
	if resources = strings.Join(splitResources(resources), listSeparator); resources != "" {
		auth.Annotate(ctx, auth.AnnotationResources, resources)
	}
}

// tokenRuleAllows asks AccessRule about an issued token at a token check;
// true without a rule or for a token that acts for no person (a client's
// own). A refusal is false; a failed read is an error, never "inactive".
func (p *Plugin) tokenRuleAllows(ctx context.Context, r tokenRow) (bool, error) {
	if p.accessRule == nil || deref(r.user) == "" {
		return true, nil
	}
	c, err := p.loadClient(ctx, r.client)
	if errors.Is(err, ErrClientNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	au, err := p.accessUser(ctx, *r.user)
	if errors.Is(err, ErrNoAccess) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	err = p.ruleAllows(ctx, c.client(), au, accessCheck{stage: AccessStageTokenCheck, resources: deref(r.resource), scopes: strings.Fields(r.scopes)})
	if errors.Is(err, ErrNoAccess) {
		return false, nil
	}
	return err == nil, err
}

// accessGrantError is an access refusal at the token endpoint: invalid_grant,
// its word for a grant that no longer holds. Any other error is passed on.
func accessGrantError(err error) error {
	if errors.Is(err, ErrNoAccess) {
		return ErrInvalidGrant
	}
	return err
}
