package oauthprovider

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
)

// Turning DPoP off. A resource server that cannot check DPoP proofs, such
// as an MCP server behind ResourceGuard, refuses every DPoP-bound token.
// While the provider supports DPoP, a client that sends a proof at the
// token endpoint gets exactly such a token, which its MCP server then
// refuses. DisableDPoP makes the provider one that does not support DPoP
// (RFC 9449), so every client gets Bearer tokens its resource servers
// accept.

// ErrDPoPDisabled is a request from the app's own Go code that needs DPoP
// while DisableDPoP is set (or, for a resource, while DPoP is off for it
// under DisableDPoPForResources or DisableDPoPWhen): DPoPSigningAlgorithms
// at auth.New, a resource written with DPoPRequired (CreateResource,
// UpdateResource, PatchResource, SeedResources), or IssueTokens with a DPoP
// key in its Confirmation. Each
// is a contradiction in the configuration, so it fails rather than
// silently issuing a token the caller meant to be bound.
//
//ds:def id=oauthprovider-errdpopdisabled-6tq3wn8x owner=@khanakia stability=stable
var ErrDPoPDisabled = errors.New("oauthprovider: DisableDPoP is set, so nothing may require or bind DPoP")

// DisableDPoP turns DPoP (RFC 9449) off, for a provider whose resource
// servers cannot check DPoP proofs. Off by default: DPoP is supported.
// With it:
//   - discovery and every protected-resource document leave out
//     dpop_signing_alg_values_supported, so a client is not invited to use
//     DPoP;
//   - a DPoP header at the token endpoint is ignored and a Bearer token
//     issued (RFC 9449 section 5: a server that does not support DPoP
//     ignores the header; the client reads token_type), and dpop_jkt at
//     authorize is ignored likewise;
//   - a registration asking for dpop_bound_access_tokens is registered
//     without it, from every path (dynamic registration, CreateClient, the
//     owner routes, metadata documents): RFC 7591 lets the server replace
//     a value, and the answer shows the client what it got. A client stored
//     with the flag before is issued Bearer tokens;
//   - a resource with DPoPRequired cannot be written (ErrDPoPDisabled), and
//     a row stored with it before is refused at issuance (invalid_target),
//     since the provider cannot give it the bound tokens it requires;
//   - a code or refresh token already bound to a DPoP key is refused at the
//     token endpoint (invalid_grant) rather than traded for an unbound
//     token: the binding was its protection. The client authorizes again.
//
// Access tokens bound before the switch keep their checks at RequireToken,
// userinfo and introspection until they expire. auth.New logs a warning at
// every start while the option is on, and refuses it together with
// DPoPSigningAlgorithms.
//
//ds:def id=oauthprovider-disabledpop-4nk8vq2x owner=@khanakia stability=stable
func DisableDPoP() Option { return func(p *Plugin) { p.dpopOff = true } }

// DPoPOffFunc reports whether DPoP is off for one resource (an RFC 8707
// resource identifier, as a token request names it). At authorize and the
// token endpoint it runs inside the request's transaction, so a lookup in
// the app's own tables reads through auth.Conn(ctx) or the library's Go API
// with ctx, never a *sql.DB of the app's own (a second pool connection
// while this one is held); an error fails the request it was asked for (a
// server error), so a failed lookup never decides the binding either way.
type DPoPOffFunc func(ctx context.Context, resource string) (bool, error)

// DisableDPoPForResources turns DPoP off only for tokens whose resources
// are all among ids: the resource servers that cannot check DPoP proofs
// (MCP servers behind ResourceGuard), while every other client of the
// provider keeps DPoP. Repeated, the lists add up. An empty or blank id
// fails auth.New. For resources added at run time (the registry), use
// DisableDPoPWhen. What "off" means for one token request is DisableDPoP's
// list, limited to that request:
//   - a token request whose resources are all off: a proof is ignored and a
//     Bearer token issued, the client's dpop_bound_access_tokens is not
//     honoured for it, a code or refresh token already bound to a key is
//     refused (invalid_grant), a resource with DPoPRequired is refused
//     (invalid_target), and IssueTokens with a DPoP key is ErrDPoPDisabled;
//     dpop_jkt at authorize is ignored when the authorize request's
//     resources are all off;
//   - a request that also names a resource where DPoP is on keeps DPoP: a
//     proof binds the token, because dropping the binding would strip the
//     protection from the resource that checks it (the off resource then
//     refuses that token; ask for it alone);
//   - a request with no resource (an opaque token for userinfo or the app's
//     own API) keeps DPoP; the predicate is never asked about "".
//
// Discovery still advertises DPoP, since other clients use it; an off
// resource's own metadata document (ProtectedResource) leaves out
// dpop_signing_alg_values_supported. Registrations keep
// dpop_bound_access_tokens (it is honoured for the other resources).
// Writing a resource that is off with DPoPRequired is ErrDPoPDisabled.
// DisableDPoP turns DPoP off for every request and makes this redundant.
//
//ds:def id=oauthprovider-disabledpopforresources-7mz2kq4w owner=@khanakia stability=stable
func DisableDPoPForResources(ids ...string) Option {
	return func(p *Plugin) {
		for _, id := range ids {
			if id == "" || strings.ContainsFunc(id, unicode.IsSpace) {
				p.optErrs.JoinOptionErr(fmt.Errorf("oauthprovider.DisableDPoPForResources: %q is not one resource identifier", id))
				return
			}
		}
		set := slices.Clone(ids)
		p.dpopOffFor = append(p.dpopOffFor, func(_ context.Context, resource string) (bool, error) { return slices.Contains(set, resource), nil })
	}
}

// DisableDPoPWhen is DisableDPoPForResources with the decision made per
// resource at request time by off, for resources the app adds at run time
// (registry resources, a list in its own tables). Each resource of a
// request is asked about once; it is the same per-request rule. Repeated,
// a resource is off when any of them says so. A nil off fails auth.New.
//
//ds:def id=oauthprovider-disabledpopwhen-3hw9tn6c owner=@khanakia stability=stable
func DisableDPoPWhen(off DPoPOffFunc) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauthprovider.DisableDPoPWhen", off) {
			return
		}
		p.dpopOffFor = append(p.dpopOffFor, off)
	}
}

// dpopOffForResources reports whether DPoP is off for a request naming
// these resources (space separated): always under DisableDPoP; otherwise
// only when there is at least one resource and every one is off.
func (p *Plugin) dpopOffForResources(ctx context.Context, joined string) (bool, error) {
	if p.dpopOff {
		return true, nil
	}
	ids := splitResources(joined)
	if len(ids) == 0 || len(p.dpopOffFor) == 0 {
		return false, nil
	}
	for _, id := range ids {
		off, err := p.dpopOffForOne(ctx, id)
		if err != nil || !off {
			return false, err
		}
	}
	return true, nil
}

// dpopOffForOne asks the per-resource rules about one resource.
func (p *Plugin) dpopOffForOne(ctx context.Context, id string) (bool, error) {
	for _, f := range p.dpopOffFor {
		off, err := f(ctx, id)
		if err != nil {
			return false, err
		}
		if off {
			return true, nil
		}
	}
	return false, nil
}

// advertisedDPoPAlgs is dpop_signing_alg_values_supported: nil, left out,
// while DPoP is off.
func (p *Plugin) advertisedDPoPAlgs() []string {
	if p.dpopOff {
		return nil
	}
	return append([]string(nil), p.dpopAlgs...)
}

// validateDPoPOff refuses DisableDPoP with DPoPSigningAlgorithms at
// auth.New.
func (p *Plugin) validateDPoPOff() error {
	if p.dpopOff && p.dpopAlgsSet {
		return errors.Join(ErrDPoPDisabled, errors.New("oauthprovider.DPoPSigningAlgorithms configures the DPoP that DisableDPoP turns off"))
	}
	return nil
}

// resourceDPoPAlgs is the dpop_signing_alg_values_supported of one
// resource's metadata document: left out while DPoP is off for it. A rule
// that fails leaves it out too (and logs): the document must not invite a
// client to bind tokens its server may not check.
func (p *Plugin) resourceDPoPAlgs(ctx context.Context, resource string) []string {
	off, err := p.dpopOffForResources(ctx, resource)
	if err != nil {
		p.core.Logger().WarnContext(ctx, "oauthprovider: DisableDPoPWhen failed for a resource's metadata; DPoP left out", "resource", resource, "error", err)
		return nil
	}
	if off {
		return nil
	}
	return p.advertisedDPoPAlgs()
}

// checkResourceDPoP refuses a resource write that requires DPoP while it is
// off for that resource.
func (p *Plugin) checkResourceDPoP(ctx context.Context, r Resource) error {
	if !r.DPoPRequired {
		return nil
	}
	off, err := p.dpopOffForResources(ctx, r.Identifier)
	if err != nil {
		return err
	}
	if off {
		return ErrDPoPDisabled
	}
	return nil
}

// dpopOffBinding is tokenBinding while DPoP is off for the request: no key, whatever proof
// came, except that a grant already bound to a key (expected) is refused
// (invalid_grant) rather than traded for an unbound token.
func dpopOffBinding(expected string) (string, error) {
	if expected != "" {
		return "", ErrInvalidGrant
	}
	return "", nil
}

// dpopRequiredRefused refuses an issuance for a resource stored with
// DPoPRequired while DPoP is off: the provider cannot give it the bound
// tokens it requires (invalid_target), and says why in the log.
func (p *Plugin) dpopRequiredRefused(ctx context.Context, is issuance) error {
	p.core.Logger().WarnContext(ctx, "oauthprovider: a resource requires DPoP while DisableDPoP is on; no token issued", "resources", is.resource, "client_id", is.client.c.ClientID)
	return ErrInvalidTarget
}
