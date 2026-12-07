package oauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/ubgo/auth"
)

// Providers that change while the app runs.
//
// WithProviders fixes the providers when the plugin is built: changing one
// means building the plugin again, which an app does by restarting. An app
// whose administrator sets up sign-in from inside the app (a settings page
// that takes a Google client, or the issuer of the company's own single
// sign-on) needs the provider to appear the moment it is saved and to go when
// it is switched off, in every process the app runs, without a restart.
//
// WithProviderSource declares the names such providers live under. The
// routes of each name (start and callback) exist from the start, because the
// transports mount routes once; the provider behind a name is asked of the
// source on every request that reaches it, and on every listing of the
// providers. A name whose source answers "none" behaves like a provider that
// is not configured: it is not listed, has no sign-in method, and its start
// and callback answer ErrProviderNotSetUp.

// ProviderSource supplies the provider in use under a name declared with
// WithProviderSource, while the app runs.
type ProviderSource interface {
	// Provider is the provider in use under name now, and ok false when
	// there is none (not set up yet, switched off, removed). It is called on
	// every start, callback and listing that reaches name, so it should
	// answer from memory and build a provider again only when its
	// configuration changed: a provider keeps state worth keeping (an OpenID
	// Connect provider caches its discovery document and keys). The
	// provider's Name must be name. An error is logged with the name and
	// the call treated as "none"; it must not hold a secret.
	Provider(ctx context.Context, name string) (prov Provider, ok bool, err error)
}

// ProviderSourceFunc adapts a function to ProviderSource.
type ProviderSourceFunc func(ctx context.Context, name string) (Provider, bool, error)

// Provider calls f.
func (f ProviderSourceFunc) Provider(ctx context.Context, name string) (Provider, bool, error) {
	return f(ctx, name)
}

// ErrProviderNotSetUp is a start or callback for a name declared with
// WithProviderSource whose source has no provider now: not set up yet,
// switched off or removed.
var ErrProviderNotSetUp = auth.NewError("oauth.provider_not_set_up", http.StatusNotFound, "This way of signing in is not set up.")

// ErrProviderSource is a configuration error of WithProviderSource: a nil
// source, no names, a name that is not route-safe, or a name used twice or
// also given to WithProviders.
var ErrProviderSource = errors.New("oauth: WithProviderSource")

// sourceSlot is one WithProviderSource call: its source and its names.
type sourceSlot struct {
	src   ProviderSource
	names []string
}

// WithProviderSource declares names whose provider src supplies while the
// app runs (see ProviderSource). Each name gets a start and a callback route
// (/<name>/start, /<name>/callback) and a start rate limit; the provider
// behind it is asked of src at each request, so a provider an administrator
// saves is in use at once and one switched off is gone at once, in every
// process that asks the same source.
//
// The names are fixed: they are route segments, the redirect addresses
// registered at the providers, and the provider names accounts are stored
// under. A name may not also be given to WithProviders, nor declared twice.
// A provider from a source serves the redirect sign-in flow (start and
// callback, the Go API's Start and Callback, re-authentication, token
// refresh, profile reads and revocation on unlink); ID-token sign-in,
// provider logout routes and form-post callbacks are mounted only for
// providers given to WithProviders, because their routes depend on what the
// provider is. AllowProviderInitiated and SkipBrokenProviders apply to
// WithProviders' providers only.
//
// The plugin applies the same checks to a provider from a source as to one
// given at start (ValidateProvider) each time it gets one, and treats a
// provider that fails them as none, logging why. AllowList's hosted-domain
// hint and check apply to providers given to WithProviders and are fixed at
// auth.New: a source whose Google provider must stay in a Workspace domain
// that is a run-time setting builds it with GoogleWorkspace from the
// current value, which carries both the hint and the hd check; one whose
// owned domains are a setting builds it with GoogleOwnedDomains.
func WithProviderSource(src ProviderSource, names ...string) Option {
	return func(p *Plugin) {
		if p.optErrs.RefuseNil("oauth.WithProviderSource", src) {
			return
		}
		p.sources = append(p.sources, sourceSlot{src: src, names: append([]string(nil), names...)})
	}
}

// sourceNames is every name declared with WithProviderSource, in order.
func (p *Plugin) sourceNames() []string {
	var out []string
	for _, s := range p.sources {
		out = append(out, s.names...)
	}
	return out
}

// validateSources is WithProviderSource's part of Validate.
func (p *Plugin) validateSources() error {
	seen := make([]string, 0, len(p.providers))
	for _, prov := range p.providers {
		seen = append(seen, prov.Name())
	}
	for _, s := range p.sources {
		if len(s.names) == 0 {
			return fmt.Errorf("%w: a source with no names", ErrProviderSource)
		}
		for _, name := range s.names {
			if !auth.KindNamePattern.MatchString(name) {
				return fmt.Errorf("%w: name %q must match %s", ErrProviderSource, name, auth.KindNamePattern)
			}
			if slices.Contains(seen, name) {
				return fmt.Errorf("%w: the name %q is used twice", ErrProviderSource, name)
			}
			seen = append(seen, name)
		}
	}
	return nil
}

// fromSource is the provider a source supplies under name now, nil when the
// name is not a source's, the source has none, or what it gave fails the
// checks (logged).
func (p *Plugin) fromSource(ctx context.Context, name string) Provider {
	for _, s := range p.sources {
		if !slices.Contains(s.names, name) {
			continue
		}
		prov, ok, err := s.src.Provider(ctx, name)
		switch {
		case err != nil:
			p.warn("oauth: provider source failed", "provider", name, "error", err)
			return nil
		case !ok || prov == nil:
			return nil
		case prov.Name() != name:
			p.warn("oauth: provider source gave a provider of another name", "provider", name, "got", prov.Name())
			return nil
		}
		if err := ValidateProvider(prov); err != nil {
			p.warn("oauth: provider source gave a provider that fails its checks", "provider", name, "error", err)
			return nil
		}
		if err := p.checkTrust(prov); err != nil {
			p.warn("oauth: provider source gave a provider that fails its checks", "provider", name, "error", err)
			return nil
		}
		return prov
	}
	return nil
}

// warn logs through the core's logger once the plugin is wired.
func (p *Plugin) warn(msg string, args ...any) {
	if p.core != nil {
		p.core.Logger().Warn(msg, args...)
	}
}

// sourceOps defines the start and callback operations of every name
// declared with WithProviderSource, each asking the source for the provider
// when it runs.
func (p *Plugin) sourceOps() {
	for _, name := range p.sourceNames() {
		p.starts = append(p.starts, providerOp{name, auth.Define(
			auth.OpInfo{ID: StartEndpoint(name), Kind: auth.Query, Require: auth.Public, Path: stepPath(name, stepStart)},
			func(ctx context.Context, c *auth.Call, in StartRequest) (StartResult, error) {
				prov := p.fromSource(ctx, name)
				if prov == nil {
					return StartResult{}, ErrProviderNotSetUp
				}
				return p.doStart(ctx, c, prov, in)
			})})
		p.callbacks = append(p.callbacks, providerOp{name, auth.Define(
			auth.OpInfo{ID: CallbackEndpoint(name), Kind: auth.Query, Require: auth.Public, Path: stepPath(name, stepCallback), SignIn: true},
			func(ctx context.Context, c *auth.Call, in CallbackRequest) (CallbackResult, error) {
				prov := p.fromSource(ctx, name)
				if prov == nil {
					// As doCallback does first: the flow binding is single
					// use, and the browser lands on the error page.
					c.Effects.BindFlow("", time.Time{})
					p.redirectOnError(c, p.errorURL)
					return CallbackResult{}, ErrProviderNotSetUp
				}
				return p.doCallback(ctx, c, prov, in)
			})})
	}
}
