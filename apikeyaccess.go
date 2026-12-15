package auth

import (
	"fmt"
	"slices"
)

// APIKeyAccess is one rule of WithAPIKeyAccess: the operations a request
// signed in with an API key may run as the key's user.
//
//ds:def id=core-apikeyaccess-r8m2qv5t owner=@khanakia stability=stable
type APIKeyAccess struct {
	// Plugins names whole plugins by their name (organization.PluginName,
	// CorePluginName): every SignedIn and SignedInOrPending operation of
	// each, except the ones an API key never runs (see WithAPIKeyAccess).
	Plugins []string
	// Operations names single operations by id.
	Operations []EndpointID
	// Scope, when set, is a scope the key must carry (CurrentScopes): a key
	// without it is refused these operations as before. Empty allows every
	// key of every configuration.
	Scope string
}

// WithAPIKeyAccess lets a request signed in with an API key run the
// operations the rules name, as the key's user, with every check the
// operation makes for a signed-in person (an organization's roles and
// permissions, the app's hooks). Off by default: without it, and for every
// operation no rule names, an API key is refused every SignedIn and
// SignedInOrPending operation with ErrAPIKeyRefused, as before.
//
// Use case: an app's command-line tool signs in once through a device flow
// and keeps an API key of its user; the app means the tool to do whatever
// the person's dashboard does with workspaces and members (list them,
// invite, change a role), so it names the organization plugin here.
//
// What an API key never runs, whatever a rule says:
//   - a FreshSignIn operation (a password or address change, deleting the
//     account, a new API key): a key is not a recent sign-in;
//   - a PendingSecondFactor operation, and finishing a session task
//     (CompleteSessionTask): a key is no session;
//   - an operation marked OpInfo.NoAPIKey: the core's session operations
//     (sign-out, the session list, revoking a session, switching the
//     device's account, refreshing) and every operation of the apikey
//     plugin, so a key cannot end its user's sessions or list, revoke or
//     make keys.
//
// New refuses a rule that names nothing, a plugin or an operation nothing
// registered (a typo would leave the operation refused), and an operation
// a key never runs (the rule would promise what the pipeline refuses). A
// whole plugin skips the operations a key never runs. A disabled operation
// may be named.
//
//ds:def id=opt-withapikeyaccess-k4w9nz3c owner=@khanakia stability=stable
func WithAPIKeyAccess(rules ...APIKeyAccess) Option {
	return func(s *settings) { s.apiKeyAccess = append(s.apiKeyAccess, rules...) }
}

// apiKeyAllowed is one wired rule: the operations it lets a key run, and
// the scope the key must carry.
type apiKeyAllowed struct {
	ops   map[EndpointID]struct{}
	scope string
}

// keyMayRun reports whether an API key may ever run an operation of info,
// whatever WithAPIKeyAccess says.
func keyMayRun(info OpInfo) bool {
	return !info.NoAPIKey && (info.Require == SignedIn || info.Require == SignedInOrPending)
}

// wireAPIKeyAccess checks WithAPIKeyAccess's rules against the wired
// operations and keeps each as the set of ids it allows. It runs after
// wireOperations.
func (a *Auth) wireAPIKeyAccess(rules []APIKeyAccess) error {
	plugins := map[string]bool{CorePluginName: true}
	for _, p := range a.plugins {
		plugins[p.Name()] = true
	}
	for i, r := range rules {
		if len(r.Plugins) == 0 && len(r.Operations) == 0 {
			return fmt.Errorf("%w: WithAPIKeyAccess rule %d names no plugin and no operation", ErrBadOperation, i)
		}
		allowed := apiKeyAllowed{ops: map[EndpointID]struct{}{}, scope: r.Scope}
		for _, name := range r.Plugins {
			if !plugins[name] {
				return fmt.Errorf("%w: WithAPIKeyAccess names plugin %q, which is not registered", ErrUnknownHookTarget, name)
			}
			for id, op := range a.opsByID {
				if op.Plugin() == name && keyMayRun(op.Info()) {
					allowed.ops[id] = struct{}{}
				}
			}
		}
		for _, id := range r.Operations {
			if _, off := a.disabled[id]; off {
				continue
			}
			op, ok := a.opsByID[id]
			if !ok {
				return fmt.Errorf("%w: WithAPIKeyAccess names %q", ErrUnknownHookTarget, id)
			}
			if !keyMayRun(op.Info()) {
				return fmt.Errorf("%w: WithAPIKeyAccess names %q, which an API key never runs (%s%s)", ErrBadOperation, id, op.Info().Require, noKeyNote(op.Info()))
			}
			allowed.ops[id] = struct{}{}
		}
		a.apiKeyAccess = append(a.apiKeyAccess, allowed)
	}
	return nil
}

// noKeyNote names OpInfo.NoAPIKey in a wiring error.
func noKeyNote(info OpInfo) string {
	if info.NoAPIKey {
		return ", NoAPIKey"
	}
	return ""
}

// apiKeyMayRun reports whether the API-key call c may run its operation
// under WithAPIKeyAccess: some rule names the operation, and the key
// carries the rule's scope when it sets one.
func (a *Auth) apiKeyMayRun(c *Call) bool {
	if len(a.apiKeyAccess) == 0 || !keyMayRun(c.Op) {
		return false
	}
	var scopes []string
	if c.ctx != nil {
		scopes, _ = CurrentScopes(c.ctx)
	}
	for _, r := range a.apiKeyAccess {
		if _, ok := r.ops[c.Op.ID]; !ok {
			continue
		}
		if r.scope == "" || slices.Contains(scopes, r.scope) {
			return true
		}
	}
	return false
}

// APIKeyMayRun reports whether a request signed in with an API key may run
// operation id under WithAPIKeyAccess, ignoring the rules' scopes: for a
// documentation page or an app's own check that lists what its keys reach.
func (a *Auth) APIKeyMayRun(id EndpointID) bool {
	for _, r := range a.apiKeyAccess {
		if _, ok := r.ops[id]; ok {
			return true
		}
	}
	return false
}
