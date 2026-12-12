package organization

import (
	"maps"
	"slices"
)

// The plugin's reads that a page asks for again and again in one request (the
// active selection, an organization, a role, the caller's organizations) go
// through auth.RequestRead with these keys, so an app that sets
// auth.WithRequestReadCache reads each once per request. The keys are
// unexported types, so no other package can collide with them, and each
// holds every id its answer depends on.
type (
	activeReadKey struct{ sessionID, userID string }
	orgReadKey    struct{ orgID string }
	roleReadKey   struct{ orgID, userID string }
	listReadKey   struct{ userID string }
)

// activeSel is the session's selection as readActive caches it.
type activeSel struct{ org, team *string }

// cloneStr copies a cached pointer, so a caller that writes through it never
// changes what the next reader of the request gets.
func cloneStr(s *string) *string {
	if s == nil {
		return nil
	}
	v := *s
	return &v
}

// clone copies the parts of o a caller could change in place (the logo
// pointer, the metadata bytes, the extra fields), so a cached organization
// stays as it was read.
func (o Org) clone() Org {
	o.Logo = cloneStr(o.Logo)
	o.Metadata = slices.Clone(o.Metadata)
	o.Fields = maps.Clone(o.Fields)
	return o
}
