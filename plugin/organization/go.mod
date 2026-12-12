// Module organization is the organization plugin: groups of users with
// members, roles and invitations. A separate module because grouping users
// is not authentication: an app that has no organizations never pulls it in,
// and its later redesign (nested kinds, app-defined permissions) ships
// without touching the core.
module github.com/ubgo/auth/plugin/organization

go 1.24.0

require (
	github.com/ubgo/auth v0.1.26-0.20261212204822-93763e05d0f7
	github.com/ubgo/auth/plugin/access v0.1.5
	github.com/ubgo/sqlb v0.1.11
	github.com/ubgo/sqlb/contrib/migrate v0.1.25
)
