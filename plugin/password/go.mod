// Module password is the password sign-in method. A separate module because
// argon2 lives in golang.org/x/crypto: an app without passwords never has it
// in its dependency graph, and the core module stays free of third-party
// dependencies.
module github.com/ubgo/auth/plugin/password

go 1.25.0

require (
	github.com/ubgo/auth v0.1.25
	github.com/ubgo/sqlb v0.1.11
	golang.org/x/crypto v0.52.0
)

require (
	github.com/ubgo/sqlb/contrib/migrate v0.1.25 // indirect
	golang.org/x/sys v0.45.0 // indirect
)
