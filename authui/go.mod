// Module authui is the optional set of server-rendered pages. A separate
// module because it builds on the password plugin, which brings argon2
// (golang.org/x/crypto); an app that builds its own pages never has either.
module github.com/ubgo/auth/authui

go 1.25.0

require (
	github.com/ubgo/auth v0.1.17
	github.com/ubgo/auth/plugin/password v0.1.5
)

require (
	github.com/ubgo/sqlb v0.1.10 // indirect
	github.com/ubgo/sqlb/contrib/migrate v0.1.17 // indirect
	golang.org/x/crypto v0.52.0 // indirect
	golang.org/x/sys v0.45.0 // indirect
)
