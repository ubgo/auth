// Module brick-demo is the runnable demo of clients/brick. It is its own
// module because it needs brick, which is not released yet: it builds with
// GOPRIVATE=github.com/ubgo/brick and is left out of the repository's
// go.work, CI and Taskfile loops until brick ships (clients/brick/README.md).
module github.com/ubgo/auth/examples/brick-demo

go 1.25.0

require (
	github.com/ubgo/auth v0.1.25
	github.com/ubgo/auth/clients/brick v0.0.0
	github.com/ubgo/auth/plugin/password v0.1.7
	github.com/ubgo/brick v0.1.0
	github.com/ubgo/brick/contrib/assets-http v0.0.0-20261211131803-4d7b3db510fc
	github.com/ubgo/brick/contrib/kit-starlark v0.0.0-20261211131803-4d7b3db510fc
	github.com/ubgo/brick/contrib/script-starlark v0.1.0
	github.com/ubgo/sqlb v0.1.11
	modernc.org/sqlite v1.58.0
)

require (
	github.com/dustin/go-humanize v1.0.1 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.0.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/ubgo/sqlb/contrib/migrate v0.1.25 // indirect
	go.starlark.net v0.0.0-20260908191801-89a6a09411d5 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/crypto v0.52.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	modernc.org/libc v1.75.6 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)

// The client library comes from this checkout. brick's contrib modules
// require v0.1.0 of brick, not tagged yet: point it at the same commit.
replace (
	github.com/ubgo/auth/clients/brick => ../../clients/brick
	github.com/ubgo/brick v0.1.0 => github.com/ubgo/brick v0.0.0-20261211131803-4d7b3db510fc
	github.com/ubgo/brick/contrib/script-starlark v0.1.0 => github.com/ubgo/brick/contrib/script-starlark v0.0.0-20261211131803-4d7b3db510fc
)
