// Module authbrick is ubgo/auth's component library for brick. It is its
// own module so the core never depends on brick. brick is private and not
// released yet: this module builds only with access to brick's repository
// (GOPRIVATE=github.com/ubgo/brick, see README.md), and it is left out of the
// repository's go.work, CI and Taskfile loops until brick ships.
module github.com/ubgo/auth/clients/brick

go 1.25.0

require (
	github.com/fxamacker/cbor/v2 v2.9.1
	github.com/ubgo/auth v0.1.26-0.20261211200222-0f01c74218a6
	github.com/ubgo/auth/plugin/deviceauth v0.1.7
	github.com/ubgo/auth/plugin/oauthprovider v0.1.19
	github.com/ubgo/auth/plugin/organization v0.1.18
	github.com/ubgo/auth/plugin/passkey v0.1.7
	github.com/ubgo/auth/plugin/password v0.1.7
	github.com/ubgo/auth/plugin/siwe v0.1.7
	github.com/ubgo/auth/plugin/sso v0.1.8
	github.com/ubgo/brick v0.1.0
	github.com/ubgo/brick/contrib/kit-starlark v0.0.0-20261212183154-ae7aa1bd9aea
	github.com/ubgo/brick/contrib/script-starlark v0.1.0
	go.starlark.net v0.0.0-20260908191801-89a6a09411d5
	modernc.org/sqlite v1.58.0
)

require (
	github.com/beevik/etree v1.7.0 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1 // indirect
	github.com/dustin/go-humanize v1.0.1 // indirect
	github.com/go-viper/mapstructure/v2 v2.5.0 // indirect
	github.com/go-webauthn/webauthn v0.17.0 // indirect
	github.com/go-webauthn/x v0.2.3 // indirect
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	github.com/google/go-tpm v0.9.8 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/jonboulle/clockwork v0.5.0 // indirect
	github.com/mattermost/xml-roundtrip-validator v0.1.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.0.0 // indirect
	github.com/philhofer/fwd v1.2.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/russellhaering/gosaml2 v0.12.0 // indirect
	github.com/russellhaering/goxmldsig v1.6.1 // indirect
	github.com/tinylib/msgp v1.6.4 // indirect
	github.com/ubgo/auth/plugin/access v0.1.5 // indirect
	github.com/ubgo/sqlb v0.1.11 // indirect
	github.com/ubgo/sqlb/contrib/migrate v0.1.25 // indirect
	github.com/ubgo/textdata v0.1.6 // indirect
	github.com/ubgo/textdata/jsonc v0.1.10 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/crypto v0.52.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
	modernc.org/libc v1.75.6 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)

// brick's contrib modules require v0.1.0 of brick and of each other, which
// is not tagged yet (they build through replace lines inside brick). These
// lines point every such requirement at the same commit of brick's main.
replace (
	github.com/ubgo/brick v0.1.0 => github.com/ubgo/brick v0.0.0-20261212183154-ae7aa1bd9aea
	github.com/ubgo/brick/contrib/script-starlark v0.1.0 => github.com/ubgo/brick/contrib/script-starlark v0.0.0-20261212183154-ae7aa1bd9aea
)
