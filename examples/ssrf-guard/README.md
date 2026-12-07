# Fetch a URL a user chose, through the SSRF guard

A signed-in user sets their picture from a URL they type. The app fetches it through `auth.DialPublicOnly`, the same address check every fetcher of the library uses (webhook delivery, back-channel logout, client keys and metadata documents, agent keys, SSO metadata). A URL that reaches the app's own network, such as `http://169.254.169.254/latest/meta-data/` (the cloud metadata address), `http://10.0.0.5:6379/` or a name that resolves to `127.0.0.1`, is refused at the connect, after DNS, so a name that changes its answer between a check and the fetch is refused too.

The guide is [The SSRF guard](../../docs/concepts/ssrf-guard.md).

## Run it

```sh
cd examples
go run ./ssrf-guard
```

It creates `ssrf-guard.db` (SQLite) in the current directory and listens on `http://localhost:8081`. `ALLOW_PRIVATE_FETCH=1` turns the address check off for local development (redirects and the size cap still hold). Run the tests with `go test ./ssrf-guard`.

## Walkthrough

Sign up, then ask for the metadata address and for the app's own address:

```sh
curl -s -c c.txt -X POST localhost:8081/auth/password/sign-up -H 'Origin: http://localhost:8081' \
  -d '{"identifier":"alice@example.com","password":"correct horse battery"}' > /dev/null
curl -s -i -b c.txt -X POST localhost:8081/picture-from-url -H 'Origin: http://localhost:8081' -d '{"url":"http://169.254.169.254/latest/meta-data/"}'
curl -s -i -b c.txt -X POST localhost:8081/picture-from-url -H 'Origin: http://localhost:8081' -d '{"url":"http://localhost:8081/auth/session"}'
```

Both answer the same thing a failed fetch answers, so the route tells a caller nothing about what is inside:

```text
HTTP/1.1 400 Bad Request
that picture could not be fetched
```

The reason stays in the server's log:

```text
picture fetch refused: Get "http://169.254.169.254/latest/meta-data/": dial tcp 169.254.169.254:80: auth: refused to connect to a non-public address: 169.254.169.254
picture fetch refused: Get "http://localhost:8081/auth/session": dial tcp 127.0.0.1:8081: auth: refused to connect to a non-public address: 127.0.0.1
```

## What the tests check

- `TestSSRF_InternalAddressesAreRefused`: loopback, a name that resolves to loopback, the metadata address, a private address, the same written as IPv6, NAT64 to the metadata address, carrier-grade NAT and IPv6 unique local are each refused with `auth.ErrNonPublicAddress`, and the local server is never reached.
- `TestSSRF_PublicAddr`: `auth.PublicAddr` on public and non-public addresses, 6to4 included, and `auth.DialPublicOnly` passing a public one.
- `TestSSRF_RedirectsAndSizeAreBounded`: with the address check off, a redirect, an answer over the cap and a `file:` URL are still refused.
- `TestSSRF_TheRouteAnswersOneMessage`: the route's answer for an internal address equals its answer for any other failed fetch.

## What this used

- [`auth`](https://pkg.go.dev/github.com/ubgo/auth): `DialPublicOnly`, `PublicAddr`, `ErrNonPublicAddress`
- Related: [webhooks](../webhooks) (`webhook.AllowPrivateNetworks`), [oauth-provider](../oauth-provider) (`oauthprovider.AllowPrivateBackchannel`).
