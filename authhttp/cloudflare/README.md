# github.com/ubgo/auth/authhttp/cloudflare

Believes Cloudflare's `CF-Connecting-IP` only when the request really came through Cloudflare, so a visitor who reaches the server directly cannot choose their own address (and with it escape a per-address rate limit or pass an API key's `allowedCidrs`). It keeps Cloudflare's published address ranges, embedded in each release and refreshed at run time, and plugs them into `authhttp`.

## Install

```sh
go get github.com/ubgo/auth
```

Part of the core module `github.com/ubgo/auth`; standard library only.

## Wire it

Cloudflare connects to the app itself:

```go
cf := cloudflare.New()
go cf.Run(ctx, 24*time.Hour) // refresh the ranges once a day
opts := append([]authhttp.Option{authhttp.Prefix("/auth")}, cf.Options()...)
mux.Handle("/auth/", authhttp.Handler(a, opts...))
mux.Handle("/api/", authhttp.Middleware(a, opts...)(api))
```

A reverse proxy of your own sits between Cloudflare and the app (visitor, Cloudflare, Caddy on `127.0.0.1`, the app): name it, as CIDRs or addresses.

```go
opts := cf.Options("127.0.0.1")
```

Your own middleware outside `authhttp` gets the same address from `authhttp.ClientIPResolver(opts...)`.

## API

| Name | What it does |
|---|---|
| [`HeaderConnectingIP`](ds:block?id=cloudflare-headerconnectingip-3kx8wq2m) | `CF-Connecting-IP`, the header Cloudflare writes the visitor's address into |
| [`New(opts...)`](ds:block?id=cloudflare-new-6kv9wq3x) | A [`Ranges`](ds:block?id=cloudflare-ranges-2nq7xk4v) seeded with the ranges embedded in this release ([`defaultRanges`](ds:block?id=cloudflare-defaultranges-5wq9kv2n), fetched 2026-12-19; `DefaultRanges()` returns a copy) |
| `(*Ranges).Contains(ip)` | Whether `ip` is a Cloudflare address; `Ranges` is an `authhttp.ProxySet`, safe for concurrent use |
| [`(*Ranges).Set(cidrs)`](ds:block?id=cloudflare-set-3wn8kq5v) | Replaces the ranges; a bad entry (`ErrBadRange`) or an empty list (`ErrEmptyList`) changes nothing |
| [`(*Ranges).Refresh(ctx)`](ds:block?id=cloudflare-refresh-8tq4mx2w) | Fetches every list and replaces the ranges with their union; a list that fails, answers other than 200, holds a line that is not a range, or is empty keeps the ranges in use |
| [`(*Ranges).Run(ctx, every)`](ds:block?id=cloudflare-run-5kq2wv8m) | Refreshes now and then every `every` (at least a minute) until `ctx` ends, logging failures |
| `(*Ranges).Ranges()` | The ranges in use, as CIDRs |
| [`(*Ranges).Options(localProxies...)`](ds:block?id=cloudflare-options-9vx4kq2n) | The `authhttp` options. None: `TrustedProxySet(r)` and `ClientIPHeaders(HeaderConnectingIP)`. With local proxies: `ClientIPFunc(ClientIP(r, localProxies...))` and `TrustedProxies(localProxies...)`, so the forwarded host keeps working |
| [`ClientIP(r, localProxies...)`](ds:block?id=cloudflare-clientip-2xk7wq9m) | The client-address rule for a chain of local proxies: walk `X-Forwarded-For` from the right while the hop is a local proxy; the first hop that is not is the edge; a Cloudflare edge passes `CF-Connecting-IP`, any other edge is the client |

| Option | What it does | Default |
|---|---|---|
| [`WithHTTPClient(c)`](ds:block?id=cloudflare-withhttpclient-4rk8mw2q) | The client `Refresh` fetches with | `http.DefaultClient`, each fetch bounded to 30 seconds when the context has no deadline |
| [`WithURLs(urls...)`](ds:block?id=cloudflare-withurls-7mx3qn5k) | The lists `Refresh` fetches, for a mirror or a test server | [`DefaultIPv4URL`](ds:block?id=cloudflare-defaultipv4url-6tm2qk9w), [`DefaultIPv6URL`](ds:block?id=cloudflare-defaultipv6url-8vn4rx3k) |
| [`WithLogger(l)`](ds:block?id=cloudflare-withlogger-9qd2wx6t) | Where `Run` reports a failed refresh | `slog.Default()` |

A nil option or a nil value keeps the default. A local proxy that does not parse panics in `Options` and `ClientIP`, as `authhttp.TrustedProxies` does: a deployment that trusts the wrong network must not start.

## Security notes

| Property | Pinned by |
|---|---|
| From a Cloudflare address (IPv4, IPv6) the header is the client; from anywhere else the connection's address is, whatever the header says | `TestOptions_DirectFromCloudflare` |
| Behind local proxies the edge is the hop they appended; a forged `CF-Connecting-IP` from a non-Cloudflare edge and a forged `X-Forwarded-For` entry left of the real hop are never used | `TestClientIP_BehindLocalProxy`, `TestClientIP_ChainedLocalProxies` |
| A refresh replaces the ranges; an empty, unparseable or failing answer keeps them | `TestRefresh_ReplacesAndKeeps`, `TestSet` |

The guide is [net/http › Step 8, Behind Cloudflare](../../docs/integrations/net-http.md#behind-cloudflare).
