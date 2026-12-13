# The SSRF guard

You will see which URLs the library and its plugins fetch on behalf of someone outside your app, how one address guard keeps each fetch out of your own network, which option turns it off for each fetcher and when that is right, and how to put the same guard on a fetch of your own.

A server-side request forgery is a URL chosen by somebody else that your server fetches from inside your network: `http://169.254.169.254/latest/meta-data/` (the cloud metadata service, which hands out credentials), `http://10.0.0.5:6379/` (a database), `http://127.0.0.1:8080/admin`. The library fetches several such URLs: a webhook endpoint an admin registered, a client's back-channel logout URI or key set, a client ID metadata document, an agent host's key set, an identity provider's metadata. Since v0.1.17 all of them go through one list of non-public addresses, [`auth.PublicAddr`](ds:block?id=core-publicaddr-3vk8qm2n), checked by [`auth.DialPublicOnly`](ds:block?id=core-dialpubliconly-8nw2kq5t) on the address actually dialled, after DNS.

## Before you start

- [Security](security.md): what the library defends against, and the escape hatches.
- The example is [`examples/ssrf-guard`](../../examples/ssrf-guard/): a signed-in user sets their picture from a URL they type, fetched through the guard. `go run ./ssrf-guard` in `examples/` serves it on `localhost:8081`; `go test ./ssrf-guard` runs the checks below.

## Step 1 — What counts as non-public

`auth.PublicAddr` refuses loopback, private (RFC 1918 and `fc00::/7`), link-local (`169.254.0.0/16`, which holds the metadata address, and `fe80::/10`), multicast, unspecified, carrier-grade NAT (`100.64.0.0/10`), NAT64 and 6to4 (which embed any IPv4 address, private ones included), the documentation and benchmarking ranges, the reserved block and the other special-purpose ranges of RFC 6890. An IPv4 address written as IPv6 (`::ffff:10.0.0.5`) is judged as the IPv4 one. One list, so a range added for one fetcher protects every fetcher. [`TestSSRF_PublicAddr`](ds:block?id=testssrfguard-publicaddr-2kv9wm4q&assert=true):

<!-- ds:block id=testssrfguard-publicaddr-2kv9wm4q -->
**TestSSRF_PublicAddr** · [`examples/ssrf-guard/main_test.go:55-75`](../../examples/ssrf-guard/main_test.go#L55-L75)

```go
func TestSSRF_PublicAddr(t *testing.T) {
	for addr, public := range map[string]bool{
		"93.184.215.14":      true,
		"2606:4700::6810":    true,
		"127.0.0.1":          false,
		"10.1.2.3":           false,
		"192.168.1.1":        false,
		"169.254.169.254":    false,
		"::1":                false,
		"::ffff:10.0.0.5":    false,
		"64:ff9b::a9fe:a9fe": false,
		"2002:a00:5::1":      false, // 6to4 embedding 10.0.0.5
	} {
		if got := auth.PublicAddr(netip.MustParseAddr(addr)); got != public {
			t.Errorf("PublicAddr(%s) = %v, want %v", addr, got, public)
		}
	}
	if err := auth.DialPublicOnly("tcp", "93.184.215.14:443", nil); err != nil {
		t.Fatalf("a public address must pass the dial guard: %v", err)
	}
}
```
<!-- /ds:block hash=f3352e -->

## Step 2 — Why the check is at the connect

Checking a URL when it is saved is a convenience, not the defence: `hooks.example.com` can resolve to a public address when it is registered and to `127.0.0.1` a minute later (DNS rebinding). `DialPublicOnly` is a `net.Dialer` `Control` hook, so it sees the address about to be connected, after resolution, on every connection, and refuses before a byte is sent. A client that uses it also refuses redirects (each hop would need the same check, and a redirect is how a public URL points at a private one) and takes no proxy from the environment (the proxy would be the address dialled).

## Step 3 — Every fetcher of the library, and its switch

| Plugin | What it fetches | Guarded by default | To reach a private address (development, an on-premises service) |
|---|---|---|---|
| `plugin/webhook` | each endpoint's URL | yes, http refused too | `webhook.AllowPrivateNetworks()`, development and tests only |
| `plugin/oauthprovider` | a client's `backchannel_logout_uri` at sign-out | yes since v0.1.17; registration, `UpdateClient` and `PatchClient` also refuse an http URI, `localhost` or a literal non-public address | `oauthprovider.AllowPrivateBackchannel()`, or `oauthprovider.BackchannelHTTPClient(c)` to deliver through your own client |
| `plugin/oauthprovider` | client ID metadata documents, a client's `jwks_uri` | yes, with a timeout and a size cap (`CIMDFetchLimits`, `ClientJWKSFetchLimits`) | `CIMDFetch(f)`, `ClientJWKSFetch(f)`: your own fetcher, which then owns the guard |
| `plugin/agentauth` | a host's or agent's JWKS URL | only fetched under `AllowJWKSURLs()`; https only, guarded, 1 MiB in 5 seconds | `agentauth.JWKSClient(c)` |
| `plugin/sso` | an identity provider's discovery, metadata, token and key URLs | yes, also at registration | `sso.WithTrustedOrigins(origins...)` for named on-premises IdPs; `sso.WithHTTPClient(hc)` replaces the client and its guard |
| `plugin/oauth` | each provider's discovery, token, refresh, revocation, key-set, userinfo and profile URLs | no: providers are usually the app's own configuration. Since v0.1.28 `oauth.PublicNetworkOnly()` guards every call (public addresses after DNS, https only); turn it on when an owner or administrator sets the issuer (`FromSettings`, `WithProviderSource`) | leave `PublicNetworkOnly` off, in development only |

Each switch is opt-in and names what it removes; `plugin/oauth` is the one fetcher whose guard is the opt-in, because its URLs are normally written by the app's developer. Prefer the narrowest: a trusted origin over a replaced client, a client of your own that keeps a timeout and refuses redirects over none. The oauthprovider back-channel guard is the one default that changed in v0.1.17; [Upgrading to v0.1.17](../start/upgrading-to-v0.1.17.md) lists it with its opt-back.

## Step 4 — Guard a fetch of your own

An app feature that fetches a URL a user typed (a picture, an import, a "test my endpoint" button) can take a client it already has and guard it with [`auth.PublicOnlyClient(hc)`](ds:block?id=core-publiconlyclient-7kq2wn5m) (since v0.1.28): a copy whose transport dials through `DialPublicOnly` and takes no proxy from the environment, keeping the client's timeout, redirect policy and TLS settings; every redirect hop it follows is checked again at its connect. A client whose transport is not an `*http.Transport`, or has its own TLS dialer, cannot be guarded (`auth.ErrUnguardableTransport`). Or build the client by hand, as the example does:

<!-- ds:block id=ssrfguard-newpublicclient-6kw3nq8d -->
**newPublicClient** · [`examples/ssrf-guard/main.go:127-136`](../../examples/ssrf-guard/main.go#L127-L136)

```go
func newPublicClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = (&net.Dialer{Timeout: fetchTimeout, Control: auth.DialPublicOnly}).DialContext
	return &http.Client{
		Transport:     tr,
		Timeout:       fetchTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
	}
}
```
<!-- /ds:block hash=e2d456 -->

and reads at most a bounded number of bytes:

<!-- ds:block id=ssrfguard-fetchpicture-3vq8wk5n -->
**fetchPicture** · [`examples/ssrf-guard/main.go:152-177`](../../examples/ssrf-guard/main.go#L152-L177)

```go
func fetchPicture(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errScheme
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ssrf-guard: the URL answered %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxPictureBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxPictureBytes {
		return nil, errTooLarge
	}
	return body, nil
}
```
<!-- /ds:block hash=22a397 -->

The route answers one message for every failure, so a caller cannot map your network by which URLs answer differently, and logs the reason for you:

<!-- ds:block id=ssrfguard-picturehandler-8wm2kq4v -->
**pictureHandler** · [`examples/ssrf-guard/main.go:203-219`](../../examples/ssrf-guard/main.go#L203-L219)

```go
func pictureHandler(client *http.Client) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in pictureRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		body, err := fetchPicture(r.Context(), client, in.URL)
		if err != nil {
			log.Printf("picture fetch refused: %v", err) // the reason stays in the server's log
			http.Error(w, "that picture could not be fetched", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(pictureResponse{Bytes: len(body)}) // a client that hung up cannot be told
	})
}
```
<!-- /ds:block hash=b93ab2 -->

[`TestSSRF_InternalAddressesAreRefused`](ds:block?id=testssrfguard-internaladdressesarerefused-5nw8kq2v&assert=true) points it at a server on loopback, a name that resolves to loopback, the metadata address, a private address, the same written as IPv6 and as NAT64, carrier-grade NAT and IPv6 unique local, and sees each refused with `auth.ErrNonPublicAddress` and the server never reached. [`TestSSRF_RedirectsAndSizeAreBounded`](ds:block?id=testssrfguard-redirectsandsize-7qm4wn3k&assert=true) checks that, with the address check off, a redirect, an oversized answer and a `file:` URL are still refused.

## Try it

```sh
cd examples
go run ./ssrf-guard
```

```sh
curl -s -c c.txt -X POST localhost:8081/auth/password/sign-up -H 'Origin: http://localhost:8081' \
  -d '{"identifier":"alice@example.com","password":"correct horse battery"}' > /dev/null
curl -s -i -b c.txt -X POST localhost:8081/picture-from-url -H 'Origin: http://localhost:8081' -d '{"url":"http://169.254.169.254/latest/meta-data/"}'
```

```text
HTTP/1.1 400 Bad Request
that picture could not be fetched
```

The server's log:

```text
picture fetch refused: Get "http://169.254.169.254/latest/meta-data/": dial tcp 169.254.169.254:80: auth: refused to connect to a non-public address: 169.254.169.254
```

```sh
go test -v ./ssrf-guard
```

```text
--- PASS: TestSSRF_InternalAddressesAreRefused (0.00s)
--- PASS: TestSSRF_PublicAddr (0.00s)
--- PASS: TestSSRF_RedirectsAndSizeAreBounded (0.00s)
--- PASS: TestSSRF_TheRouteAnswersOneMessage (0.24s)
PASS
ok  	github.com/ubgo/auth/examples/ssrf-guard	0.260s
```

## What can go wrong

| Symptom | Cause | Fix |
|---|---|---|
| Back-channel logout stopped reaching a client on your own network after the upgrade | The default client now refuses non-public addresses | `oauthprovider.AllowPrivateBackchannel()` for local development or clients on the provider's own network, or `BackchannelHTTPClient(c)` |
| A client registration is refused with `invalid_client_metadata` for its `backchannel_logout_uri` | It is http, names `localhost`, or is a literal private address | Register an https URI on a public name |
| Webhooks to `http://localhost:9000` fail in development | The guard refuses loopback and plain http | `webhook.AllowPrivateNetworks()` in development only |
| An on-premises identity provider cannot be reached by `sso` | Its address is private | `sso.WithTrustedOrigins("https://idp.internal:8443")` |
| An OIDC sign-in answers `502 oauth.provider_failed` and the log says `refused to connect to a non-public address` or `provider URL is not https` | `oauth.PublicNetworkOnly()` refused an issuer or endpoint on a private address or over http | An issuer the app reaches on its own network needs the option off (development), or a public https address |
| Your own fetch still reaches an internal address | It follows redirects, uses a proxy from the environment, or checks the URL only when saved | Build the client as in Step 4: the dial hook, no redirects, no environment proxy |

## Next

- [Security checklist › SSRF](../extending/12-security-checklist.md#5-ssrf): the test a new fetcher needs.
- [webhook](../plugins/webhook.md), [oauthprovider](../plugins/oauthprovider.md), [sso](../plugins/sso.md), [agentauth](../plugins/agentauth.md): each fetcher's own options.
