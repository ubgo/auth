# Organization addresses: reserved words, a router's own rule, and old links after a rename

An app whose organizations live at the top of its own URLs, `example.com/acme/reports`. Three things go wrong there without help from the library: someone creates an organization called `settings` and its address is now the app's own settings page; someone creates `acme-` and the app's router, which accepts only letters and digits joined by single dashes, cannot serve it; and acme renames itself to `acme-co`, a stranger creates a new `acme`, and every link acme ever shared now opens the stranger's pages.

The plugin answers all three with options: `organization.ReservedSlugs` (the app's own words are never slugs), `organization.SlugRule` (a slug must also pass the app's rule) and `organization.KeepFormerSlugs` (a renamed organization keeps its old slug, nobody else may take it, and `FormerSlugOwner` tells the app where an old link should go). The guide is [docs/plugins/organization.md](../../docs/plugins/organization.md), Step 22.

## Run it

```sh
cd examples
go run ./org-addresses
```

It creates `org-addresses.db` (SQLite) and listens on `http://localhost:8081`. Mail is printed to the log instead of sent. Run the tests with `go test ./org-addresses`.

## Walkthrough

Alice has signed up and verified her address. The app's own words, and slugs its router cannot serve, are refused:

```sh
O='Origin: http://localhost:8081'
curl -s -b alice.txt -X POST localhost:8081/auth/organization/create -H "$O" -d '{"name":"Settings","slug":"settings"}'
curl -s -b alice.txt -X POST localhost:8081/auth/organization/create -H "$O" -d '{"name":"Acme","slug":"acme-"}'
curl -s -b alice.txt 'localhost:8081/auth/organization/check-slug?slug=admin'
```

```json
{"error":{"code":"organization.slug_reserved","message":"This address is reserved."}}
{"error":{"code":"organization.bad_slug","message":"Use lowercase letters, digits and dashes."}}
{"slug":"admin","available":false}
```

She creates Acme, opens one of its pages, and renames it:

```sh
curl -s -b alice.txt -X POST localhost:8081/auth/organization/create -H "$O" -d '{"name":"Acme","slug":"acme"}'
curl -s -b alice.txt localhost:8081/acme/reports
curl -s -b alice.txt -X POST localhost:8081/auth/organization/update -H "$O" -d '{"orgId":"org_4kq2wn8xz7mtp3vbhd6yrcfe","data":{"slug":"acme-co"}}'
```

```json
{"id":"org_4kq2wn8xz7mtp3vbhd6yrcfe","slug":"acme","name":"Acme","createdAt":"2026-12-05T09:12:44.51Z"}
{"name":"Acme","slug":"acme","path":"/reports"}
{"id":"org_4kq2wn8xz7mtp3vbhd6yrcfe","slug":"acme-co","name":"Acme","createdAt":"2026-12-05T09:12:44.51Z"}
```

A link to the old address is sent on, with its path and query, and nobody else can create `acme` again:

```sh
curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' 'localhost:8081/acme/reports?year=2026'
curl -s -b bob.txt -X POST localhost:8081/auth/organization/create -H "$O" -d '{"name":"Not Acme","slug":"acme"}'
```

```text
308 http://localhost:8081/acme-co/reports?year=2026
{"error":{"code":"organization.slug_taken","message":"This address is already in use."}}
```

Acme itself may take `acme` back with another rename; `acme-co` is then the slug it keeps.

## How it works

`newOrganizations` turns on the three options with the app's own list and rule. `orgPage` serves every path that is not the library's: it first asks `sendOldLink`, which looks the first segment up with `FormerSlugOwner` and answers a 308 to the organization's current slug, and otherwise serves the organization to its members through `Get` by slug, which answers a stranger 404. The test file walks each refusal and the redirect.
