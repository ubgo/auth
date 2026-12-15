# github.com/ubgo/auth/contrib/publicsuffix

Tells a real top-level domain from an invented one, so an address typed as `pat@acme.exmaple` or `dsfaf@dsfa.sdfasdascom` is refused at once, with no DNS lookup and with a sentence that names the domain. It answers `email.AddressChecker`'s `KnownTopLevelDomain` from the public suffix list that `golang.org/x/net/publicsuffix` embeds.

## Install

```sh
go get github.com/ubgo/auth/contrib/publicsuffix
```

This is its own module because it brings `golang.org/x/net`, which the core never requires. It needs nothing else from this repository.

## Wire it

```go
import "github.com/ubgo/auth/contrib/publicsuffix"

check := email.AddressChecker{KnownTopLevelDomain: publicsuffix.KnownTopLevelDomain}

// at sign-up, add and change
email.New(email.CheckAddresses(check.AddressCheck()))
// at add-member and invite
organization.New(organization.AddByAddress(), organization.CheckAddresses(check.AddressCheck()))
// anywhere else
res, err := check.Check(ctx, " Pat@Acme.Exmaple ") // err.Error() == "No email can reach acme.exmaple: check the spelling."
```

[examples/members-only](../../examples/members-only) wires it into add-member; [email › Step 7](../../docs/plugins/email.md#tell-the-person-which-part-they-mistyped-emailaddresschecker) describes the whole check.

## What it answers

| Function | What it does |
|---|---|
| `KnownTopLevelDomain(tld)` | True when `tld`, one label such as `com`, `uk` or `рф`, is a top-level domain in the ICANN section of the public suffix list. Case, surrounding space and a trailing dot do not matter; a Unicode name is compared in its punycode form. False for `""`, for more than one label (`co.uk`), for a label that is no valid name, and for the reserved names that are not delegated (`test`, `example`, `invalid`, `localhost`), because no mail reaches them on the public internet. |

## Known limits

- The list is the one compiled into the `golang.org/x/net` version the app builds with. A top-level domain delegated after that version is refused until the app moves to a newer `golang.org/x/net`; new ones are rare.
- Test and development addresses at `.test` or `.example` are refused. Give a test its own `KnownTopLevelDomain`, or none.
