// Package publicsuffix answers email.AddressChecker's KnownTopLevelDomain
// from the public suffix list that golang.org/x/net/publicsuffix embeds, so
// "pat@acme.comm" or "pat@acme.exmaple" is refused without a DNS lookup:
//
//	check := email.AddressChecker{KnownTopLevelDomain: publicsuffix.KnownTopLevelDomain}
//
// The list is the one compiled into the golang.org/x/net version the app
// builds with; a top-level domain created after that version is refused
// until the app moves to a newer one, which is rare (new top-level domains
// are delegated a few times a year at most).
package publicsuffix

import (
	"strings"

	"golang.org/x/net/idna"
	xpublicsuffix "golang.org/x/net/publicsuffix"
)

// KnownTopLevelDomain reports whether tld, one label such as "com", "uk" or
// "рф", is a top-level domain in the ICANN section of the public suffix
// list. Case, surrounding space and a trailing dot do not matter; a name in
// Unicode is compared in its ASCII (punycode) form. "", a name with more than
// one label, and a label that is no valid domain name are false. Reserved
// names that are not delegated ("test", "example", "invalid", "localhost")
// are false too, because no mail can reach them on the public internet.
//
//ds:def id=publicsuffix-knowntopleveldomain-9r4mz7qk owner=@khanakia stability=stable
func KnownTopLevelDomain(tld string) bool {
	tld = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(tld)), ".")
	if tld == "" || strings.Contains(tld, ".") {
		return false
	}
	ascii, err := idna.Lookup.ToASCII(tld)
	if err != nil || ascii == "" || strings.Contains(ascii, ".") {
		return false
	}
	_, icann := xpublicsuffix.PublicSuffix(ascii)
	return icann
}
