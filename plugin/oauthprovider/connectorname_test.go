package oauthprovider

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// nameOf runs a connector policy on a registration with this name.
func nameOf(fn RegistrationPolicyFunc, n string) (string, error) {
	m, err := runPolicy(fn, ClientMetadata{Name: n, RedirectURIs: []string{"http://127.0.0.1/cb"}})
	return m.Name, err
}

// TestConnectorRegistration_ReservedNamesFunc: reserved names read at
// every registration, compared as ReservedNames are; a name added while
// the app runs is refused from the next registration on, and a lookup that
// fails refuses the registration rather than letting the name through.
//
//ds:def id=testconnectorregistration-reservednamesfunc-4hq8mv2t owner=@khanakia stability=stable
func TestConnectorRegistration_ReservedNamesFunc(t *testing.T) {
	var mu sync.Mutex
	names := []string{"Acme Docs"}
	var fail error
	fn := connectorPolicy(t, ConnectorRegistration{AllowLoopback: true, ReservedNamesFunc: func(context.Context) ([]string, error) {
		mu.Lock()
		defer mu.Unlock()
		return names, fail
	}})
	for _, bad := range []string{"Acme Docs", "ACME-DOCS (official)", "My Acme\u200BDocs"} {
		if _, err := nameOf(fn, bad); !errors.Is(err, ErrInvalidClientMetadata) {
			t.Errorf("%q: %v, want ErrInvalidClientMetadata", bad, err)
		}
	}
	if _, err := nameOf(fn, "Billing Helper"); err != nil {
		t.Fatalf("a name not reserved yet: %v", err)
	}
	mu.Lock()
	names = append(names, "Billing", "", " - ") // entries with no letter are skipped
	mu.Unlock()
	if _, err := nameOf(fn, "Billing Helper"); !errors.Is(err, ErrInvalidClientMetadata) {
		t.Fatalf("a name reserved at run time: %v", err)
	}
	for _, n := range []string{"Widget Tool", "<->"} {
		if _, err := nameOf(fn, n); err != nil {
			t.Fatalf("an entry with no letter refused %q: %v", n, err)
		}
	}
	mu.Lock()
	fail = errors.New("lookup down")
	mu.Unlock()
	if _, err := nameOf(fn, "Widget Tool"); err == nil || errors.Is(err, ErrInvalidClientMetadata) {
		t.Fatalf("a failed lookup: %v, want the lookup's error", err)
	}
}

// TestConnectorRegistration_ShortReservedNames: a reserved name of fewer
// than three letters and digits refuses only a name that is exactly it
// (in any spelling), never a name that merely contains its letters; three
// or more refuse by containment, as before.
//
//ds:def id=testconnectorregistration-shortreservednames-7wn3kx5p owner=@khanakia stability=stable
func TestConnectorRegistration_ShortReservedNames(t *testing.T) {
	for _, fold := range []bool{false, true} {
		fn := connectorPolicy(t, ConnectorRegistration{AllowLoopback: true, ReservedNames: []string{"AI", "Q2", "Box"}, FoldConfusables: fold})
		for _, bad := range []string{"AI", "a.i.", " ai ", "Q2", "q-2", "Box", "Dropbox Tool", "BOX"} {
			if _, err := nameOf(fn, bad); !errors.Is(err, ErrInvalidClientMetadata) {
				t.Errorf("fold=%v %q: %v, want refused", fold, bad, err)
			}
		}
		for _, ok := range []string{"Mail Tool", "Paint", "AI Helper", "Q2 Report", "Bo"} {
			if _, err := nameOf(fn, ok); err != nil {
				t.Errorf("fold=%v %q: %v, want accepted", fold, ok, err)
			}
		}
	}
}

// TestConnectorRegistration_FoldConfusables: with FoldConfusables a name
// spelled with look-alike letters (fullwidth, mathematical, Cyrillic,
// Greek, Armenian, letterlike symbols, diacritics, 1/i/l, 0/o) takes the
// reserved name it imitates, from ReservedNames and ReservedNamesFunc; a
// reserved name spelled with look-alikes is folded too. Without it the
// same names pass, as before.
//
//ds:def id=testconnectorregistration-foldconfusables-2kp7wd9m owner=@khanakia stability=stable
func TestConnectorRegistration_FoldConfusables(t *testing.T) {
	lookAlikes := []string{
		"\uFF21\uFF43\uFF4D\uFF45 Docs",                 // fullwidth Ａｃｍｅ
		"\U0001D400\U0001D41C\U0001D426\U0001D41E Docs", // mathematical bold 𝐀𝐜𝐦𝐞
		"\u0410\u0441\u043C\u0435 Docs",                 // Cyrillic Асме
		"\u0391cm\u0395 Docs",                           // Greek Α and Ε
		"Acm\u0435 D\u0585cs",                           // Cyrillic е, Armenian օ
		"\u00C1cm\u00E9 D\u00F6cs",                      // diacritics
		"Acme D0cs",                                     // zero for o
		"\u2102\u2133e Docs",                            // no: ℂ is c, ℳ is m
	}
	plain := connectorPolicy(t, ConnectorRegistration{AllowLoopback: true, ReservedNames: []string{"Acme Docs"}})
	for _, n := range lookAlikes[:len(lookAlikes)-1] {
		if _, err := nameOf(plain, n); err != nil {
			t.Errorf("without the fold %q: %v, want accepted (default unchanged)", n, err)
		}
	}
	fold := connectorPolicy(t, ConnectorRegistration{AllowLoopback: true, ReservedNames: []string{"Acme Docs"}, FoldConfusables: true})
	for _, n := range lookAlikes[:len(lookAlikes)-1] {
		if _, err := nameOf(fold, n); !errors.Is(err, ErrInvalidClientMetadata) {
			t.Errorf("folded %q: %v, want refused", n, err)
		}
	}
	if _, err := nameOf(fold, "A\u2102\u2133e Docs"); !errors.Is(err, ErrInvalidClientMetadata) {
		t.Errorf("letterlike symbols: %v, want refused", err)
	}
	// 1, i and l are one letter; so are 0 and o; on either side.
	ill := connectorPolicy(t, ConnectorRegistration{AllowLoopback: true, ReservedNames: []string{"Wil1o"}, FoldConfusables: true})
	for _, n := range []string{"Wil1o", "WILLO", "wi110", "W\u0131llo", "W\u0456ll\u043E"} {
		if _, err := nameOf(ill, n); !errors.Is(err, ErrInvalidClientMetadata) {
			t.Errorf("%q against Wil1o: %v, want refused", n, err)
		}
	}
	runtime := connectorPolicy(t, ConnectorRegistration{AllowLoopback: true, FoldConfusables: true,
		ReservedNamesFunc: func(context.Context) ([]string, error) { return []string{"\u0412illing"}, nil }}) // reserved with a Cyrillic В
	if _, err := nameOf(runtime, "Billing"); !errors.Is(err, ErrInvalidClientMetadata) {
		t.Errorf("a folded run-time reserved name: %v, want refused", err)
	}
	for _, n := range []string{"Acne Docs", "Docs Helper", "\u65E5\u672C Docs", "Werkzeug f\u00FCr \u00C4rzte"} {
		if _, err := nameOf(fold, n); err != nil {
			t.Errorf("%q: %v, want accepted", n, err)
		}
	}
	if got := nameKeyFolded("\uFF21\U0001D41C\u043C\u0395 \u2460", true); got != "acme" {
		t.Errorf("skeleton = %q, want acme", got)
	}
}

// TestConnectorRegistration_RefuseMixedScripts: with RefuseMixedScripts a
// name whose letters mix Latin, Cyrillic, Greek or Armenian is refused
// whatever the reserved names; one script, other scripts beside Latin,
// digits and symbols pass. Without it a mixed name passes, as before.
//
//ds:def id=testconnectorregistration-refusemixedscripts-9sx4ph6b owner=@khanakia stability=stable
func TestConnectorRegistration_RefuseMixedScripts(t *testing.T) {
	mixed := []string{"\u0410cme", "Acm\u0435", "\u0391cme", "Acm\u0585", "\u0410\u03B1"}
	plain := connectorPolicy(t, ConnectorRegistration{AllowLoopback: true})
	for _, n := range mixed {
		if _, err := nameOf(plain, n); err != nil {
			t.Errorf("without the option %q: %v, want accepted", n, err)
		}
	}
	strict := connectorPolicy(t, ConnectorRegistration{AllowLoopback: true, RefuseMixedScripts: true})
	for _, n := range mixed {
		if _, err := nameOf(strict, n); !errors.Is(err, ErrInvalidClientMetadata) {
			t.Errorf("%q: %v, want refused", n, err)
		}
	}
	for _, n := range []string{"Acme Docs 2", "\u0410\u0441\u043C\u0435", "\u03B1\u03B2\u03B3", "Acme \u65E5\u672C", "\uFF21\uFF43\uFF4D\uFF45", "Werkzeug f\u00FCr \u00C4rzte", "Tool \u2122"} {
		if _, err := nameOf(strict, n); err != nil {
			t.Errorf("%q: %v, want accepted", n, err)
		}
	}
}
