package oauthprovider

import (
	"strings"
	"unicode"
)

// The name comparison of ConnectorRegistration: a name and a reserved name
// are compared by their keys, letters and digits only, lowercased, and
// with FoldConfusables by their skeletons, so a connector cannot take an
// app's name by spelling it with look-alike characters.

// minContainedReserved is the shortest reserved key (in letters and
// digits) that refuses a name containing it; a shorter one refuses only a
// name whose whole key is that key, so a two-letter brand ("AI", "Q2")
// does not refuse every name that happens to contain those letters.
//
//ds:def id=oauthprovider-mincontainedreserved-5jw2qk7d owner=@khanakia stability=stable
const minContainedReserved = 3

// reservedHit reports whether a name's key takes a reserved key: by
// containment, or, for a reserved key shorter than minContainedReserved,
// only by being equal to it.
func reservedHit(key, reserved string) bool {
	if reserved == "" {
		return false
	}
	if len([]rune(reserved)) < minContainedReserved {
		return key == reserved
	}
	return strings.Contains(key, reserved)
}

// nameKeyFolded is the key names are compared in: letters and digits only,
// lowercased, and with fold their skeleton (confusableSkeleton).
func nameKeyFolded(s string, fold bool) string {
	var b strings.Builder
	for _, r := range cleanName(s) {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			continue
		}
		if !fold {
			b.WriteRune(unicode.ToLower(r))
			continue
		}
		b.WriteString(confusableSkeleton(r))
	}
	return b.String()
}

// confusableSkeleton maps one letter or digit to the Latin letters it can
// pass for: fullwidth and mathematical letters and digits to ASCII, the
// Cyrillic, Greek and Armenian letters that look like Latin ones to those,
// Latin letters with diacritics to their base letter, lowercased, and then
// 1, i and l to l, and 0 and o to o.
func confusableSkeleton(r rune) string {
	r = asciiForm(r)
	s, ok := lookAlike[r]
	if !ok {
		if s, ok = lookAlike[unicode.ToLower(r)]; !ok {
			s = string(unicode.ToLower(r))
		}
	}
	return strings.Map(func(r rune) rune {
		switch r {
		case '1', 'i', 'l':
			return 'l'
		case '0':
			return 'o'
		}
		return r
	}, s)
}

// Code point ranges asciiForm folds.
const (
	fullwidthUpperA, fullwidthUpperZ = 0xFF21, 0xFF3A
	fullwidthLowerA, fullwidthLowerZ = 0xFF41, 0xFF5A
	fullwidthZero, fullwidthNine     = 0xFF10, 0xFF19
	// mathLetters is the first of the thirteen 52-letter alphabets (A to Z,
	// a to z) of the Mathematical Alphanumeric Symbols block.
	mathLetters, mathLettersEnd = 0x1D400, 0x1D6A3
	mathDigits, mathDigitsEnd   = 0x1D7CE, 0x1D7FF
	latinLetters                = 26
)

// asciiForm folds a fullwidth or mathematical letter or digit to its ASCII
// form; any other rune is returned as it is.
func asciiForm(r rune) rune {
	switch {
	case r >= fullwidthUpperA && r <= fullwidthUpperZ:
		return 'A' + r - fullwidthUpperA
	case r >= fullwidthLowerA && r <= fullwidthLowerZ:
		return 'a' + r - fullwidthLowerA
	case r >= fullwidthZero && r <= fullwidthNine:
		return '0' + r - fullwidthZero
	case r >= mathLetters && r <= mathLettersEnd:
		i := (r - mathLetters) % (2 * latinLetters)
		if i < latinLetters {
			return 'A' + i
		}
		return 'a' + i - latinLetters
	case r >= mathDigits && r <= mathDigitsEnd:
		return '0' + (r-mathDigits)%10
	}
	return r
}

// lookAlike maps a letter to the Latin letters it passes for. Upper and
// lower case are listed apart where they look like different letters
// (Greek Η is H, η is n). Built from the Unicode confusables list
// (UTS #39) for the scripts whose letters pass for Latin ones; it is not
// the whole list, and NameAllowed remains for an app that needs more.
var lookAlike = func() map[rune]string {
	m := map[rune]string{}
	add := func(to string, from string) {
		for _, r := range from {
			m[r] = to
		}
	}
	// Cyrillic.
	add("a", "аА")
	add("b", "вВьЬ")
	add("c", "сСϲϹ")
	add("d", "ԁ")
	add("e", "еЕёЁ")
	add("h", "һҺНн")
	add("i", "іІїЇ")
	add("j", "јЈϳ")
	add("k", "кК")
	add("l", "ӏӀ")
	add("m", "мМ")
	add("n", "п")
	add("o", "оО")
	add("p", "рР")
	add("q", "ԛԚ")
	add("r", "г")
	add("s", "ѕЅ")
	add("t", "тТ")
	add("w", "ԝԜѡ")
	add("x", "хХ")
	add("y", "уУүҮ")
	add("3", "зЗ")
	add("6", "б")
	// Greek: the capitals that pass for Latin capitals, and the small
	// letters that pass for Latin small letters.
	add("a", "Αα")
	add("b", "Ββ")
	add("e", "Εε")
	add("h", "Η")
	add("i", "Ιι")
	add("k", "Κκ")
	add("m", "Μ")
	add("n", "Νη")
	add("o", "Οοσ")
	add("p", "Ρρ")
	add("t", "Ττ")
	add("u", "υ")
	add("v", "ν")
	add("w", "ω")
	add("x", "Χχ")
	add("y", "Υγ")
	add("z", "Ζ")
	// Armenian.
	add("g", "ց")
	add("h", "հ")
	add("l", "Լլ")
	add("n", "ոռ")
	add("o", "Օօ")
	add("q", "զ")
	add("u", "Սս")
	add("w", "ա")
	// Letterlike symbols.
	add("b", "ℬ")
	add("c", "ℂ")
	add("e", "ℯℰ")
	add("f", "ℱ")
	add("g", "ℊ")
	add("h", "ℋℌℍℎ")
	add("i", "ℐℑ")
	add("l", "ℒℓ")
	add("m", "ℳ")
	add("n", "ℕ")
	add("o", "ℴ")
	add("p", "ℙ")
	add("q", "ℚ")
	add("r", "ℛℜℝ")
	add("z", "ℤ")
	// Latin with diacritics and ligatures (small letters; a capital is
	// lowercased first).
	add("a", "àáâãäåāăą")
	add("ae", "æ")
	add("c", "çćĉċč")
	add("d", "ďđð")
	add("e", "èéêëēĕėęě")
	add("g", "ĝğġģ")
	add("h", "ĥħ")
	add("i", "ìíîïĩīĭįı")
	add("ij", "ĳ")
	add("j", "ĵ")
	add("k", "ķ")
	add("l", "ĺļľŀł")
	add("n", "ñńņňŉ")
	add("o", "òóôõöøōŏő")
	add("oe", "œ")
	add("r", "ŕŗř")
	add("s", "śŝşšſ")
	add("ss", "ß")
	add("t", "ţťŧ")
	add("u", "ùúûüũūŭůűų")
	add("w", "ŵ")
	add("y", "ýÿŷ")
	add("z", "źżž")
	return m
}()

// confusableScripts are the scripts whose letters pass for Latin ones; a
// name mixing letters of two of them is refused under RefuseMixedScripts.
var confusableScripts = []*unicode.RangeTable{unicode.Latin, unicode.Cyrillic, unicode.Greek, unicode.Armenian}

// mixedScripts reports whether a name's letters come from more than one of
// confusableScripts. Letters of other scripts, digits, marks and symbols
// do not count, so "Acme 日本" is one script and "Аcme" (a Cyrillic А) is
// two.
func mixedScripts(name string) bool {
	seen := -1
	for _, r := range name {
		if !unicode.IsLetter(r) {
			continue
		}
		for i, t := range confusableScripts {
			if !unicode.Is(t, r) {
				continue
			}
			if seen >= 0 && seen != i {
				return true
			}
			seen = i
		}
	}
	return false
}
