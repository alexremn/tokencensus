// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	redacted       = "[redacted]"
	maxLabelRunes  = 120
	minRandomWord  = 20 // a shorter word is taken for a name
	minRandomDigit = 5
)

// labelWord covers both base64 alphabets: split at "/", a secret would be shown in pieces.
var labelWord = regexp.MustCompile(`[A-Za-z0-9+/=_-]+`)

// urlUser is the user information of a URL, up to the last "@" before the path:
// a password can itself hold an unescaped "@", "#" or "?".
var urlUser = regexp.MustCompile(`//[^/\s]+@`)

// Clean makes a path or an error message safe to show: token shapes and the user
// information of URLs are redacted; control, bidi and invisible characters and
// invalid UTF-8 become "?"; "##[" is broken up, because the GitHub Actions runner
// obeys "##[add-mask]x" anywhere in a line.
func Clean(s string) string {
	for _, p := range patterns {
		s = p.redact.ReplaceAllLiteralString(s, p.prefix+redacted)
	}
	s = strings.Map(func(r rune) rune {
		if !unicode.IsGraphic(r) || r == utf8.RuneError || unicode.In(r, invisibleGraphic...) {
			return '?'
		}
		return r
	}, s)
	s = urlUser.ReplaceAllLiteralString(s, "//"+redacted+"@")
	return strings.ReplaceAll(s, "##[", "#?[")
}

// invisibleGraphic are characters that count as graphic but show nothing. Runs
// of variation selectors can carry hidden text, like the tag characters.
var invisibleGraphic = []*unicode.RangeTable{unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point}

// Label makes a name that comes from file content safe to show. Besides Clean
// it redacts words that look random and cuts long names to their end, which is
// the informative part of a key path.
func Label(s string) string {
	s = labelWord.ReplaceAllStringFunc(Clean(s), func(word string) string {
		if looksRandom(word) {
			return redacted
		}
		return word
	})
	if runes := []rune(s); len(runes) > maxLabelRunes {
		return "…" + string(runes[len(runes)-maxLabelRunes+1:])
	}
	return s
}

func looksRandom(word string) bool {
	if len(word) < minRandomWord {
		return false
	}
	var lower, upper, digits int
	for _, c := range word {
		switch {
		case c >= 'a' && c <= 'z':
			lower++
		case c >= 'A' && c <= 'Z':
			upper++
		case c >= '0' && c <= '9':
			digits++
		}
	}
	return lower > 0 && upper > 0 && digits > 0 || digits >= minRandomDigit
}
