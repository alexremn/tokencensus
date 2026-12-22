// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"regexp"
	"slices"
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
	s = strings.Map(func(r rune) rune {
		if IsHidden(r) {
			return '?'
		}
		return r
	}, redactTokens(s))
	s = urlUser.ReplaceAllLiteralString(s, "//"+redacted+"@")
	return strings.ReplaceAll(s, "##[", "#?[")
}

// IsHidden reports whether r shows nothing or changes how other text is shown.
func IsHidden(r rune) bool {
	return !unicode.IsGraphic(r) || r == utf8.RuneError || unicode.In(r, invisibleGraphic...)
}

// maxPrefix is more than the constant start of any token. A token of the same
// kind that begins further before the end of a match ends where the match does.
const maxPrefix = 64

// redactTokens replaces every token shape. All rows look at the whole text, and
// only then is anything replaced: tokens can be glued together, and what follows
// one is then the start of the next. The cost is linear in the length of s.
func redactTokens(s string) string {
	type span struct {
		pattern
		start, end int
	}
	var spans []span
	for _, p := range patterns {
		for from := 0; from < len(s); {
			at := p.redact.FindStringIndex(s[from:])
			if at == nil {
				break
			}
			start, end := from+at[0], from+at[1]
			spans = append(spans, span{p, start, end})
			from = max(start+1, end-maxPrefix)
		}
	}
	slices.SortStableFunc(spans, func(a, b span) int { return a.start - b.start })
	var b strings.Builder
	done := 0
	for _, sp := range spans {
		if done == 0 || sp.start > done {
			b.WriteString(s[done:sp.start] + sp.prefix + redacted)
		}
		done = max(done, sp.end)
		done += len(sp.tail.FindString(s[done:]))
	}
	b.WriteString(s[done:])
	return b.String()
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
