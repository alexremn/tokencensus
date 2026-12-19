// SPDX-License-Identifier: Apache-2.0

package security_test

import (
	"cmp"
	"maps"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexremn/tokencensus/internal/finding"
	"github.com/alexremn/tokencensus/internal/score"
)

// junk is text that means something to one of the parsers or to a terminal.
var junk = []string{
	`"`, "'", ":", "=", "#", "\n", "{", "}", "[", "]", `\`, "\t", " ", ",", "-----BEGIN", "-----END", "\r\n", "|", ">", "- ",
	"&a", "*a", "%", "@", "://", "?", ";", "\x00", "\u2028", "!!binary ", "'''", `"""`, "export ", "machine ", "password ",
	"Bearer ", "$", "${", "}}", "{{", "`", "<", "##[", "::", "\x1b[31m",
}

// TestNoDamagedFileLeaksAPartOfASecret breaks the files of the fixture at
// random places, so that secrets turn up where no parser expects them.
func TestNoDamagedFileLeaksAPartOfASecret(t *testing.T) {
	const rounds = 25 // about 3 seconds with the race detector
	for seed := range uint64(rounds) {
		f := newFixture(t, 100+seed)
		for _, name := range slices.Sorted(maps.Keys(f.files)) {
			f.files[name] = f.damage(f.files[name])
		}
		f.write(t)
		f.assertNoLeakIn(t, seed)
	}
}

func (f *fixture) assertNoLeakIn(t *testing.T, seed uint64) {
	t.Helper()
	defer func() {
		if recover() != nil { // its value can hold a canary
			t.Errorf("round %d: PANIC", seed)
		}
	}()
	now := time.Now().UTC()
	res := f.scan([]byte("a salt for tests"))
	if len(res.Findings) == 0 {
		t.Errorf("round %d: nothing is found, so nothing can leak", seed)
	}
	l := leaks{}
	for window, name := range f.leaks() {
		l[window] = name
	}
	for _, c := range f.canaries {
		if !isRedactedAsAName(c) {
			for i := 0; i+window <= len(c.secret); i++ {
				delete(l, c.secret[i:i+window])
			}
		}
	}
	report := finding.Report{Version: "test", Generated: now, Roots: res.Roots, Findings: score.Apply(res.Findings, now), Skipped: res.Skipped}
	for format, text := range renderAll(t, report) {
		if names := l.in(text); len(names) > 0 {
			t.Errorf("round %d: render.%s LEAKS a part of: %s", seed, format, strings.Join(names, ", "))
		}
	}
}

var hasLower, hasUpper, hasDigit = regexp.MustCompile(`[a-z]`), regexp.MustCompile(`[A-Z]`), regexp.MustCompile(`[0-9]`)

// isRedactedAsAName reports whether a canary must stay hidden even where damage
// made it a name. SECURITY.md says which secrets of unknown shape do not.
func isRedactedAsAName(c canary) bool {
	for _, s := range shapes {
		if s.rule == c.name {
			return true
		}
	}
	return len(c.secret) >= 20 && hasLower.MatchString(c.secret) && hasUpper.MatchString(c.secret) && hasDigit.MatchString(c.secret)
}

// damage changes a text at random places, but never inside a planted value: a
// half of a token is not a token any more, and no tool could recognise it.
func (f *fixture) damage(text string) string {
	values := slices.SortedFunc(slices.Values(f.values), func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	const private = 0xE000 // the first character for private use
	var hide, show []string
	for i, value := range values {
		hide, show = append(hide, value, string(rune(private+i))), append(show, string(rune(private+i)), value)
	}
	runes := []rune(strings.NewReplacer(hide...).Replace(text))
	for range f.random.IntN(30) {
		runes = mutate(f.random, runes)
	}
	return strings.NewReplacer(show...).Replace(string(runes))
}

func mutate(random *rand.Rand, text []rune) []rune {
	if len(text) < 2 {
		return text
	}
	from := random.IntN(len(text))
	switch random.IntN(5) {
	case 0: // delete a range
		return slices.Delete(slices.Clone(text), from, min(len(text), from+1+random.IntN(12)))
	case 1, 2:
		return slices.Insert(slices.Clone(text), from, []rune(junk[random.IntN(len(junk))])...)
	case 3: // copy a range to another place
		part := slices.Clone(text[from:min(len(text), from+1+random.IntN(80))])
		return slices.Insert(slices.Clone(text), random.IntN(len(text)), part...)
	}
	to := random.IntN(len(text))
	swapped := slices.Clone(text)
	swapped[from], swapped[to] = text[to], text[from]
	return swapped
}
