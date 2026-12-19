// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"strings"

	"github.com/alexremn/tokencensus/internal/classify"
	"github.com/alexremn/tokencensus/internal/finding"
)

// A reader understands the parts of a file that hold credentials in normal use.
// A token can stand anywhere else: in a name, in a line with a wrong syntax, in a
// field that no reader asks for. So every inspection notes the words that it saw,
// and when the reader is done, the words of the file that nothing saw are checked
// for known token shapes.

// minTokenBytes is the length of the shortest token with a known shape, an AWS
// access key id.
const minTokenBytes = 20

// spot is a word at a line.
type spot struct {
	word string
	line int
}

// seenWords counts the words that were inspected.
type seenWords struct {
	at     map[spot]int
	byWord map[string]int
}

// eachWord calls visit for the parts of a line that can hold a token, and for
// each start of a PEM block, whose header has spaces.
func eachWord(line string, visit func(word string)) {
	line = lineBreaks.Replace(line)
	start := 0
	for i := 0; i <= len(line); i++ {
		if i < len(line) && isWordByte(line[i]) {
			continue
		}
		if i-start >= minTokenBytes {
			visit(line[start:i])
		}
		start = i + 1
	}
	for range strings.Count(line, pemBegin) {
		visit(pemBegin)
	}
}

func isWordByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '_' || c == '-' || c == '.'
}

// note remembers the words of an inspected line.
func (w *seenWords) note(text string, line int) {
	eachWord(text, func(word string) {
		if w.at == nil {
			w.at, w.byWord = map[spot]int{}, map[string]int{}
		}
		w.at[spot{word, line}]++
		w.byWord[word]++
	})
}

// unseen returns the words of the file that were not inspected. The line of a
// word in a string over several lines may not be known, so a word that has no
// inspection at its own line is matched with one that is left over.
func (w *seenWords) unseen(lines []string) []spot {
	var elsewhere, unseen []spot
	for i, line := range lines {
		eachWord(line, func(word string) {
			s := spot{word, i + 1}
			if w.at[s] == 0 {
				elsewhere = append(elsewhere, s)
				return
			}
			w.at[s]--
			w.byWord[word]--
		})
	}
	for _, s := range elsewhere {
		if w.byWord[s.word] > 0 {
			w.byWord[s.word]--
			continue
		}
		unseen = append(unseen, s)
	}
	return unseen
}

// sweep inspects what the reader of the file did not look at.
func (f *file) sweep() {
	h := f.hint
	h.PatternOnly = true
	lines := f.lines()
	pemLine := 0 // the last line whose PEM block was inspected
	for _, s := range f.unseen(lines) {
		text := s.word
		if s.word == pemBegin {
			if s.line == pemLine {
				continue
			}
			pemLine = s.line
			line := lines[s.line-1]
			text, _, _ = readPEM(line[strings.LastIndex(line, pemBegin):], lines[s.line:])
			text = f.cutTokens(text, h, func(int, classify.Token) {}) // they are words of their own
		}
		if t, ok := f.inspector.Inspect(text, h); ok {
			f.add(finding.KindCredential, &place{name: "(other text)"}, s.line, t)
		}
	}
}
