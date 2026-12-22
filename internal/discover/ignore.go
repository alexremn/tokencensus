// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"cmp"
	"slices"
	"strings"

	"github.com/alexremn/tokencensus/internal/classify"
	"github.com/alexremn/tokencensus/internal/finding"
)

// IgnoreFile, in the root of a repository, names the findings that its owners accept.
const IgnoreFile = ".tokencensus-ignore.yml"

const maxIgnores = 1000

// ignoreEntry accepts one finding. It names a place and no value: a fingerprint
// is another one in every run.
type ignoreEntry struct {
	accepted
	reason string
	line   int
}

// accepted is what a report shows of a finding, whatever its line.
type accepted struct{ rule, path, key string }

// readIgnores returns the entries of the repository's ignore file. A file with
// an entry that is not valid has none, and is listed as not inspected: a typing
// error must not pass for an entry that no longer matches. The file is searched
// for tokens like any other.
func (s *source) readIgnores(apply bool) []ignoreEntry {
	defer s.finish()
	if s.isLinked(IgnoreFile) {
		if apply {
			s.skip(IgnoreFile, finding.SkipBadIgnore)
		}
		return nil
	}
	f := s.open(IgnoreFile, classify.Hint{PatternOnly: true})
	if f == nil || !apply {
		return nil
	}
	var entries []ignoreEntry
	for i, doc := range f.yamlTree() {
		if doc.kind == nodeOther && doc.str == "" { // no content
			continue
		}
		if i > 0 || doc.kind != nodeSeq {
			return f.badIgnore(doc.line)
		}
		for _, item := range doc.items {
			entry, badLine := s.ignoreEntry(item)
			if badLine == 0 && len(entries) == maxIgnores {
				badLine = item.line
			}
			if badLine > 0 {
				return f.badIgnore(badLine)
			}
			entries = append(entries, entry)
		}
	}
	return entries
}

func (f *file) badIgnore(line int) []ignoreEntry {
	f.visit.reason = finding.SkipBadIgnore
	f.skipAt(f.rel, line, finding.SkipBadIgnore)
	return nil
}

// ignoreEntry reads one entry. badLine is the line of what is wrong with it, or 0.
func (s *source) ignoreEntry(n *node) (entry ignoreEntry, badLine int) {
	if n.kind != nodeMap {
		return entry, n.line
	}
	fields := map[string]string{}
	for i, name := range n.keys {
		_, isRepeated := fields[name]
		isKnown := slices.Contains([]string{"rule", "path", "key", "reason"}, name)
		if v := n.vals[i]; !isKnown || isRepeated || v.kind != nodeString || strings.TrimSpace(v.str) == "" {
			return entry, n.keyLines[i]
		}
		fields[name] = n.vals[i].str
	}
	if fields["rule"] == "" || fields["path"] == "" || fields["reason"] == "" {
		return entry, n.line
	}
	return ignoreEntry{
		accepted: accepted{fields["rule"], s.display(fields["path"]), fields["key"]},
		reason:   classify.Label(fields["reason"]),
		line:     n.line,
	}, 0
}

// accept marks the findings of the repository that an entry names. Each entry
// accepts one, the first in the file: a second token behind the same name, or in
// another comment, is news.
func (s *source) accept(entries []ignoreEntry, found []located) (unmatched []finding.Place) {
	at := map[accepted][]*located{}
	for i := range found {
		f := &found[i]
		place := accepted{f.Rule, f.Path, f.Key}
		at[place] = append(at[place], f)
	}
	for _, same := range at {
		slices.SortStableFunc(same, func(a, b *located) int { return cmp.Compare(a.Line, b.Line) })
	}
	for _, entry := range entries {
		same := at[entry.accepted]
		if len(same) == 0 {
			unmatched = append(unmatched, finding.Place{Path: s.display(IgnoreFile), Line: entry.line})
			continue
		}
		same[0].Ignored, at[entry.accepted] = entry.reason, same[1:]
	}
	return unmatched
}
