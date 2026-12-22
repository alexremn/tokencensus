// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/alexremn/tokencensus/internal/classify"
	"github.com/alexremn/tokencensus/internal/finding"
)

// IgnoreFile, in the root of a repository, names the findings that its owners accept.
const IgnoreFile = ".tokencensus-ignore.yml"

const (
	misnamedIgnoreFile = ".tokencensus-ignore.yaml"
	maxIgnoreFileSize  = 1 << 20
	maxIgnores         = 1000
)

// ignoreEntry accepts one finding. It names a place and no value: a fingerprint
// is another one in every run.
type ignoreEntry struct {
	at     ignorePlace
	reason string
	line   int
}

// ignorePlace has the path below the root and the key as they are in the
// repository. What a report shows of them can be the same for two places.
type ignorePlace struct{ rule, path, key string }

// readIgnores returns the entries of the repository's ignore file. A file with
// a mistake has none, and is listed as not inspected: a typing error must not
// pass for an entry that has nothing to accept any more.
func (s *source) readIgnores() []ignoreEntry {
	if _, err := os.Lstat(filepath.Join(s.dir, misnamedIgnoreFile)); err == nil {
		s.skip(misnamedIgnoreFile, finding.SkipBadIgnore)
	}
	if s.isLinked(IgnoreFile) {
		s.skip(IgnoreFile, finding.SkipBadIgnore)
		return nil
	}
	f, _, err := s.openFile(IgnoreFile)
	if err != nil {
		return nil // when it is there, the search for tokens lists it
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxIgnoreFileSize+1))
	if err != nil {
		return nil
	}
	entries, badLine, ok := parseIgnores(data)
	if !ok {
		s.skipAt(IgnoreFile, badLine, finding.SkipBadIgnore)
		return nil
	}
	return entries
}

// parseIgnores returns the entries of an ignore file. When it is not ok, badLine
// is the line of the mistake, or 0. It is stricter than YAML, so that the file
// says to the program what it says to a reader.
func parseIgnores(data []byte) (entries []ignoreEntry, badLine int, ok bool) {
	if len(data) > maxIgnoreFileSize {
		return nil, 0, false
	}
	data = bytes.ReplaceAll(bytes.TrimPrefix(data, []byte("\ufeff")), []byte("\r\n"), []byte("\n"))
	if line := hiddenCharacter(data); line > 0 {
		return nil, line, false
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc, more yaml.Node
	if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
		return nil, 0, true
	} else if err != nil {
		return nil, yamlErrorLine(err), false
	}
	if err := dec.Decode(&more); err == nil {
		return nil, more.Line, false
	} else if !errors.Is(err, io.EOF) {
		return nil, yamlErrorLine(err), false
	}
	list := doc.Content[0]
	if list.Kind == yaml.ScalarNode && list.Value == "" && !isTagged(list) {
		return nil, 0, true
	}
	if list.Kind != yaml.SequenceNode || isTagged(list) {
		return nil, list.Line, false
	}
	for i, item := range list.Content {
		if i == maxIgnores {
			return nil, item.Line, false
		}
		entry, badLine := parseIgnore(item)
		if badLine > 0 {
			return nil, badLine, false
		}
		entries = append(entries, entry)
	}
	return entries, 0, true
}

// hiddenCharacter returns the line of the first character that a reader of the
// file does not see, or sees as something else than YAML does, or 0. YAML ends
// a line, and with it a comment, also at a carriage return or U+2028.
func hiddenCharacter(data []byte) (line int) {
	line = 1
	for len(data) > 0 {
		r, size := utf8.DecodeRune(data)
		switch {
		case r == '\n':
			line++
		case r == '\t':
		case r == utf8.RuneError && size == 1, !unicode.IsGraphic(r):
			return line
		}
		data = data[size:]
	}
	return 0
}

var yamlLine = regexp.MustCompile(`^yaml: line ([0-9]+):`)

// yamlErrorLine takes the line, and nothing else, from an error of the parser,
// which can quote the file.
func yamlErrorLine(err error) int {
	m := yamlLine.FindStringSubmatch(err.Error())
	if m == nil {
		return 0
	}
	line, _ := strconv.Atoi(m[1])
	return line
}

// isTagged reports whether the file gives a value a type, as in "!!binary x".
func isTagged(n *yaml.Node) bool { return n.Style&yaml.TaggedStyle != 0 }

// parseIgnore reads one entry. badLine is the line of what is wrong with it, or 0.
func parseIgnore(n *yaml.Node) (entry ignoreEntry, badLine int) {
	if n.Kind != yaml.MappingNode || isTagged(n) {
		return entry, n.Line
	}
	fields := map[string]string{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		name, value := n.Content[i], n.Content[i+1]
		_, isRepeated := fields[name.Value]
		isKnown := name.Kind == yaml.ScalarNode && !isTagged(name) &&
			slices.Contains([]string{"rule", "path", "key", "reason"}, name.Value)
		isText := value.Kind == yaml.ScalarNode && !isTagged(value) &&
			value.ShortTag() != "!!null" && strings.TrimSpace(value.Value) != ""
		if !isKnown || isRepeated || !isText {
			return entry, name.Line
		}
		fields[name.Value] = value.Value
	}
	if fields["rule"] == "" || fields["path"] == "" || fields["reason"] == "" {
		return entry, n.Line
	}
	return ignoreEntry{
		at:     ignorePlace{fields["rule"], path.Join(".", fields["path"]), fields["key"]},
		reason: classify.Label(strings.Join(strings.Fields(fields["reason"]), " ")),
		line:   n.Line,
	}, 0
}

// accept marks the findings of the repository that the entries name, one for
// each. Where there are more findings than entries, it accepts none: which of
// them is new cannot be told. It returns the entries without effect.
func (s *source) accept(entries []ignoreEntry, found []located) (unused []finding.Place) {
	at := map[ignorePlace][]*located{}
	for i := range found {
		f := &found[i]
		if strings.Contains(f.key, "…") {
			continue // was cut, so that others can have the same end
		}
		place := ignorePlace{f.Rule, filepath.ToSlash(f.rel), f.key}
		at[place] = append(at[place], f)
	}
	available := map[ignorePlace]int{}
	for _, entry := range entries {
		available[entry.at]++
	}
	for place, n := range available {
		if len(at[place]) > n {
			delete(at, place)
		}
	}
	for _, entry := range entries {
		same := at[entry.at]
		if len(same) == 0 {
			unused = append(unused, finding.Place{Path: s.display(IgnoreFile), Line: entry.line})
			continue
		}
		same[0].Ignored, at[entry.at] = entry.reason, same[1:]
	}
	return unused
}
