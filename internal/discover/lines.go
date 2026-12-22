// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/alexremn/tokencensus/internal/finding"
)

// lines returns the lines of the file without their line ends.
func (f *file) lines() []string {
	return strings.Split(string(f.data), "\n")
}

var dotenvLine = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=(.*)$`)

// comment inspects the text of a comment on a line. A key name in it does not
// count, because prose has such words too.
func (f *file) comment(text string, line int) {
	if strings.TrimSpace(text) == "" {
		return
	}
	h := f.hint
	h.PatternOnly = true
	f.inspect(&place{name: "(comment)"}, text, line, 0, h)
}

// lineComment inspects the comment in a text without quotes, which starts with
// the first "#" after a space, and returns what is before it.
func (f *file) lineComment(text string, line int) string {
	for i := 1; i < len(text); i++ {
		if text[i] == '#' && (text[i-1] == ' ' || text[i-1] == '\t') {
			f.comment(text[i+1:], line)
			return text[:i]
		}
	}
	return text
}

// readDotenv inspects the assignments of an environment file. A shell runs an
// .envrc, and expands what is not in single quotes.
func (f *file) readDotenv() {
	isShell := filepath.Base(f.rel) == ".envrc"
	lines := f.lines()
	for i := 0; i < len(lines); i++ {
		m := dotenvLine.FindStringSubmatch(lines[i])
		if m == nil {
			f.lineComment(" "+lines[i], i+1)
			continue
		}
		at := (*place)(nil).child(m[1])
		value, taken := f.dotenvValue(m[2], lines, i)
		h := f.hintAt(at)
		h.Shell = isShell && !strings.HasPrefix(strings.TrimSpace(m[2]), "'")
		f.inspect(at, value, i+1, 1, h)
		i += taken
	}
}

// dotenvValue returns the value that starts with first, on line i, and how many
// of the next lines belong to it.
func (f *file) dotenvValue(first string, lines []string, i int) (value string, taken int) {
	if text := strings.TrimSpace(first); text != "" && (text[0] == '"' || text[0] == '\'') {
		quote, rest, next := text[0], text[1:], lines[i+1:]
		if end := closingQuote(rest, quote); end >= 0 {
			f.comment(rest[end+1:], i+1)
			return rest[:end], 0
		}
		for n, line := range next[:min(len(next), maxValueLines)] {
			if end := closingQuote(line, quote); end >= 0 {
				f.comment(line[end+1:], i+n+2)
				return strings.Join(append([]string{rest}, append(next[:n:n], line[:end])...), "\n"), n + 1
			}
		}
		first = rest
	}
	return f.bareValue(first, lines, i)
}

// closingQuote returns the index of the first quote in s, or -1. In double
// quotes, a backslash protects the next character.
func closingQuote(s string, quote byte) int {
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == quote:
			return i
		case s[i] == '\\' && quote == '"':
			i++
		}
	}
	return -1
}

// bareValue returns the unquoted value that starts with first, on line i: up to
// a comment, or a whole PEM block. taken is the number of the next lines that
// belong to it.
func (f *file) bareValue(first string, lines []string, i int) (value string, taken int) {
	value, taken, _ = readPEM(f.lineComment(first, i+1), lines[i+1:])
	return strings.TrimSpace(value), taken
}

// pair is one "key = value" of a file.
type pair struct {
	section, key, value string
	line                int
}

var (
	iniSection = regexp.MustCompile(`^\s*\[([^\]]*)\]`)
	iniPair    = regexp.MustCompile(`^\s*([^=:\s][^=:]*)[=:](.*)$`)
	npmrcPair  = regexp.MustCompile(`^\s*([^=\s][^=]*)=(.*)$`)
)

// pairs returns the pairs of an INI-like file and inspects its comments. Lines
// that start with "#" or ";" are comments.
func (f *file) pairs(format *regexp.Regexp) []pair {
	var pairs []pair
	section := ""
	lines := f.lines()
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		if line[0] == '#' || line[0] == ';' {
			f.comment(line[1:], i+1)
			continue
		}
		if m := iniSection.FindStringSubmatch(line); m != nil {
			section = m[1]
			f.comment(line[len(m[0]):], i+1)
			continue
		}
		m := format.FindStringSubmatch(line)
		if m == nil {
			f.lineComment(line, i+1)
			continue
		}
		value, taken := f.bareValue(m[2], lines, i)
		pairs = append(pairs, pair{section, strings.TrimSpace(m[1]), value, i + 1})
		i += taken
	}
	return pairs
}

// place returns the place of a pair, shown as "[section].key".
func (p pair) place() *place {
	if p.section == "" {
		return (*place)(nil).child(p.key)
	}
	return (&place{name: "[" + tail(p.section, maxPlaceBytes) + "]"}).child(p.key)
}

var (
	tomlSection = regexp.MustCompile(`^\s*(\[\[?)((?:[^\[\]"',]|"[^"]*"|'[^']*')+)\]\]?\s*$`)
	tomlKey     = regexp.MustCompile(`"[^"]*"|'[^']*'|[A-Za-z0-9_-]+`)
	tomlPair    = regexp.MustCompile(`((?:[A-Za-z0-9_.-]|"[^"]*"|'[^']*')+)\s*=\s*("(?:[^"\\]|\\.)*"|'[^']*')?`)
)

// readTOML inspects the strings of a TOML file line by line. The keys of an
// inline table are shown below the key of the table. A string that is not the
// value of a key on its line, as in a list, is checked for known shapes only.
func (f *file) readTOML() {
	var tables tomlTable
	var servers tomlServers
	var section, last *place
	lines := f.lines()
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if start := tomlComment(line); start >= 0 {
			f.comment(line[start+1:], i+1)
			line = line[:start]
		}
		servers.continueArguments(line)
		if m := tomlSection.FindStringSubmatch(line); m != nil {
			section = tables.open(m[2], m[1] == "[[")
			last = section
			servers.at(section, i+1)
			continue
		}
		for n, m := range tomlPair.FindAllStringSubmatchIndex(line, -1) {
			key, value := line[m[2]:m[3]], ""
			if m[4] >= 0 {
				value = unquote(line[m[4]:m[5]])
			}
			at := tomlPlace(last, key)
			if n == 0 {
				at = tomlPlace(section, key)
				last = at
			}
			server := servers.at(at, i+1)
			servers.set(server, at, value, line[m[1]:])
			if f.inspect(at, value, i+1, 0, f.hintAt(at)) {
				server.foundCredential()
			}
		}
		before := len(f.found)
		i += f.inspectRest(last, tomlPair.ReplaceAllString(line, " "), lines, i)
		if len(f.found) > before {
			servers.at(last, i+1).foundCredential()
		}
	}
	for _, server := range servers.list {
		if server.holdsSecret {
			f.unpinned(server.place, server.line, server.words(), server.url)
		}
	}
}

// tomlTable counts the elements of the arrays of tables in a TOML file. It is an
// array, or a table above one.
type tomlTable struct {
	elements int
	tables   map[string]*tomlTable
}

// open returns the place of the table that a header names: "[name]", or "[[name]]"
// for a new element of an array. Below an array, that is a table in the array's
// last element.
func (t *tomlTable) open(header string, isArray bool) *place {
	var at *place
	names := tomlKey.FindAllString(header, -1)
	for i, name := range names {
		name = strings.Trim(name, `"'`)
		at = at.child(name)
		if t == nil {
			continue // no array up to here
		}
		next := t.tables[name]
		if next == nil && isArray && len(names) <= maxDepth {
			next = &tomlTable{}
			if t.tables == nil {
				t.tables = map[string]*tomlTable{}
			}
			t.tables[name] = next
		}
		if t = next; t == nil {
			continue
		}
		if isArray && i == len(names)-1 {
			t.elements, t.tables = t.elements+1, nil
		}
		if t.elements > 0 {
			at = at.index(t.elements - 1)
		}
	}
	return at
}

// tomlComment returns the index of the "#" that starts a comment, or -1. A line
// with an open string, as in a multi-line string, counts as having none.
func tomlComment(line string) int {
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '#':
			return i
		case '"', '\'':
			end := closingQuote(line[i+1:], line[i])
			if end < 0 {
				return -1
			}
			i += end + 1
		}
	}
	return -1
}

// tomlPlace returns the place of a dotted key.
func tomlPlace(at *place, dotted string) *place {
	for _, word := range tomlKey.FindAllString(dotted, -1) {
		at = at.child(strings.Trim(word, `"'`))
	}
	return at
}

// inspectRest looks for known token shapes in what the pairs of line i leave of
// it. The rest can open a PEM block: inspectRest returns how many of the next
// lines belong to it.
func (f *file) inspectRest(at *place, rest string, lines []string, i int) (taken int) {
	value, taken, _ := readPEM(rest, lines[i+1:])
	h := f.hintAt(at)
	h.PatternOnly = true
	f.inspect(at, value, i+1, 1, h)
	return taken
}

var (
	jsonPair = regexp.MustCompile(`("(?:[^"\\]|\\.)*")\s*:\s*("(?:[^"\\]|\\.)*")?`)
	yamlPair = regexp.MustCompile(`^\s*(?:-\s+)*["']?([^\s"'#:{\[][^"':]*)["']?\s*:(?:\s+(.*))?$`)
)

// readPairs inspects the "key: value" pairs of a file that no parser could
// read, and the rest of its lines for known token shapes.
func (f *file) readPairs() {
	if f.group == finding.GroupAICLI {
		// Without the structure, a key can belong to an MCP server of any vendor.
		f.hint.Provider = ""
	}
	var last *place
	lines := f.lines()
	for i := 0; i < len(lines); i++ {
		if text := strings.TrimSpace(lines[i]); strings.HasPrefix(text, "#") {
			f.comment(text[1:], i+1)
			continue
		}
		if m := yamlPair.FindStringSubmatch(lines[i]); m != nil && !jsonPair.MatchString(lines[i]) {
			last = (*place)(nil).child(strings.TrimSpace(m[1]))
			value, taken := f.bareValue(" "+m[2], lines, i)
			value = strings.Trim(strings.TrimSuffix(value, ","), `"'`)
			f.inspect(last, value, i+1, 1, f.hintAt(last))
			i += taken
			continue
		}
		for _, m := range jsonPair.FindAllStringSubmatch(lines[i], -1) {
			last = (*place)(nil).child(unquote(m[1]))
			f.inspect(last, unquote(m[2]), i+1, 0, f.hintAt(last))
		}
		rest := f.lineComment(jsonPair.ReplaceAllString(lines[i], " "), i+1)
		i += f.inspectRest(last, rest, lines, i)
	}
}

// unquote returns the text of a JSON or TOML string. A string with an escape
// that Go does not know keeps its escapes.
func unquote(s string) string {
	if len(s) < 2 {
		return s
	}
	if s[0] == '"' && strings.Contains(s, `\`) {
		var text string
		if json.Unmarshal([]byte(s), &text) == nil {
			return text
		}
	}
	return s[1 : len(s)-1]
}
