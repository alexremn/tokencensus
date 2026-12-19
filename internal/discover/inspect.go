// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/alexremn/tokencensus/internal/classify"
	"github.com/alexremn/tokencensus/internal/finding"
)

const (
	// maxPlaceBytes bounds the part of a key path that is used. classify.Label
	// shows its last 119 characters at most, and a file can hold a huge key
	// above many values.
	maxPlaceBytes = 512
	// maxKeyBytes bounds the key name that the key-name tier looks at.
	maxKeyBytes = 128
	// maxValueLines bounds a value that runs over several lines.
	maxValueLines = 200
)

// place is a position in a parsed file. nil is the top of the file.
type place struct {
	parent *place
	name   string // as shown, with its separator: ".env", "[2]"
	key    string // key name that tells what the value is
	mcp    bool   // below the definition or the login of an MCP server
	// servers is true for a map or list whose members are MCP servers.
	servers bool
	server  *place // the MCP server that this is a part of, or nil
	names   bool   // the value is the name of an environment variable
}

// variableNames are the settings of Codex that name environment variables.
var variableNames = []string{"env_key", "env_vars", "env_http_headers", "bearer_token_env_var"}

// child returns the place of a map entry.
func (p *place) child(key string) *place {
	c := &place{
		parent: p, name: key, key: key, names: slices.Contains(variableNames, key),
		servers: key == "mcpServers" || key == "mcp_servers" || key == "mcp",
	}
	if p != nil {
		c.name = "." + key
		c.inherit(p)
	}
	c.mcp = c.mcp || c.servers || strings.HasPrefix(key, "mcpOAuth")
	return c
}

// index returns the place of a list element, which has the key of the list.
func (p *place) index(i int) *place {
	c := &place{parent: p, name: "[" + strconv.Itoa(i) + "]"}
	if p != nil {
		c.key = p.key
		c.inherit(p)
	}
	return c
}

func (p *place) inherit(parent *place) {
	p.mcp, p.names, p.server = parent.mcp, p.names || parent.names, parent.server
	if parent.servers {
		p.server = p
	}
}

// String returns the end of the key path.
func (p *place) String() string {
	var names []string
	for size := 0; p != nil && size <= maxPlaceBytes; p = p.parent {
		// One byte too many tells tail that there was more.
		names = append(names, lastBytes(p.name, maxPlaceBytes+1))
		size += len(p.name)
	}
	slices.Reverse(names)
	return tail(strings.Join(names, ""), maxPlaceBytes)
}

// tail returns a name as it is, or the end of a name of more than n bytes. The
// cut can go through a token, and nothing recognises the rest of one, so the end
// starts at a space or a bracket.
func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = lastBytes(s, n)
	if start := strings.IndexAny(s, " \t[]"); start >= 0 {
		return "…" + s[start:]
	}
	return "…"
}

func lastBytes(s string, n int) string {
	return s[max(0, len(s)-n):]
}

// hintAt returns what the file and the key say about a value. The key of an
// MCP server is not the vendor's of the file that configures it, so the file's
// provider does not apply there.
func (f *file) hintAt(at *place) classify.Hint {
	h := f.hint
	if at == nil {
		return h
	}
	h.Key = lastBytes(at.key, maxKeyBytes) // is not shown
	h.PatternOnly = h.PatternOnly || at.names
	isLogin := h.Class == finding.ClassOAuthToken // in a file of logins
	isMCP := f.groupAt(at) == finding.GroupMCP
	if isMCP {
		h.Provider = ""
		if !isLogin {
			h.Class = finding.ClassMCPEnv
		}
	}
	if isLogin && isMCP && slices.Contains(mcpLoginFields, at.key) {
		h.Known, h.Rule, h.Title = true, "mcp-oauth-login", "MCP server login (OAuth)"
		h.Base, h.Why = 3, "login that a tool stored for an MCP server"
	}
	if f.refine != nil {
		f.refine(at, &h)
	}
	return h
}

// mcpLoginFields are the secrets in the stores where Claude Code and Codex keep
// the logins of MCP servers.
var mcpLoginFields = []string{
	"accessToken", "refreshToken", "clientSecret", "access_token", "refresh_token", "client_secret", "id_token",
}

// inspect records the credentials in the value at a place and reports whether
// there was one. classify.Inspect finds one credential per value, so a value is
// cut into its lines, with a PEM block as one piece. line is the line of the
// value's first line, and step is 1 when the value's line breaks are line
// breaks of the file, else 0.
func (f *file) inspect(at *place, value string, line, step int, h classify.Hint) bool {
	found := false
	lines := strings.Split(value, "\n")
	for i := 0; i < len(lines); i++ {
		piece, more, complete := readPEM(lines[i], lines[i+1:])
		block, pieceHint := lines[i:i+more+1], h
		for j, text := range block {
			f.note(text, line+(i+j)*step)
		}
		if strings.Contains(piece, pemBegin) {
			// A block is one credential at most, but the tokens in it, and next
			// to it on its lines, are others.
			rest := f.cutTokens(strings.Join(block, "\n"), h, func(offset int, t classify.Token) {
				f.add(finding.KindCredential, at, line+(i+offset)*step, t)
				found, pieceHint.PatternOnly = true, true
			})
			piece, _, _ = readPEM(rest, nil)
		}
		if t, ok := f.inspector.Inspect(piece, pieceHint); ok {
			f.add(finding.KindCredential, at, line+i*step, t)
			found = true
		}
		if !complete {
			// What follows can be the key's body, which must not pass for
			// secrets of its own. A token with a known shape still counts.
			h.PatternOnly = true
		}
		i += more
	}
	return found
}

// tokenWord matches the words that eachWord visits.
var tokenWord = regexp.MustCompile(fmt.Sprintf(`[A-Za-z0-9_.-]{%d,}`, minTokenBytes))

// cutTokens returns a text with PEM lines without its tokens of a known shape,
// and calls found for each, with the number of its line in the text.
func (f *file) cutTokens(text string, h classify.Hint, found func(offset int, t classify.Token)) string {
	h.PatternOnly = true
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		parts := strings.Split(line, "-----") // a token can be glued to a PEM line
		for j, part := range parts {
			parts[j] = tokenWord.ReplaceAllStringFunc(part, func(word string) string {
				t, ok := f.inspector.Inspect(word, h)
				if !ok {
					return word
				}
				found(i, t)
				return " "
			})
		}
		lines[i] = strings.Join(parts, "-----")
	}
	return strings.Join(lines, "\n")
}

const (
	pemBegin = "-----BEGIN"
	pemEnd   = "-----END"
)

// readPEM completes a value that opens a PEM block with the lines that follow
// it, up to the END line, and returns how many it took. When there is no END
// line near, the value is cut to the BEGIN line: a fragment of a key would pass
// for a placeholder or for another key.
func readPEM(value string, next []string) (piece string, taken int, complete bool) {
	begin := strings.LastIndex(value, pemBegin)
	if begin < 0 || strings.Contains(value[begin:], pemEnd) {
		return value, 0, true
	}
	for i, line := range next[:min(len(next), maxValueLines)] {
		if strings.Contains(line, pemBegin) {
			break
		}
		if strings.Contains(line, pemEnd) {
			return value + "\n" + strings.Join(next[:i+1], "\n"), i + 1, true
		}
	}
	label := begin + len(pemBegin)
	if end := strings.Index(value[label:], "-----"); end >= 0 {
		value = value[:label+end+len("-----")]
	}
	return value, 0, false
}
