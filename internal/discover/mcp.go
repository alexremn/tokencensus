// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/alexremn/tokencensus/internal/classify"
	"github.com/alexremn/tokencensus/internal/finding"
)

func scanClaudeDesktop(s *source) {
	for _, dir := range []string{"Library/Application Support", ".config", "AppData/Roaming"} {
		s.scanMCPFile(filepath.Join(filepath.FromSlash(dir), "Claude", "claude_desktop_config.json"), finding.ClassMCPEnv)
	}
}

func scanProjectMCP(s *source) {
	for _, rel := range s.named(func(name string) bool { return name == ".mcp.json" }) {
		s.scanMCPFile(rel, finding.ClassMCPEnv)
	}
}

// scanProject returns a scanner for the projectFiles in one directory.
func scanProject(dir string) func(*source) {
	parse := parseJSON
	if dir == ".gemini" || dir == ".vscode" { // these tools accept comments
		parse = parseJSONC
	}
	return func(s *source) {
		hint := classify.Hint{}
		if s.group == finding.GroupMCP {
			hint.Class = finding.ClassMCPEnv
		}
		for _, rel := range s.files {
			path := filepath.Join(s.dir, rel) // the root itself can be such a directory
			if !isProjectFile(path) || filepath.Base(filepath.Dir(path)) != dir {
				continue
			}
			f := s.open(rel, hint)
			switch {
			case f == nil:
			case filepath.Ext(rel) == ".toml":
				f.readTOML()
			default:
				f.walkAll(f.tree(parse))
			}
		}
	}
}

// scanMCPFile reads a JSON file that is only about MCP servers. class is that of
// a credential whose shape and key name do not tell it.
func (s *source) scanMCPFile(rel string, class finding.Class) {
	mcp := *s
	mcp.group = finding.GroupMCP
	if f := mcp.open(rel, classify.Hint{Class: class}); f != nil {
		f.walkAll(f.tree(parseJSON))
	}
}

// readServer inspects the definition of one MCP server, wherever "mcpServers"
// lists it. A server that holds a credential must be pinned.
func (f *file) readServer(server *node, at *place, line int) {
	before := len(f.found)
	if server.kind != nodeMap {
		f.walk(server, at)
		return
	}
	for i, v := range server.vals {
		p := at.child(server.keys[i])
		if (p.key == "args" || p.key == "command") && v.kind == nodeSeq {
			f.readArguments(v.items, p)
		} else {
			f.walk(v, p)
		}
	}
	if len(f.found) == before {
		return
	}
	words := stringsOf(server.get("command")) // opencode has the arguments there too
	if len(words) > 0 {
		words = append(words, stringsOf(server.get("args"))...)
	}
	f.unpinned(at, line, words, server.get("url").text(), server.get("serverUrl").text())
}

// unpinned records a server that holds a credential and is not pinned. words is
// its command line.
func (f *file) unpinned(at *place, line int, words []string, endpoints ...string) {
	if why := unpinnedWhy(words, endpoints...); why != "" {
		f.add(finding.KindPosture, at, line, classify.Token{
			Rule: "mcp-unpinned-endpoint", Title: "MCP server with a hardcoded credential is not pinned",
			Provider: "unknown", Base: 3, Why: why,
		})
	}
}

var (
	flagName   = regexp.MustCompile(`^--?([A-Za-z][A-Za-z0-9_.-]*)$`)
	assignment = regexp.MustCompile(`^-{0,2}([A-Za-z_][A-Za-z0-9_.-]*)=(.*)$`)
)

// readArguments inspects the command line of a server. An argument gets a key
// name from the flag before it ("--api-key", "X"), from itself ("--token=X", or
// "TOKEN=X" after docker's "-e"), or from a header ("--header", "Name: X").
func (f *file) readArguments(args []*node, at *place) {
	flag := ""
	for i, arg := range args {
		p := at.index(i)
		if arg.kind != nodeString {
			f.walk(arg, p)
			flag = ""
			continue
		}
		var readings [][2]string // key name and value, in order of preference
		if flag != "" && !strings.HasPrefix(arg.str, "-") {
			readings = append(readings, [2]string{flag, arg.str})
		}
		if m := assignment.FindStringSubmatch(arg.str); m != nil {
			readings = append(readings, [2]string{m[1], m[2]})
		}
		readings = append(readings, [2]string{"", arg.str})
		for _, r := range readings {
			key, value := r[0], r[1]
			if key == "H" || key == "header" {
				key, value, _ = strings.Cut(value, ":")
			}
			h := f.hintAt(p)
			h.Key = lastBytes(key, maxKeyBytes)
			if f.inspect(p, value, arg.line, 0, h) {
				break
			}
		}
		flag = ""
		if m := flagName.FindStringSubmatch(arg.str); m != nil {
			flag = m[1]
		}
	}
}
