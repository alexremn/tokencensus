// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/alexremn/tokencensus/internal/classify"
	"github.com/alexremn/tokencensus/internal/finding"
)

// scanConfigDirs reads the config files directly inside each directory.
func (s *source) scanConfigDirs(dirs ...string) {
	for _, dir := range dirs {
		for _, rel := range s.configFiles(dir) {
			name := filepath.Base(rel)
			switch {
			case name == ".credentials.json" && s.tool == toolClaudeCode:
				s.scanClaudeCredentials(rel)
			case name == ".credentials.json" && s.tool == toolCodex: // only the logins of MCP servers
				s.scanMCPFile(rel, finding.ClassOAuthToken)
			case name == "auth.json" && s.tool == toolCodex:
				s.scanCodexLogin(rel)
			case name == "auth.json" && s.tool == toolOpencode:
				s.scanOpencodeLogins(rel)
			case name == "mcp.json", name == "mcp_config.json":
				s.scanMCPFile(rel, finding.ClassMCPEnv)
			default:
				if f := s.open(rel, classify.Hint{}); f != nil {
					f.readAny(rel)
				}
			}
		}
	}
}

func scanCodex(s *source) {
	s.scanConfigDirs(".codex")
}

// scanCodexLogin reads the key or the ChatGPT login of Codex.
func (s *source) scanCodexLogin(rel string) {
	f := s.open(rel, classify.Hint{})
	if f == nil {
		return
	}
	f.refine = func(at *place, h *classify.Hint) {
		switch at.String() {
		case "OPENAI_API_KEY":
			h.Known, h.Provider = true, providerOpenAI
		case "tokens.id_token", "tokens.access_token", "tokens.refresh_token":
			h.Known, h.Provider, h.Class = true, providerOpenAI, finding.ClassOAuthToken
			h.Rule, h.Title = "codex-login", "Codex login (ChatGPT account)"
			h.Base, h.Why = 3, "login token of a ChatGPT account"
		}
	}
	f.walkAll(f.tree(parseJSON))
}

// scanCursor reads Cursor's own directory and the file where its CLI keeps a
// login on Linux and on Windows. What else is next to that file is not read: one
// is the history of prompts.
func scanCursor(s *source) {
	s.scanConfigDirs(".cursor")
	for _, dir := range []string{filepath.Join(".config", "cursor"), filepath.Join("AppData", "Roaming", "Cursor")} {
		if f := s.open(filepath.Join(dir, "auth.json"), classify.Hint{Class: finding.ClassOAuthToken}); f != nil {
			f.walkAll(f.tree(parseJSON))
		}
	}
}

func scanOpencode(s *source) {
	s.scanConfigDirs(".opencode", filepath.Join(".config", "opencode"), filepath.Join(".local", "share", "opencode"))
}

// opencodeSecrets names the secrets in each type of entry of opencode's store.
// The "key" of type "wellknown" is the name of a variable.
var opencodeSecrets = map[string][]string{"api": {"key"}, "oauth": {"refresh", "access"}, "wellknown": {"token"}}

// scanOpencodeLogins reads opencode's store, which has one entry per provider.
func (s *source) scanOpencodeLogins(rel string) {
	f := s.open(rel, classify.Hint{})
	if f == nil {
		return
	}
	for _, doc := range f.tree(parseJSON) {
		if doc.kind != nodeMap {
			f.walk(doc, nil)
			continue
		}
		for i, entry := range doc.vals {
			provider := (*place)(nil).child(doc.keys[i])
			if entry.kind != nodeMap {
				f.walk(entry, provider)
				continue
			}
			kind := entry.get("type").text()
			secrets, isKnown := opencodeSecrets[kind]
			if !isKnown {
				secrets = []string{"key"}
			}
			for j, v := range entry.vals {
				at := provider.child(entry.keys[j])
				if v.kind != nodeString || !slices.Contains(secrets, at.key) {
					f.walk(v, at)
					continue
				}
				h := classify.Hint{
					Key: lastBytes(provider.key, maxKeyBytes) + "_" + at.key, Known: true, Rule: "opencode-credential",
					Title: "Credential stored by opencode", Base: 3, Why: "provider credential in opencode's store",
				}
				if kind == "oauth" {
					h.Class = finding.ClassOAuthToken
				}
				f.inspectNode(v, at, h)
			}
		}
	}
}

func scanContinue(s *source) {
	s.scanConfigDirs(".continue")
}

func scanWindsurf(s *source) {
	s.scanConfigDirs(".windsurf", filepath.Join(".codeium", "windsurf"))
}

func scanClaudeCode(s *source) {
	s.scanConfigDirs(".claude")

	f := s.open(".claude.json", classify.Hint{})
	if f == nil {
		return
	}
	docs := f.tree(parseJSON)
	f.walkAll(docs)
	for _, doc := range docs {
		line, account := doc.entry("oauthAccount")
		_, err := os.Stat(filepath.Join(s.dir, ".claude", ".credentials.json"))
		if account.is(nodeMap) && errors.Is(err, fs.ErrNotExist) {
			f.login("anthropic", (*place)(nil).child("oauthAccount"), line)
		}
	}
}

// scanClaudeCredentials reads the login of Claude Code. The fields next to the
// tokens are not documented, so nothing depends on them.
func (s *source) scanClaudeCredentials(rel string) {
	f := s.open(rel, classify.Hint{Provider: "anthropic", Class: finding.ClassOAuthToken})
	if f == nil {
		return
	}
	first := len(f.found)
	docs := f.tree(parseJSON)
	f.walkAll(docs)
	for _, doc := range docs {
		login := doc.get("claudeAiOauth")
		var scopes []string
		for _, item := range login.get("scopes").elements() {
			if item.kind == nodeString {
				scopes = append(scopes, item.str)
			}
		}
		scopes = classify.Scopes(scopes)
		expires, hasExpiry := fromMillis(login.get("expiresAt"))
		for i := range f.found[first:] {
			token := &f.found[first+i]
			if strings.HasPrefix(token.Key, "claudeAiOauth.") && len(scopes) > 0 {
				token.Scopes = scopes
			}
			if hasExpiry && token.Key == "claudeAiOauth.accessToken" {
				token.Expires = expires
			}
		}
	}
}

// fromMillis reads a JSON number of milliseconds since 1970 that is a plausible
// expiry, between 2000 and 2100.
func fromMillis(n *node) (time.Time, bool) {
	if !n.is(nodeOther) {
		return time.Time{}, false
	}
	ms, err := strconv.ParseFloat(n.str, 64)
	if err != nil || ms < 946_684_800_000 || ms > 4_102_444_800_000 {
		return time.Time{}, false
	}
	return time.UnixMilli(int64(ms)).UTC(), true
}

// scanAider reads aider's config files, but neither its chat history nor its
// caches.
func scanAider(s *source) {
	for _, rel := range s.named(func(name string) bool {
		return strings.HasPrefix(name, ".aider") && !strings.HasPrefix(name, ".aider.tags.cache") &&
			hasAnySuffix(name, ".yml", ".yaml", ".json", ".env")
	}) {
		f := s.open(rel, classify.Hint{})
		switch {
		case f == nil:
		case hasAnySuffix(rel, ".yml", ".yaml"):
			f.readAiderConfig()
		default:
			f.readAny(rel)
		}
	}
	s.scanConfigDirs(".aider")
}

// variableName is how the name of an environment variable looks. Other text
// before a "=" can be a part of a password, so it is not shown.
var variableName = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

// readAiderConfig inspects a YAML config, where "api-key" lists "provider=key"
// and "set-env" lists "VARIABLE=value".
func (f *file) readAiderConfig() {
	for _, doc := range f.yamlTree() {
		if doc.kind != nodeMap {
			f.walk(doc, nil)
			continue
		}
		for i, v := range doc.vals {
			at := (*place)(nil).child(doc.keys[i])
			isKey := at.key == "api-key"
			if !isKey && at.key != "set-env" || v.kind != nodeSeq {
				f.walk(v, at)
				continue
			}
			for j, item := range v.items {
				name, value, ok := strings.Cut(item.str, "=")
				if !ok {
					f.walk(item, at.index(j))
					continue
				}
				shown := at.index(j)
				if isKey && slices.Contains(classify.Providers(), name) || !isKey && variableName.MatchString(name) {
					shown = &place{name: at.name + "[" + name + "]"}
				}
				f.inspect(shown, value, item.line, 0, classify.Hint{Key: lastBytes(name, maxKeyBytes), Known: isKey})
			}
		}
	}
}

// scanGitHubCLI reads the hosts of gh. A host without a token in the file has
// its token in the OS keyring.
func scanGitHubCLI(s *source) {
	s.scanGitHubHosts(filepath.Join(".config", "gh", "hosts.yml"))
	s.scanGitHubHosts(filepath.Join("AppData", "Roaming", "GitHub CLI", "hosts.yml"))
}

func (s *source) scanGitHubHosts(rel string) {
	f := s.open(rel, classify.Hint{Provider: "github", Class: finding.ClassOAuthToken})
	if f == nil {
		return
	}
	docs := f.yamlTree()
	f.walkAll(docs)
	for _, doc := range docs {
		for i, host := range doc.vals {
			if host.kind == nodeMap && !hasOAuthToken(host) {
				f.login("github", (*place)(nil).child(doc.keys[i]), doc.keyLines[i])
			}
		}
	}
}

func hasOAuthToken(n *node) bool {
	for i, v := range n.vals {
		if n.keys[i] == "oauth_token" && v.text() != "" || hasOAuthToken(v) {
			return true
		}
	}
	return false
}
