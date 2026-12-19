// SPDX-License-Identifier: Apache-2.0

package discover_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexremn/tokencensus/internal/finding"
)

func claudeCredentials(access, refresh string) string {
	return `{"claudeAiOauth":{
"accessToken":"` + access + `",
"refreshToken":"` + refresh + `",
"expiresAt":1796083200000,
"scopes":["user:profile","user:inference","has space","` + githubPAT() + `",7]}}`
}

func TestClaudeCodeCredentialsCarryTheirExpiryAndScopes(t *testing.T) {
	res := scanHome(t, tree{".claude/.credentials.json": claudeCredentials("sk-ant-"+"oat01-"+body(alnum, 60), "sk-ant-"+"ort01-"+body(alnum, 60))})
	// The token among the scopes is a credential of its own.
	assertFindings(t, res,
		"~/.claude/.credentials.json:2 claudeAiOauth.accessToken | anthropic-oauth-access | claude-code ai-cli | oauth_token anthropic",
		"~/.claude/.credentials.json:3 claudeAiOauth.refreshToken | anthropic-oauth-refresh | claude-code ai-cli | oauth_token anthropic",
		"~/.claude/.credentials.json:5 claudeAiOauth.scopes[3] | github-pat-classic | claude-code ai-cli | pat github")
	access, refresh := res.Findings[0], res.Findings[1]
	if want := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC); !access.Expires.Equal(want) || !refresh.Expires.IsZero() {
		t.Errorf("access token expires %s, refresh token %s", access.Expires, refresh.Expires)
	}
	want := []string{"user:inference", "user:profile"}
	if !slices.Equal(access.Scopes, want) || !slices.Equal(refresh.Scopes, want) {
		t.Errorf("scopes %v and %v", access.Scopes, refresh.Scopes)
	}
}

func TestShapelessClaudeCodeTokensAreOAuthTokensOfAnthropic(t *testing.T) {
	res := scanHome(t, tree{".claude/.credentials.json": claudeCredentials(shapeless(), shapeless())})
	if len(res.Findings) != 3 {
		t.Fatalf("%d findings, want 3", len(res.Findings))
	}
	for _, f := range res.Findings[:2] {
		if f.Class != finding.ClassOAuthToken || f.Provider != "anthropic" || f.Rule != "generic-secret" {
			t.Error(describe(f))
		}
	}
}

func TestOddClaudeCodeCompanionFieldsAreIgnored(t *testing.T) {
	for name, fields := range map[string]string{
		"missing":       `"x":1`,
		"wrong types":   `"expiresAt":"soon","scopes":"user:profile"`,
		"seconds":       `"expiresAt":1796083200,"scopes":[]`,
		"out of range":  `"expiresAt":1e300,"scopes":[1,null]`,
		"negative time": `"expiresAt":-5,"scopes":{"a":"b"}`,
	} {
		f := one(t, scanHome(t, tree{".claude/.credentials.json": `{"claudeAiOauth":{"accessToken":"` + shapeless() + `",` + fields + `}}`}))
		if !f.Expires.IsZero() || len(f.Scopes) != 0 {
			t.Errorf("%s: expires %s, scopes %v", name, f.Expires, f.Scopes)
		}
	}
	assertFindings(t, scanHome(t, tree{".claude/.credentials.json": `{"claudeAiOauth":[1]}`}))
}

func TestClaudeCodeSettings(t *testing.T) {
	assertFindings(t, scanHome(t, tree{".claude/settings.json": `{
"env":{"ANTHROPIC_API_KEY":"` + anthropicKey() + `","OTHER":"$ANTHROPIC_API_KEY"},
"apiKeyHelper":"/usr/local/bin/get-api-key.sh",
"permissions":{"allow":["Bash(ls)",
"Bash(curl -H 'Authorization: Bearer ` + githubPAT() + `')"]}}`}),
		"~/.claude/settings.json:2 env.ANTHROPIC_API_KEY | anthropic-api-key | claude-code ai-cli | api_key anthropic",
		"~/.claude/settings.json:5 permissions.allow[1] | github-pat-classic | claude-code ai-cli | pat github")
}

func TestAClaudeCodeLoginIsReportedWhenNoCredentialsFileExists(t *testing.T) {
	account := "{\n \"oauthAccount\":{\"emailAddress\":\"me@corp.example\"}}"
	res := scanHome(t, tree{".claude.json": account})
	assertFindings(t, res, "~/.claude.json:2 oauthAccount | keychain-login | claude-code ai-cli | oauth_token anthropic")
	f := res.Findings[0]
	if f.Kind != finding.KindLogin || f.Fingerprint != "" || f.PermKnown || !f.ModTime.IsZero() || f.Base != 1 ||
		f.Title != "Login held in the OS keychain" || f.Why != "the token is in the OS keychain and was not inspected" {
		t.Errorf("login finding %+v", f)
	}

	assertFindings(t, scanHome(t, tree{".claude.json": account, ".claude/.credentials.json": "{}"}))
	assertFindings(t, scanHome(t, tree{".claude.json": `{"oauthAccount":null}`}))
}

func TestClaudeCodeStateFileSeparatesItsOwnKeyFromMCPServers(t *testing.T) {
	res := scanHome(t, tree{".claude.json": `{"primaryApiKey":"` + anthropicKey() + `",
"mcpServers":{"user":{"env":{"SERVICE_API_KEY":"` + shapeless() + `"}}},
"projects":{"/Users/somebody/secret-project":{
"mcpServers":{"local":{"headers":{"Authorization":"Bearer ` + shapeless() + `"}}},
"history":[{"display":"use ` + githubPAT() + `"}]}}}`})
	assertFindings(t, res,
		"~/.claude.json:1 primaryApiKey | anthropic-api-key | claude-code ai-cli | api_key anthropic",
		"~/.claude.json:2 mcpServers.user.env.SERVICE_API_KEY | generic-secret | claude-code mcp | mcp_env unknown",
		"~/.claude.json:4 projects[…].mcpServers.local.headers.Authorization | generic-secret | claude-code mcp | mcp_env unknown",
		"~/.claude.json:5 projects[…].history[0].display | github-pat-classic | claude-code ai-cli | pat github")
}

// The formats are those of Claude Code's "mcpOAuth" and of openai/codex,
// codex-rs/rmcp-client/src/oauth.rs (FallbackFile) at commit 6c66988.
func TestTokensInAnMCPOAuthStoreAreNotTheVendors(t *testing.T) {
	res := scanHome(t, tree{
		".claude/.credentials.json": `{"claudeAiOauth":{"accessToken":"` + shapeless() + `","expiresAt":1796083200000,"scopes":["user:profile"]},
"mcpOAuth":{"docs|0123456789abcdef":{"serverName":"docs","serverUrl":"https://mcp.example/mcp","clientId":"` + shapeless() + `",
"accessToken":"` + shapeless() + `","expiresAt":1796083200000,
"refreshToken":"` + githubPAT() + `","scope":"read"}}}`,
		".codex/.credentials.json": `{"docs|0123456789abcdef":{"server_name":"docs","server_url":"https://mcp.example/mcp",
"client_id":"` + shapeless() + `",
"access_token":"` + shapeless() + `","expires_at":1796083200000,
"refresh_token":"` + shapeless() + `","scopes":["read"]}}`,
	})
	assertFindings(t, res,
		"~/.claude/.credentials.json:1 claudeAiOauth.accessToken | generic-secret | claude-code ai-cli | oauth_token anthropic",
		"~/.claude/.credentials.json:3 mcpOAuth.docs|0123456789abcdef.accessToken | mcp-oauth-login | claude-code mcp | oauth_token unknown",
		"~/.claude/.credentials.json:4 mcpOAuth.docs|0123456789abcdef.refreshToken | github-pat-classic | claude-code mcp | oauth_token github",
		"~/.codex/.credentials.json:3 docs|0123456789abcdef.access_token | mcp-oauth-login | codex mcp | oauth_token unknown",
		"~/.codex/.credentials.json:4 docs|0123456789abcdef.refresh_token | mcp-oauth-login | codex mcp | oauth_token unknown")
	if f := res.Findings[1]; len(f.Scopes) != 0 {
		t.Errorf("an MCP token has the scopes %v of the Claude login", f.Scopes)
	}
}

func TestAnOddCodexCredentialsFileIsStillRead(t *testing.T) {
	assertFindings(t, scanHome(t, tree{".codex/.credentials.json": `[{"tokens":{"access_token":"` + shapeless() + `"}},7]`}),
		"~/.codex/.credentials.json:1 [0].tokens.access_token | mcp-oauth-login | codex mcp | oauth_token unknown")
}

func TestACredentialsFileOfAnotherToolIsNotAClaudeCodeLogin(t *testing.T) {
	res := scanHome(t, tree{".opencode/.credentials.json": `{"access_token": "` + shapeless() + `"}`})
	if f := one(t, res); f.Provider != "unknown" || f.Tool != "opencode" {
		t.Errorf("provider %s, tool %s; want unknown, opencode", f.Provider, f.Tool)
	}
}

func TestCodexLogin(t *testing.T) {
	res := scanHome(t, tree{".codex/auth.json": `{
"OPENAI_API_KEY":"sk-` + "proj-" + body(alnum, 50) + `",
"tokens":{"access_token":"` + jwt(`{"exp":1796083200,"iat":1796000000}`) + `",
"refresh_token":"` + shapeless() + `","account_id":"0f7a"},"last_refresh":"2026-11-01T00:00:00Z"}`})
	assertFindings(t, res,
		"~/.codex/auth.json:2 OPENAI_API_KEY | openai-api-key | codex ai-cli | api_key openai",
		"~/.codex/auth.json:3 tokens.access_token | codex-login | codex ai-cli | oauth_token openai",
		"~/.codex/auth.json:4 tokens.refresh_token | codex-login | codex ai-cli | oauth_token openai")
	if f := res.Findings[1]; f.Expires.Unix() != 1796083200 || f.Issued.Unix() != 1796000000 {
		t.Errorf("expires %s, issued %s", f.Expires, f.Issued)
	}
}

// An MCP server's key is not a key of the vendor whose file configures it.
func TestCodexMCPSecretsHaveTheProviderTheyShow(t *testing.T) {
	res := scanHome(t, tree{".codex/config.toml": `model = "o9"
api_key = "` + shapeless() + `" # comment
# old_api_key = "` + shapeless() + `"
[mcp_servers.one.env]
SERVICE_TOKEN = "` + shapeless() + `"
GITHUB_TOKEN = '` + githubPAT() + `'
NOTION_TOKEN = "${NOTION_TOKEN}"
[mcp_servers."two.dots"]
command = "npx"
env = { "SERVICE_KEY" = "x", SERVICE_TOKEN = "` + shapeless() + `", STRIPE_API_KEY = "` + shapeless() + `" }
http_headers = { Authorization = "Bearer ` + shapeless() + `" }
bearer_token_env_var = "SERVICE_TOKEN_NAME"
args = ["-y", "pkg", "--token", "` + githubPAT() + `"]
[[profiles]]
api_key = "` + shapeless() + `"
[[profiles]]
http.api_key = "` + shapeless() + `"
`})
	assertFindings(t, res,
		"~/.codex/config.toml:2 api_key | generic-secret | codex ai-cli | api_key unknown",
		"~/.codex/config.toml:5 mcp_servers.one.env.SERVICE_TOKEN | generic-secret | codex mcp | mcp_env unknown",
		"~/.codex/config.toml:6 mcp_servers.one.env.GITHUB_TOKEN | github-pat-classic | codex mcp | pat github",
		"~/.codex/config.toml:8 mcp_servers.two.dots | mcp-unpinned-endpoint | codex mcp | - unknown",
		"~/.codex/config.toml:10 mcp_servers.two.dots.env.SERVICE_TOKEN | generic-secret | codex mcp | mcp_env unknown",
		"~/.codex/config.toml:10 mcp_servers.two.dots.env.STRIPE_API_KEY | generic-secret | codex mcp | mcp_env stripe",
		"~/.codex/config.toml:11 mcp_servers.two.dots.http_headers.Authorization | generic-secret | codex mcp | mcp_env unknown",
		"~/.codex/config.toml:13 mcp_servers.two.dots.args | github-pat-classic | codex mcp | pat github",
		"~/.codex/config.toml:15 profiles[0].api_key | generic-secret | codex ai-cli | api_key unknown",
		"~/.codex/config.toml:17 profiles[1].http.api_key | generic-secret | codex ai-cli | api_key unknown")
}

func TestOpencode(t *testing.T) {
	assertFindings(t, scanHome(t, tree{
		".config/opencode/opencode.json": `{"provider":{"a":{"options":{"apiKey":"{env:A_KEY}"}},
"b":{"options":{"apiKey":"` + shapeless() + `"}}},
"mcp":{"m":{"type":"local","environment":{"SERVICE_TOKEN":"` + shapeless() + `"},"oauth":{"client_secret":"{file:~/.x}"}},
"n":{"type":"remote","oauth":{"clientId":"a","clientSecret":"` + shapeless() + `"}}}}`,
		".local/share/opencode/auth.json": `{"anthropic":{"type":"api","key":"` + anthropicKey() + `"}}`,
		".opencode/opencode.json":         `{"x":"` + githubPAT() + `"}`,
	}),
		"~/.config/opencode/opencode.json:2 provider.b.options.apiKey | generic-secret | opencode ai-cli | api_key unknown",
		"~/.config/opencode/opencode.json:3 mcp.m.environment.SERVICE_TOKEN | generic-secret | opencode mcp | mcp_env unknown",
		"~/.config/opencode/opencode.json:4 mcp.n.oauth.clientSecret | generic-secret | opencode mcp | mcp_env unknown",
		"~/.local/share/opencode/auth.json:1 anthropic.key | anthropic-api-key | opencode ai-cli | api_key anthropic",
		"~/.opencode/opencode.json:1 x | github-pat-classic | opencode ai-cli | pat github")
}

func TestContinue(t *testing.T) {
	assertFindings(t, scanHome(t, tree{
		".continue/config.yaml": `models:
  - name: a
    apiKey: ` + shapeless() + `
  - name: b
    apiKey: ${{ secrets.B }}
mcpServers:
  - name: s
    env:
      SERVICE_TOKEN: ` + shapeless() + `
`,
		".continue/config.json": `{"models":[{"apiKey":"` + anthropicKey() + `"}]}`,
		".continue/.env":        "MISTRAL_API_KEY=" + shapeless(),
	}),
		"~/.continue/.env:1 MISTRAL_API_KEY | generic-secret | continue ai-cli | api_key unknown",
		"~/.continue/config.json:1 models[0].apiKey | anthropic-api-key | continue ai-cli | api_key anthropic",
		"~/.continue/config.yaml:3 models[0].apiKey | generic-secret | continue ai-cli | api_key unknown",
		"~/.continue/config.yaml:9 mcpServers[0].env.SERVICE_TOKEN | generic-secret | continue mcp | mcp_env unknown")
}

func TestAider(t *testing.T) {
	assertFindings(t, scanHome(t, tree{
		".aider.conf.yml": `anthropic-api-key: ` + anthropicKey() + `
openai-api-key: ` + shapeless() + `
api-key:
  - gemini=` + shapeless() + `
  - other=x y z 1234
  - deepseek=${DEEPSEEK}
  - ` + shapeless() + `
`,
		".aider/oauth-keys.env":  `OPENROUTER_API_KEY="` + shapeless() + `"`,
		".aider.model.meta.json": `{"api_key":"` + shapeless() + `"}`,
		".aider.env":             "X_API_KEY=" + shapeless(),
	}),
		"~/.aider.conf.yml:1 anthropic-api-key | anthropic-api-key | aider ai-cli | api_key anthropic",
		"~/.aider.conf.yml:2 openai-api-key | generic-secret | aider ai-cli | api_key openai",
		"~/.aider.conf.yml:4 api-key[0] | generic-secret | aider ai-cli | api_key google",
		"~/.aider.conf.yml:5 api-key[1] | generic-secret | aider ai-cli | api_key unknown",
		"~/.aider.conf.yml:7 api-key[3] | generic-secret | aider ai-cli | api_key unknown",
		"~/.aider.env:1 X_API_KEY | generic-secret | aider ai-cli | api_key unknown",
		"~/.aider.model.meta.json:1 api_key | generic-secret | aider ai-cli | api_key unknown",
		"~/.aider/oauth-keys.env:1 OPENROUTER_API_KEY | generic-secret | aider ai-cli | api_key openrouter")
}

func TestGitHubCLIHosts(t *testing.T) {
	res := scanHome(t, tree{".config/gh/hosts.yml": `github.com:
    user: me
    oauth_token: gho_` + body(alnum, 36) + `
    users:
        me:
            oauth_token: ` + githubPAT() + `
ghe.corp.example:
    user: me
    git_protocol: https
old.corp.example:
    oauth_token: ` + body("0123456789abcdef", 40) + `
empty.corp.example:
    oauth_token: ""
`})
	assertFindings(t, res,
		"~/.config/gh/hosts.yml:3 github.com.oauth_token | github-oauth-token | gh ai-cli | oauth_token github",
		"~/.config/gh/hosts.yml:6 github.com.users.me.oauth_token | github-pat-classic | gh ai-cli | pat github",
		"~/.config/gh/hosts.yml:7 ghe.corp.example | keychain-login | gh ai-cli | oauth_token github",
		"~/.config/gh/hosts.yml:11 old.corp.example.oauth_token | generic-secret | gh ai-cli | oauth_token github",
		"~/.config/gh/hosts.yml:12 empty.corp.example | keychain-login | gh ai-cli | oauth_token github")
	if f := res.Findings[2]; f.Kind != finding.KindLogin || f.Fingerprint != "" {
		t.Errorf("kind %s, fingerprint %q", f.Kind, f.Fingerprint)
	}
}

func TestTheCredentialsOfOpencode(t *testing.T) {
	res := scanHome(t, tree{".local/share/opencode/auth.json": `{"deepseek":{"type":"api","key":"` + body("abcdefghijklmnopqrstuvwxyz0123456789", 12) + `"},
"openai":{"type":"oauth","refresh":"` + body(alnum, 40) + `","access":"` + jwt(`{"exp":1796083200}`) + `","expires":1},
"github-copilot":{"type":"oauth","refresh":"gho_` + body(alnum, 36) + `","access":"","expires":0},
"https://corp.example":{"type":"wellknown","key":"CORP_GATEWAY_VARIABLE","token":"` + shapeless() + `"},
"odd":["` + githubPAT() + `"],"new":{"type":"later","key":"` + shapeless() + `"},"old":{"key":"` + shapeless() + `"}}`})
	const path, tool = "~/.local/share/opencode/auth.json:", " | opencode ai-cli | "
	assertFindings(t, res,
		path+"1 deepseek.key | opencode-credential"+tool+"api_key unknown",
		path+"2 openai.access | opencode-credential"+tool+"oauth_token openai",
		path+"2 openai.refresh | opencode-credential"+tool+"oauth_token openai",
		path+"3 github-copilot.refresh | github-oauth-token"+tool+"oauth_token github",
		path+"4 https://corp.example.token | opencode-credential"+tool+"api_key unknown",
		path+"5 new.key | opencode-credential"+tool+"api_key unknown",
		path+"5 odd[0] | github-pat-classic"+tool+"pat github",
		path+"5 old.key | opencode-credential"+tool+"api_key unknown")
	for _, f := range res.Findings[:3] {
		if f.Base != 3 || f.Title != "Credential stored by opencode" || f.Why != "provider credential in opencode's store" {
			t.Errorf("%s: base %d, title %s, why %s", f.Key, f.Base, f.Title, f.Why)
		}
	}
	if res.Findings[1].Expires.IsZero() {
		t.Error("the expiry of a JWT is lost")
	}
}

func TestACodexLoginIsNotACredentialOfUnknownType(t *testing.T) {
	res := scanHome(t, tree{".codex/auth.json": `{"OPENAI_API_KEY":"` + body(alnum, 12) + `","tokens":{"id_token":"` + jwt(`{"iat":1}`) + `",
"access_token":"` + shapeless() + `","refresh_token":"` + shapeless() + `"},"agent":{"access_token":"` + shapeless() + `"}}`})
	const path = "~/.codex/auth.json:"
	assertFindings(t, res,
		path+"1 OPENAI_API_KEY | generic-secret | codex ai-cli | api_key openai",
		path+"1 tokens.id_token | codex-login | codex ai-cli | oauth_token openai",
		path+"2 agent.access_token | generic-secret | codex ai-cli | api_key unknown",
		path+"2 tokens.access_token | codex-login | codex ai-cli | oauth_token openai",
		path+"2 tokens.refresh_token | codex-login | codex ai-cli | oauth_token openai")
	if f := res.Findings[1]; f.Base != 3 || f.Title != "Codex login (ChatGPT account)" || f.Why != "login token of a ChatGPT account" {
		t.Errorf("base %d, title %s, why %s", f.Base, f.Title, f.Why)
	}
	assertFindings(t, scanHome(t, tree{".codex/auth.json": `{"OPENAI_API_KEY":null,"tokens":null}`}))
}

func TestAConfigFileDoesNotNameTheProviderOfEverySecretInIt(t *testing.T) {
	for name, tc := range map[string]struct {
		files    tree
		provider string
	}{
		"Claude Code settings":          {tree{".claude/settings.json": `{"env":{"DB_PASSWORD":"` + shapeless() + `"}}`}, "unknown"},
		"Claude Code settings, named":   {tree{".claude/settings.json": `{"env":{"ANTHROPIC_AUTH_TOKEN":"` + shapeless() + `"}}`}, "anthropic"},
		"Claude Code state":             {tree{".claude.json": `{"env":{"DB_PASSWORD":"` + shapeless() + `"}}`}, "unknown"},
		"Codex, another vendor":         {tree{".codex/config.toml": "[model_providers.azure]\nhttp_headers = { \"api-key\" = \"" + shapeless() + "\" }"}, "unknown"},
		"PyPI, another index":           {tree{".pypirc": "[corp]\nrepository = https://pypi.corp.example/\npassword = " + shapeless()}, "unknown"},
		"PyPI, the test index":          {tree{".pypirc": "[testpypi]\npassword = " + shapeless()}, "unknown"},
		"npm":                           {tree{".npmrc": "//registry.npmjs.org/:_authToken=" + shapeless()}, "npm"},
		"npm, a path that has the word": {tree{".npmrc": "//artifactory.corp.example/api/npm/:_authToken=" + shapeless()}, "unknown"},
		"npm, a similar host":           {tree{".npmrc": "//registry.npmjs.org.example/:_authToken=" + shapeless()}, "unknown"},
		"npm, login of any registry":    {tree{".npmrc": "_auth=" + body(base64Al, 24)}, "unknown"},
	} {
		if f := one(t, scanHome(t, tc.files)); f.Provider != tc.provider || f.Rule != "generic-secret" {
			t.Errorf("%s: %s, want provider %s", name, describe(f), tc.provider)
		}
	}
	for _, path := range []string{workflowPath, ".gitlab-ci.yml"} {
		key := "on: push\nenv:\n  K: |\n    " + strings.ReplaceAll(pemKey("\n"), "\n", "\n    ")
		if f := one(t, scanRepo(t, tree{path: key})); f.Provider != "unknown" || f.Rule != "private-key" {
			t.Errorf("%s: %s", path, describe(f))
		}
	}
}

// "_auth" says that the value is a login, whatever words it is made of.
func TestAnNpmLoginIsFoundWhateverItLooksLike(t *testing.T) {
	assertFindings(t, scanHome(t, tree{".npmrc": "//h/:_auth=login:password\n_auth=${NPM_AUTH}\nauth-type=legacy"}),
		"~/.npmrc:1 //h/:_auth | generic-secret | npm local | api_key unknown")
}

func TestLoginsThatAToolStoredForAnMCPServer(t *testing.T) {
	res := scanHome(t, tree{".claude/.credentials.json": `{"mcpOAuth":{"a|1":{"accessToken":"` + jwt(`{"exp":1796083200}`) + `",
"clientSecret":"` + shapeless() + `","id_token":"` + shapeless() + `","note_token":"` + shapeless() + `"}},
"mcpOAuthClientConfig":{"a|1":{"clientSecret":"` + shapeless() + `"}}}`,
		".cursor/mcp.json": `{"mcpServers":{"s":{"headers":{"Authorization":"Bearer ` + jwt(`{"exp":1796083200}`) + `"}}}}`})
	const path = "~/.claude/.credentials.json:"
	assertFindings(t, res,
		path+"1 mcpOAuth.a|1.accessToken | mcp-oauth-login | claude-code mcp | oauth_token unknown",
		path+"2 mcpOAuth.a|1.clientSecret | mcp-oauth-login | claude-code mcp | oauth_token unknown",
		path+"2 mcpOAuth.a|1.id_token | mcp-oauth-login | claude-code mcp | oauth_token unknown",
		path+"2 mcpOAuth.a|1.note_token | generic-secret | claude-code mcp | oauth_token unknown",
		path+"3 mcpOAuthClientConfig.a|1.clientSecret | mcp-oauth-login | claude-code mcp | oauth_token unknown",
		"~/.cursor/mcp.json:1 mcpServers.s.headers.Authorization | jwt | cursor mcp | oauth_token unknown")
	if f := res.Findings[0]; f.Base != 3 || f.Title != "MCP server login (OAuth)" || f.Why != "login that a tool stored for an MCP server" || f.Expires.IsZero() {
		t.Errorf("base %d, title %s, why %s, expires %s", f.Base, f.Title, f.Why, f.Expires)
	}
}

func TestAiderKeysAndVariables(t *testing.T) {
	password := body(alnum, 12)
	res := scanHome(t, tree{".aider.conf.yml": `api-key: ["` + password + `=npm_` + body(alnum, 36) + `","openai=` + shapeless() + `"]
set-env:
  - AZURE_API_KEY=` + body(alnum, 12) + `
  - EDITOR=vim-without-plugins
  - ` + password + `=` + githubPAT() + `
  - X=${X_API_KEY}
`})
	assertFindings(t, res,
		"~/.aider.conf.yml:1 api-key[0] | npm-token | aider ai-cli | pat npm",
		"~/.aider.conf.yml:1 api-key[openai] | generic-secret | aider ai-cli | api_key openai",
		"~/.aider.conf.yml:3 set-env[AZURE_API_KEY] | generic-secret | aider ai-cli | api_key unknown",
		"~/.aider.conf.yml:5 set-env[2] | github-pat-classic | aider ai-cli | pat github")
}

func TestNamesOfVariablesInTheCodexConfigurationAreNotSecrets(t *testing.T) {
	config := func(value string) string {
		return `[model_providers.a]
env_key = "` + value + `"
env_http_headers = { "X-Api-Key" = "` + value + `" }
[mcp_servers.s]
env_vars = ["` + value + `"]
bearer_token_env_var = "` + value + `"
[mcp_servers.s.env_http_headers]
Authorization = "` + value + `"
`
	}
	assertFindings(t, scanHome(t, tree{".codex/config.toml": config("MY_TOKEN_VARIABLE")}))
	if res := scanHome(t, tree{".codex/config.toml": config(githubPAT())}); len(res.Findings) != 5 {
		t.Errorf("%d tokens found, want 5", len(res.Findings))
	}
}

func TestTheServersOfEachToolMustBePinned(t *testing.T) {
	secret := func() string { return shapeless() }
	for name, tc := range map[string]struct {
		path, config string
		want         string // line and key of the server; "" when nothing is wrong
	}{
		"opencode":                    {".config/opencode/opencode.json", `{"mcp":{"x":{"type":"local","command":["npx","-y","pkg"],"environment":{"API_TOKEN":"` + secret() + `"}}}}`, "1 mcp.x"},
		"opencode, pinned":            {".config/opencode/opencode.json", `{"mcp":{"x":{"type":"local","command":["npx","-y","pkg@1.2.3"],"environment":{"API_TOKEN":"` + secret() + `"}}}}`, ""},
		"opencode, argument":          {".config/opencode/opencode.json", `{"mcp":{"x":{"command":["npx","pkg","--api-key","` + secret() + `"]}}}`, "1 mcp.x"},
		"opencode, remote":            {".config/opencode/opencode.json", `{"mcp":{"x":{"type":"remote","url":"http://mcp.example.com","headers":{"Authorization":"Bearer ` + secret() + `"}}}}`, "1 mcp.x"},
		"opencode, no credential":     {".config/opencode/opencode.json", `{"mcp":{"x":{"command":["npx","pkg"]}}}`, ""},
		"codex":                       {".codex/config.toml", "[mcp_servers.x]\ncommand = \"npx\"\nargs = [\"-y\", \"pkg\"]\n[mcp_servers.x.env]\nA_TOKEN = \"" + secret() + "\"\n", "1 mcp_servers.x"},
		"codex, pinned":               {".codex/config.toml", "[mcp_servers.x]\ncommand = \"npx\"\nargs = [\"-y\", \"pkg@1.2.3\"]\n[mcp_servers.x.env]\nA_TOKEN = \"" + secret() + "\"\n", ""},
		"codex, list over lines":      {".codex/config.toml", "[mcp_servers.x.env]\nA_TOKEN = \"" + secret() + "\"\n[mcp_servers.x]\nargs = [ # ] x\n  '--from', # git\n  \"pkg==1.2.3\",\n  \"]\", 'pkg'\n]\ncommand = 'uvx'\n", ""},
		"codex, unpinned over lines":  {".codex/config.toml", "[mcp_servers.x.env]\nA_TOKEN = \"" + secret() + "\"\n[mcp_servers.x]\nargs = [\n  '--from',\n  \"pkg>=1.2.3\",\n  'pkg'\n]\ncommand = 'uvx'\n", "1 mcp_servers.x"},
		"codex, inline table":         {".codex/config.toml", "[mcp_servers]\nx = { command = \"npx\", args = [\"pkg\"], env = { A_TOKEN = \"" + secret() + "\" } }\n", "2 mcp_servers.x"},
		"codex, dotted keys":          {".codex/config.toml", "mcp_servers.x.command = \"npx\"\nmcp_servers.x.args = [\"pkg\"]\nmcp_servers.x.env.A_TOKEN = \"" + secret() + "\"\n", "1 mcp_servers.x"},
		"codex, cleartext":            {".codex/config.toml", "[mcp_servers.x]\nurl = \"http://mcp.example.com\"\nhttp_headers = { Authorization = \"Bearer " + secret() + "\" }\n", "1 mcp_servers.x"},
		"codex, token in the list":    {".codex/config.toml", "[mcp_servers.x]\ncommand = \"npx\"\nargs = [\"pkg\", \"--token\", \"" + githubPAT() + "\"]\n", "1 mcp_servers.x"},
		"codex, strings after it":     {".codex/config.toml", "[mcp_servers.x]\ncommand = \"npx\"\nargs = [\"-y\"]\ncwd = \"work\"\nenv = { A_TOKEN = \"" + secret() + "\" }\n", ""},
		"codex, variable, no setting": {".codex/config.toml", "[mcp_servers.x]\ncommand = \"node\"\nargs = [\"pkg\"]\n[mcp_servers.x.env]\ncommand = \"npx\"\nA_TOKEN = \"" + secret() + "\"\n", ""},
		"codex, another server's":     {".codex/config.toml", "[mcp_servers.x]\ncommand = \"npx\"\nargs = [\"pkg\"]\n[mcp_servers.y]\ncommand = \"y\"\nenv = { A_TOKEN = \"" + secret() + "\" }\n", ""},
	} {
		got := ""
		credentials := 0
		for _, f := range scanHome(t, tree{tc.path: tc.config}).Findings {
			if f.Kind == finding.KindPosture {
				got += fmt.Sprintf("%d %s", f.Line, f.Key)
			} else {
				credentials++
			}
		}
		if got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
		if want := 1; name != "opencode, no credential" && credentials != want {
			t.Errorf("%s: %d credentials, want %d", name, credentials, want)
		}
	}
}
