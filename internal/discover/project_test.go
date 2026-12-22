// SPDX-License-Identifier: Apache-2.0

package discover_test

import (
	"path/filepath"
	"testing"

	"github.com/alexremn/tokencensus/internal/finding"
)

func TestTheProjectFilesOfAITools(t *testing.T) {
	server := func(wrapper string) string {
		return `{"` + wrapper + `":{"s":{"command":"npx","args":["-y","pkg"],"env":{"SERVICE_TOKEN":"` + shapeless() + `"}}}}`
	}
	env := func() string {
		return `{"env":{"ANTHROPIC_AUTH_TOKEN":"` + shapeless() + `"},"apiKeyHelper":"/opt/bin/key"}`
	}
	res := scanRepo(t, tree{
		".claude/settings.json":             env(),
		"a/.claude/settings.local.json":     env(),
		".claude/other.json":                env(),
		"settings.json":                     env(),
		".vscode/mcp.json":                  server("servers"),
		".vscode/settings.json":             env(),
		"a/.gemini/settings.json":           server("mcpServers"),
		"a/.codex/config.toml":              "[mcp_servers.s.env]\nSERVICE_TOKEN = \"" + shapeless() + "\"\n",
		"node_modules/x/.vscode/mcp.json":   server("servers"),
		"a/.vscode/deeper/.vscode/mcp.json": `{"inputs":[{"type":"promptString","id":"k","password":true}],"servers":{"s":{"env":{"API_KEY":"${input:api-key}"}}}}`,
	})
	const key = ":1 mcpServers.s.env.SERVICE_TOKEN | generic-secret | "
	assertFindings(t, res,
		".claude/settings.json:1 env.ANTHROPIC_AUTH_TOKEN | generic-secret | claude-code ai-cli | api_key anthropic",
		".vscode/mcp.json:1 servers.s | mcp-unpinned-endpoint | vscode mcp | - unknown",
		".vscode/mcp.json:1 servers.s.env.SERVICE_TOKEN | generic-secret | vscode mcp | mcp_env unknown",
		"a/.claude/settings.local.json:1 env.ANTHROPIC_AUTH_TOKEN | generic-secret | claude-code ai-cli | api_key anthropic",
		"a/.codex/config.toml:2 mcp_servers.s.env.SERVICE_TOKEN | generic-secret | codex mcp | mcp_env unknown",
		"a/.gemini/settings.json:1 mcpServers.s | mcp-unpinned-endpoint | gemini mcp | - unknown",
		"a/.gemini/settings.json"+key+"gemini mcp | mcp_env unknown")
	assertSkipped(t, res)
}

func TestTheProjectDirectoryOfAToolCanBeALink(t *testing.T) {
	for dir, want := range map[string]string{
		".vscode": "mcp.json:1 servers.s.env.A_TOKEN | generic-secret | vscode mcp | mcp_env unknown",
		".claude": "settings.local.json:1 A_TOKEN | generic-secret | claude-code ai-cli | api_key unknown",
	} {
		root := t.TempDir()
		write(t, root, tree{
			"shared/mcp.json":            `{"servers":{"s":{"env":{"A_TOKEN":"` + shapeless() + `"}}}}`,
			"shared/settings.local.json": `{"A_TOKEN":"` + shapeless() + `"}`, "a/x": "",
		})
		link(t, root, map[string]string{"a/" + dir: "../shared"})
		res := scan(t, repoOptions(root))
		assertFindings(t, res, "a/"+dir+"/"+want)
		assertSkipped(t, res)
	}
	root := t.TempDir()
	link(t, root, map[string]string{".claude": "/nowhere/else"})
	assertSkipped(t, scan(t, repoOptions(root)),
		linked(".claude/settings.json"), linked(".claude/settings.local.json"))
}

func TestARepositoryThatIsAToolsDirectoryIsRead(t *testing.T) {
	root := filepath.Join(t.TempDir(), ".claude")
	write(t, root, tree{"settings.json": `{"env":{"API_KEY":"` + shapeless() + `"}}`})
	assertFindings(t, scan(t, repoOptions(root)), "settings.json:1 env.API_KEY | generic-secret | claude-code ai-cli | api_key unknown")
}

func TestAnEnvrcIsReadInHomeAndEveryRepoDirectory(t *testing.T) {
	envrc := func() string {
		return "source_up\nuse flake\nexport DB_PASSWORD=" + shapeless() + "\nexport API_TOKEN=$(</run/token)\nif has nix; then\n  export GITHUB_TOKEN=" + githubPAT() + "\nfi\n"
	}
	assertFindings(t, scanHome(t, tree{".envrc": envrc()}),
		"~/.envrc:3 DB_PASSWORD | generic-secret | dotenv local | api_key unknown",
		"~/.envrc:6 GITHUB_TOKEN | github-pat-classic | dotenv local | pat github")
	assertFindings(t, scanRepo(t, tree{"a/.envrc": envrc()}),
		"a/.envrc:3 DB_PASSWORD | generic-secret | dotenv local | api_key unknown",
		"a/.envrc:6 GITHUB_TOKEN | github-pat-classic | dotenv local | pat github")
}

// A shell runs an .envrc. What it puts together there is not a value that somebody wrote down.
func TestWhatAnEnvrcPutsTogetherIsNoSecret(t *testing.T) {
	assertFindings(t, scanRepo(t, tree{".envrc": `
export A_TOKEN=$(./bin/get-token)
export B_TOKEN="$(get-secret "db" | tr -d x)"
export C_TOKEN=${RAW_TOKEN#prefix_}
export D_TOKEN=${!NAME}-and-more
export E_TOKEN=$TOKEN_HEAD$TOKEN_TAIL
export F_TOKEN=` + "`get-token`" + `
export G_TOKEN=$(<~/.token)
export H_TOKEN=$($HOME/bin/x)
export I_URL="postgres://app:$DB_PASSWORD@db/app"
export J_URL="postgres://app:$(<.secrets-db)@db.example.org/app"
export K_URL="postgres://app:$(get-secret "db" | tr -d x)@db.example.org/app"
export L_URL="postgres://app:${DB_PASSWORD#prefix_}@db.example.org/app"
export M_URL="postgres://app:$DB_HEAD$DB_TAIL@db.example.org/app"
export N_URL="https://api.example.org/?token=$(<token.txt)"
`}))
	written := scanRepo(t, tree{".envrc": "export A_TOKEN='" + shapeless() + "$x'\nexport B_TOKEN=" + shapeless() +
		"\nexport C_URL=\"postgres://app:" + shapeless() + "@db.example.com/$NAME\"\nexport D_TOKEN=\"${PREFIX}" + githubPAT() +
		"\"\nexport E_PASSWORD=\"" + shapeless() + "\\$Qz7\"\nexport F_PASSWORD=" + shapeless() + "\\`Qz7\n"})
	assertFindings(t, written,
		".envrc:1 A_TOKEN | generic-secret | dotenv local | api_key unknown",
		".envrc:2 B_TOKEN | generic-secret | dotenv local | api_key unknown",
		".envrc:3 C_URL | url-credential | dotenv local | api_key unknown",
		".envrc:4 D_TOKEN | github-pat-classic | dotenv local | pat github",
		".envrc:5 E_PASSWORD | generic-secret | dotenv local | api_key unknown",
		".envrc:6 F_PASSWORD | generic-secret | dotenv local | api_key unknown")
	// No shell reads an .env: there a "$" can be a part of a password.
	assertFindings(t, scanRepo(t, tree{".env": "A_PASSWORD=" + shapeless() + "$Ab\nB_PASSWORD=`" + shapeless() + "`\n"}),
		".env:1 A_PASSWORD | generic-secret | dotenv local | api_key unknown",
		".env:2 B_PASSWORD | generic-secret | dotenv local | api_key unknown")
}

func TestLoginsAreReadWhereEachSystemKeepsThem(t *testing.T) {
	hosts := func() string {
		return "github.com:\n  oauth_token: gho_" + body(alnum, 36) + "\nghe.example.com:\n  user: me\n"
	}
	login := func() string {
		return `{"accessToken":"` + jwt(`{"exp":1796083200}`) + `","refreshToken":"` + shapeless() + `"}`
	}
	res := scanHome(t, tree{
		"AppData/Roaming/GitHub CLI/hosts.yml": hosts(),
		".config/cursor/auth.json":             login(),
		"AppData/Roaming/Cursor/auth.json":     login(),
		".config/cursor/prompt_history.json":   login(), // what a user typed is not read
	})
	const cursor = "cursor ai-cli | oauth_token unknown"
	assertFindings(t, res,
		"~/.config/cursor/auth.json:1 accessToken | jwt | cursor ai-cli | oauth_token unknown",
		"~/.config/cursor/auth.json:1 refreshToken | generic-secret | "+cursor,
		"~/AppData/Roaming/Cursor/auth.json:1 accessToken | jwt | "+cursor,
		"~/AppData/Roaming/Cursor/auth.json:1 refreshToken | generic-secret | "+cursor,
		"~/AppData/Roaming/GitHub CLI/hosts.yml:2 github.com.oauth_token | github-oauth-token | gh ai-cli | oauth_token github",
		"~/AppData/Roaming/GitHub CLI/hosts.yml:3 ghe.example.com | keychain-login | gh ai-cli | oauth_token github")
	if f := res.Findings[len(res.Findings)-1]; f.Kind != finding.KindLogin {
		t.Errorf("kind %s", f.Kind)
	}
}

// VS Code and Gemini CLI accept comments and trailing commas in their files.
func TestAProjectFileWithCommentsIsRead(t *testing.T) {
	for file, wrapper := range map[string]string{".vscode/mcp.json": "servers", ".gemini/settings.json": "mcpServers"} {
		res := scanRepo(t, tree{file: `// the servers of this project, "quoted"
{ /* two
lines */ "` + wrapper + `": {
    "s": { // see https://example.com/docs
      "url": "https://mcp.example.com/a//b/*c*/",
      "headers": {"X-Note": "a \" // b, ]", "X-Token": "` + shapeless() + `",},
    }, // was ` + githubPAT() + `
  },
}
`})
		tool := map[string]string{".vscode/mcp.json": "vscode", ".gemini/settings.json": "gemini"}[file]
		assertFindings(t, res,
			file+":6 "+wrapper+".s.headers.X-Token | generic-secret | "+tool+" mcp | mcp_env unknown",
			file+":7 (other text) | github-pat-classic | "+tool+" "+map[string]string{"vscode": "mcp", "gemini": "ai-cli"}[tool]+" | pat github")
		assertSkipped(t, res)
		broken := scanRepo(t, tree{file: `{"` + wrapper + `": {"s": /* no end `})
		assertSkipped(t, broken, finding.Skip{Path: file, Reason: finding.SkipParse})
	}
}
