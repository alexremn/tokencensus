// SPDX-License-Identifier: Apache-2.0

package discover

import "github.com/alexremn/tokencensus/internal/finding"

const (
	toolClaudeCode = "claude-code"
	toolCodex      = "codex"
	toolCursor     = "cursor"
	toolOpencode   = "opencode"
	toolVSCode     = "vscode"
)

const providerOpenAI = "openai"

// registry lists every scanner in the order in which they run. A file is read
// by the first scanner that reaches it.
var registry = []struct {
	tool    string
	group   finding.Group
	scope   finding.Scope // "" for both
	needsCI bool
	run     func(*source)
}{
	{tool: toolClaudeCode, group: finding.GroupAICLI, scope: finding.ScopeHome, run: scanClaudeCode},
	{tool: toolCodex, group: finding.GroupAICLI, scope: finding.ScopeHome, run: scanCodex},
	{tool: toolCursor, group: finding.GroupAICLI, scope: finding.ScopeHome, run: scanCursor},
	{tool: toolOpencode, group: finding.GroupAICLI, scope: finding.ScopeHome, run: scanOpencode},
	{tool: "aider", group: finding.GroupAICLI, scope: finding.ScopeHome, run: scanAider},
	{tool: "continue", group: finding.GroupAICLI, scope: finding.ScopeHome, run: scanContinue},
	{tool: "windsurf", group: finding.GroupAICLI, scope: finding.ScopeHome, run: scanWindsurf},
	{tool: "gh", group: finding.GroupAICLI, scope: finding.ScopeHome, run: scanGitHubCLI},

	{tool: toolClaudeCode, group: finding.GroupAICLI, scope: finding.ScopeRepo, run: scanProject(".claude")},
	{tool: toolCodex, group: finding.GroupAICLI, scope: finding.ScopeRepo, run: scanProject(".codex")},
	{tool: "gemini", group: finding.GroupAICLI, scope: finding.ScopeRepo, run: scanProject(".gemini")},

	{tool: "claude-desktop", group: finding.GroupMCP, scope: finding.ScopeHome, run: scanClaudeDesktop},
	{tool: "project-mcp", group: finding.GroupMCP, scope: finding.ScopeRepo, run: scanProjectMCP},
	{tool: toolCursor, group: finding.GroupMCP, scope: finding.ScopeRepo, run: scanProject(".cursor")},
	{tool: toolVSCode, group: finding.GroupMCP, scope: finding.ScopeRepo, run: scanProject(".vscode")},

	{tool: "dotenv", group: finding.GroupLocal, run: scanDotenv},
	{tool: "aws-cli", group: finding.GroupLocal, scope: finding.ScopeHome, run: scanAWS},
	{tool: "kubectl", group: finding.GroupLocal, scope: finding.ScopeHome, run: scanKubeconfig},
	{tool: "npm", group: finding.GroupLocal, run: scanNpmrc},
	{tool: "pypi", group: finding.GroupLocal, scope: finding.ScopeHome, run: scanPypirc},
	{tool: "netrc", group: finding.GroupLocal, scope: finding.ScopeHome, run: scanNetrc},

	{tool: "github-actions", group: finding.GroupCI, scope: finding.ScopeRepo, needsCI: true, run: scanWorkflows},
	{tool: "gitlab-ci", group: finding.GroupCI, scope: finding.ScopeRepo, needsCI: true, run: scanGitLabCI},
	{tool: "actions-runner", group: finding.GroupCI, needsCI: true, run: scanActionsRunner},
	{tool: "gitlab-runner", group: finding.GroupCI, needsCI: true, run: scanGitLabRunner},
}
