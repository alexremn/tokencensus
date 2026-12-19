# tokencensus triage

Incident: ai-cli · window: 72h (since 2026-11-28T00:00:00Z)

- [ ] **CRITICAL** GitHub fine-grained personal access token — Delete the token at GitHub Settings > Developer settings > Personal access tokens; review the security log; issue a fine-grained replacement.
  - at `~/.cursor/mcp.json:7` key `mcpServers.github.env.GITHUB_PERSONAL_ACCESS_TOKEN`
  - at `~/Library/Application Support/Claude/claude_desktop_config.json:7` key `mcpServers.github.env.GITHUB_PERSONAL_ACCESS_TOKEN`
  - unchanged since the incident began: assume exposed
- [ ] **HIGH** OpenAI API key — Revoke the key in the OpenAI dashboard (API keys or Admin keys), create a new one, update this file.
  - at `~/.codex/auth.json:2` key `OPENAI_API_KEY`
  - unchanged since the incident began: assume exposed
- [ ] **MEDIUM** Credential stored by opencode — Revoke the key or login at the provider this entry names, then run `opencode auth logout` and `opencode auth login`.
  - at `~/.local/share/opencode/auth.json:4` key `deepseek.key`
  - unchanged since the incident began: assume exposed
- [ ] **MEDIUM** Claude OAuth access token — The login that Claude Code stored (`.credentials.json`): run `claude auth logout` (or `/logout` at the Claude Code prompt), then log in again. A token from `claude setup-token` kept in a settings file: create a new one, replace it and delete this one; no command is documented that revokes the old token.
  - at `~/.claude/.credentials.json:3` key `claudeAiOauth.accessToken`
  - changed since the incident began: confirm it was rotated, not just refreshed
- [ ] **MEDIUM** Claude OAuth refresh token — The login that Claude Code stored (`.credentials.json`): run `claude auth logout` (or `/logout` at the Claude Code prompt), then log in again. A token from `claude setup-token` kept in a settings file: create a new one, replace it and delete this one; no command is documented that revokes the old token.
  - at `~/.claude/.credentials.json:4` key `claudeAiOauth.refreshToken`
  - changed since the incident began: confirm it was rotated, not just refreshed
- [ ] **MEDIUM** MCP server with a hardcoded credential is not pinned — Pin the package or image to an exact version or digest, or use https; then rotate the credential it received.
  - at `~/.cursor/mcp.json:3` key `mcpServers.github`
- [ ] **LOW** Login held in the OS keychain — The token is in the OS keyring and was not inspected. If this machine was exposed, revoke the token on its host: a `gh` login under Settings > Applications > Authorized OAuth Apps > GitHub CLI, a pasted personal access token under Settings > Developer settings > Personal access tokens. Then run `gh auth login`.
  - at `~/.config/gh/hosts.yml:1` key `github.com`
  - not inspected: treat as exposed

## Not inspected

- symlink: `repo/ops/.env`
