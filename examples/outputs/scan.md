# tokencensus scan

| Severity | Count |
| --- | --- |
| CRITICAL | 6 |
| HIGH | 4 |
| MEDIUM | 6 |
| LOW | 1 |

1 path was not inspected.

<!-- tokencensus:details -->

| Severity | Kind | Class | Provider | Prefix | Location | Key | Age | Mode | Why |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| CRITICAL | credential | api_key | stripe | `sk_live_…` | `repo/.env:3` | `STRIPE_SECRET_KEY` | 10d | 0644 | live payment key (base 4); file is tracked by git (committed or staged) (+2) |
| CRITICAL | posture | - | github | - | `repo/.github/workflows/preview.yml:5` | `jobs.build` | 10d | 0644 | pull_request_target job checks out and can run the pull request's code with the base repository's token and secrets (base 5) |
| CRITICAL | credential | cloud_key | aws | `AKIA…` | `~/.aws/credentials:2` | `[default].aws_access_key_id` | 412d | 0644 | identifier of a long-term key; the secret is the paired secret access key (base 2); file mode 0644 is group/world-readable (+1); not modified for 412 days (>= 180) and no known expiry (+2) |
| CRITICAL | credential | cloud_key | aws | - | `~/.aws/credentials:3` | `[default].aws_secret_access_key` | 412d | 0644 | static cloud key (base 4); file mode 0644 is group/world-readable (+1); not modified for 412 days (>= 180) and no known expiry (+2) |
| CRITICAL | credential | pat | github | `github_pat_…` | `~/.cursor/mcp.json:7` | `mcpServers.github.env.GITHUB_PERSONAL_ACCESS_TOKEN` | 100d | 0644 | fine-grained PAT: limited to chosen repositories and permissions (base 2); file mode 0644 is group/world-readable (+1); not modified for 100 days (>= 90) and no known expiry (+1); same credential found in 2 files (+1) |
| CRITICAL | credential | kube_static | kubernetes | - | `~/.kube/config:6` | `users[deploy-bot].token` | 200d | 0600 | static cluster credential, not an exec plugin (base 4); not modified for 200 days (>= 180) and no known expiry (+2) |
| HIGH | credential | api_key | unknown | - | `repo/.env:2` | `DATABASE_URL` | 10d | 0644 | password or token embedded in a URL (base 2); file is tracked by git (committed or staged) (+2) |
| HIGH | posture | - | github | - | `repo/.github/workflows/preview.yml:6` | `jobs.build.runs-on` | 10d | 0644 | pull requests from forks run on this runner with the base repository's secrets (base 4) |
| HIGH | credential | api_key | openai | `sk-proj-…` | `~/.codex/auth.json:2` | `OPENAI_API_KEY` | 120d | 0600 | static API key (base 3); not modified for 120 days (>= 90) and no known expiry (+1) |
| HIGH | credential | pat | github | `github_pat_…` | `~/Library/Application Support/Claude/claude_desktop_config.json:7` | `mcpServers.github.env.GITHUB_PERSONAL_ACCESS_TOKEN` | 100d | 0600 | fine-grained PAT: limited to chosen repositories and permissions (base 2); not modified for 100 days (>= 90) and no known expiry (+1); same credential found in 2 files (+1) |
| MEDIUM | posture | - | github | - | `repo/.github/workflows/preview.yml:3` | `permissions` | 10d | 0644 | GITHUB_TOKEN has write access to every scope, also for pull requests from forks (base 3) |
| MEDIUM | credential | api_key | anthropic | `sk-ant-api03-…` | `repo/services/api/.env:1` | `ANTHROPIC_API_KEY` | 10d | 0600 | static API key (base 3) |
| MEDIUM | credential | oauth_token | anthropic | `sk-ant-oat01-…` | `~/.claude/.credentials.json:3` | `claudeAiOauth.accessToken` | 2d | 0600 | OAuth access token of a Claude account (base 3); expires within 24h (-1) |
| MEDIUM | credential | oauth_token | anthropic | `sk-ant-ort01-…` | `~/.claude/.credentials.json:4` | `claudeAiOauth.refreshToken` | 2d | 0600 | refresh token: mints new access tokens (base 3) |
| MEDIUM | posture | - | unknown | - | `~/.cursor/mcp.json:3` | `mcpServers.github` | 100d | 0644 | launches an unpinned package or image and hands it a hardcoded credential (base 3) |
| MEDIUM | credential | api_key | unknown | - | `~/.local/share/opencode/auth.json:4` | `deepseek.key` | 30d | 0600 | provider credential in opencode's store (base 3) |
| LOW | login | oauth_token | github | - | `~/.config/gh/hosts.yml:1` | `github.com` | - | - | the token is in the OS keychain and was not inspected (base 1) |

## Not inspected

- symlink: `repo/ops/.env`
