# Examples

A made-up home directory and repository, and what tokencensus prints for them.

- [`fixture/`](fixture) holds templates. A token is written as a placeholder such as
  `__TC_DUMMY_GITHUB_PAT__`, so that no file here looks like it holds a secret.
- [`manifest.tsv`](manifest.tsv) lists the mode, the age in days and the git state of each file.
- [`materialize.sh`](materialize.sh) turns both into real files, with generated tokens that are
  valid nowhere.
- [`outputs/`](outputs) holds the result of every command and format.
- [`workflow.yml`](workflow.yml) shows how to use the GitHub Action.

## Try it

From the root of the repository, after `make build`. The script needs git:

```bash
bash examples/materialize.sh /tmp/tokencensus-demo "$(date +%s)"
export PATH="$PWD/bin:$PATH"
cd /tmp/tokencensus-demo

tokencensus scan --home home --repo repo --ci
tokencensus triage --home home --repo repo --incident ai-cli --since 72h
tokencensus check --home home --repo repo --ci
```

The script refuses to write over an earlier demo: remove `/tmp/tokencensus-demo` first.

## What to look at

| File | Shows |
| --- | --- |
| `home/.aws/credentials` | a static key that is 412 days old and readable by everyone |
| `home/.claude/.credentials.json` | an access token that expires in three hours, and its refresh token |
| `home/.codex/auth.json` | an OpenAI key, unchanged for 120 days |
| `home/.config/gh/hosts.yml` | a GitHub login whose token is in the OS keyring |
| `home/.local/share/opencode/auth.json` | a key that opencode stored, for a provider that tokencensus does not know |
| `home/.cursor/mcp.json` and the config of Claude Desktop | one GitHub token in two MCP configs; the first one starts a package without a version |
| `home/.kube/config` | a static token, and a user with an exec plugin, which is no finding |
| `repo/.env` | a Stripe key and a database password that are tracked by git |
| `repo/.env.example` | placeholders, which are no findings |
| `repo/services/api/.env` | an Anthropic key that git does not track, and a reference, which is no finding |
| `repo/ops/.env` | a link that leads out of the repository: listed as not inspected, and not read |
| `repo/.github/workflows/preview.yml` | `write-all`, `pull_request_target` with a checkout of the pull request that turns off the protection of `actions/checkout`, and a self-hosted runner |

## Outputs

| File | Command |
| --- | --- |
| `scan.txt`, `scan.json`, `scan.md`, `scan.sarif` | `scan`, with `-o` for each format |
| `keyspan-export.json` | `scan --keyspan-export keyspan-export.json` |
| `triage.txt`, `triage.md`, `triage.json` | `triage --incident ai-cli --since 72h` |
| `check.txt` | `check`, which exits with 2 |

All of them with `--home home --repo repo --ci`, on 2026-12-01. `make examples` rewrites them, and a
test fails when they differ from what the commands print.
