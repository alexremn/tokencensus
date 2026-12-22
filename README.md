# tokencensus

[![release](https://img.shields.io/github/v/release/alexremn/tokencensus?sort=semver&color=blue)](https://github.com/alexremn/tokencensus/releases)
[![CI](https://github.com/alexremn/tokencensus/actions/workflows/ci.yml/badge.svg)](https://github.com/alexremn/tokencensus/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/alexremn/tokencensus.svg)](https://pkg.go.dev/github.com/alexremn/tokencensus)
[![License](https://img.shields.io/github/license/alexremn/tokencensus)](LICENSE)

> An AI CLI, an MCP server or a CI runner was compromised. Which of my credentials
> were within reach, and which do I rotate first?

tokencensus makes an inventory of the credentials that developer tools leave in files:
logins of AI coding tools, keys of MCP servers, `.env` files, cloud and package-registry
credentials, and tokens in CI configuration. It scores each one by what it can do, its
age, its file mode and where it is exposed, and turns the result into a rotation
checklist.

It never shows a secret. A report holds the place, the key name, the type and a
fingerprint that is salted anew in every run, and no part of the value. It only reads
files, except for an export that you ask for, makes no network calls and starts no other
program. How this is enforced and tested is in [SECURITY.md](SECURITY.md).

**What it is not.** It looks in known places on one machine or checkout. It is not a
secret scanner for source code or git history: use
[gitleaks](https://github.com/gitleaks/gitleaks) for that, and
[keyspan](https://github.com/alexremn/keyspan) to find out what breaks when you rotate
something. A clean report is no proof that a machine is clean: read [the limits](#limits).

![tokencensus scan, triage and check on made-up credentials](docs/demo.gif)

## Install

macOS and Linux, with Homebrew:

```bash
brew install alexremn/tap/tokencensus
```

With Go 1.26 or later:

```bash
go install github.com/alexremn/tokencensus/cmd/tokencensus@latest
```

Or download an archive for Linux, macOS or Windows from the
[releases page](https://github.com/alexremn/tokencensus/releases). Each one is listed in
`checksums.txt`, comes with a software bill of materials, and has an attestation that the release
workflow of this repository built it. Check it with the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify tokencensus_0.4.0_linux_amd64.tar.gz --repo alexremn/tokencensus
```

The tests run on Linux. The macOS and Windows builds are compiled from the same code.

## Quick start

```bash
tokencensus triage              # what to rotate first, from your home directory
tokencensus scan --repo . --ci  # everything, with the current repository and its CI files
```

To try it on made-up credentials first, in a clone of this repository:

```bash
bash examples/materialize.sh /tmp/tokencensus-demo "$(date +%s)"
tokencensus scan --home /tmp/tokencensus-demo/home --repo /tmp/tokencensus-demo/repo --ci
```

Treat a report as confidential: it says where your live credentials are.

## Commands

Each command scans your home directory by default. These flags are the same for all three:

| Flag | Meaning |
| --- | --- |
| `--home <dir>` | another home directory |
| `--no-home` | no home directory; needs `--repo` |
| `--repo <path>` | also scan a repository; repeatable |
| `--ci` | also read workflows, GitLab CI and runner configs |
| `--providers <list>` | keep only these providers, such as `anthropic,github`; repeatable |

The outputs below come from the made-up files in [examples/](examples/README.md), which
also has every other format.

### `tokencensus scan`

Lists what was found, most urgent first, with the reasons for each score.

```text
SEVERITY  KIND        CLASS        PROVIDER    PREFIX          LOCATION                                                           KEY                                                 AGE   MODE  FINGERPRINT
CRITICAL  credential  cloud_key    aws         -               ~/.aws/credentials:3                                               [default].aws_secret_access_key                     412d  0644  bee261a44ec03538
          why: static cloud key (base 4); file mode 0644 is group/world-readable (+1); not modified for 412 days (>= 180) and no known expiry (+2)
CRITICAL  credential  pat          github      github_pat_…    ~/.cursor/mcp.json:7                                               mcpServers.github.env.GITHUB_PERSONAL_ACCESS_TOKEN  100d  0644  0f895794808d8516
          why: fine-grained PAT: limited to chosen repositories and permissions (base 2); file mode 0644 is group/world-readable (+1); not modified for 100 days (>= 90) and no known expiry (+1); same credential found in 2 files (+1)
```

- `-o, --output`: `human` (default), `json`, `markdown` or `sarif`.
- `--keyspan-export <file>`: also write the credentials for [keyspan](#hand-off-to-keyspan).
  The directory must exist. A file that has this name is replaced.

A finding has one of three kinds. A `credential` was read from a file. A `login` is a login
whose token is in the OS keychain, which is never read. A `posture` finding is a risky
setting of a workflow or an MCP server, without a token.

### `tokencensus triage`

Prints a rotation checklist: one step per distinct credential, with every place it is in.

```text
tokencensus triage · incident: ai-cli · window: 72h (since 2026-11-28T00:00:00Z) · scanned: ~, repo

 1. [CRITICAL] GitHub fine-grained personal access token · unchanged since the incident began: assume exposed
    do: Delete the token at GitHub Settings > Developer settings > Personal access tokens; review the security log; issue a fine-grained replacement.
    at ~/.cursor/mcp.json:7  key mcpServers.github.env.GITHUB_PERSONAL_ACCESS_TOKEN  (pat, github_pat_…, 0f895794808d8516)
    at ~/Library/Application Support/Claude/claude_desktop_config.json:7  key mcpServers.github.env.GITHUB_PERSONAL_ACCESS_TOKEN  (pat, github_pat_…, 0f895794808d8516)
 2. [HIGH] OpenAI API key · unchanged since the incident began: assume exposed
    do: Revoke the key in the OpenAI dashboard (API keys or Admin keys), create a new one, update this file.
    at ~/.codex/auth.json:2  key OPENAI_API_KEY  (api_key, sk-proj-…, a56cb4d3ebbf0c09)
```

- `--incident`: `ai-cli`, `mcp`, `github-ci`, `anthropic`, `openai`, `aws` or `all`
  (default). `ai-cli` includes `mcp`, because an MCP server runs inside an AI tool.
  `github-ci` and `all` read CI files even without `--ci`; they are in
  repositories, so name those with `--repo`. `github-ci` selects everything found in CI files,
  those of GitLab included, every runner token and every GitHub credential.
- `--since 72h` or `--since 7d`: how long ago the incident began. It marks what was rewritten
  since, and never hides a step, because tools rewrite a credential file on every refresh.
- `-o, --output`: `human` (default), `markdown` (a task list) or `json`.

### `tokencensus check`

A gate for CI or a policy on laptops.

```text
FAIL fail-on        HIGH      ~/.codex/auth.json:2  key OPENAI_API_KEY  (openai-api-key)
Not inspected (1):
  symlink            repo/ops/.env
check: FAIL · 10 violations (10 fail-on, 0 max-age, 0 world-readable, 0 not-inspected) · 17 findings · 1 not inspected
```

- `--fail-on`: `critical`, `high` (default) or `medium`. Posture findings count too.
- `--max-age <days>`: fail on a credential that is older and not expired. Default 0, no limit.
- `--fail-world-readable`: fail on a credential in a file that every user of the machine can
  read. A git checkout usually makes every file `0644`, so in CI this fails on any credential.
- Always, as `not-inspected`: fail when something in a repository could not be read or parsed, or
  when a [cap](#limits) was reached. No flag turns this off. Links that lead out of the
  repository, and whatever could not be read in the home directory, are listed and do not fail.

| Exit code | Meaning |
| --- | --- |
| 0 | no violation |
| 2 | at least one violation |
| 1 | an error, such as a wrong flag or a missing directory |

`scan` and `triage` exit with 0 whatever they find, and list what was not inspected.

### Ignoring a finding

A harmless finding in a repository, such as a test value, can be accepted. Name it in `.tokencensus-ignore.yml` in
the root of the repository:

```yaml
- rule: generic-secret
  path: .env.test
  key: "JWT_SECRET"
  reason: "test value, used nowhere"
```

- `rule` and `key` are as `scan -o json` shows them, but write a name that a report shows with `[redacted]` or shortened as it
  is in your file. Do not do that with a name that holds a token: it would be in a second file. A key path of more than 512
  bytes cannot be accepted. Leave `key` out when the finding has none.
- `path` starts at the directory given to `--repo`, or to `path` in the Action. Leave out the part that a report shows for that
  directory.
- `reason` is required. Put `key` and `reason` in quotes: without them, YAML ends a text at ` #` and refuses one with `: `.
- All three must match exactly; there are no wildcards. One entry accepts one finding. When a rule, path and key occur more
  often than you have entries for, none of these findings is accepted, because which of them is new cannot be told.
- **An entry accepts a place, not a value.** Another value of the same kind in the same place is accepted too, and so is
  a second token in the same value. With the key `(comment)` or `(other text)`, the place is any comment or any other text of
  the file. A token of a known kind has a rule of its own, so a real `ghp_...` behind `JWT_SECRET` is reported again
  when the entry is for `generic-secret`.
- **An entry for a setting covers what its rule covers.** A job that starts to check out the pull request, or that moves to
  a riskier runner or trigger, gets another `gha-prt-*`, `gha-self-hosted-*` or `gha-custom-runner-*` rule and is reported again.
  An entry for `gha-write-all` stays in effect when the triggers of the workflow change, also to `pull_request_target`, and one
  for `mcp-unpinned-endpoint` when the server changes from an unpinned package to an `http` address.
- `scan` and `check` say how many findings were ignored, and `scan -o json` lists them with their reasons. They are
  neither in SARIF nor in the keyspan export.
- Entries without effect are listed, so that you can correct or remove them. One for a workflow has no effect without `--ci`,
  and one for a file that an earlier `--repo` covers has none either.
- A file with a mistake accepts nothing and makes `check` fail as `bad_ignore_file`, with the line where YAML allows to tell it;
  for an error in the YAML itself that can be the line before. Mistakes are: another field, a field twice, an empty value,
  a missing `rule`, `path` or `reason`, something else than one list, a type or an alias in place of a text, an invisible
  character, more than 1000 entries or 1 MiB, a link in place of the file, and the name `.tokencensus-ignore.yaml`.
- The file has no effect on the home directory or on another repository. `triage` does not apply it: in an incident,
  an accepted place can hold what leaked.
- `--no-ignore` turns it off for `scan` and `check`, and the input `ignore: false` for the Action.

Whoever can change this file can hide a finding from the gate, so review it like a workflow, for example with an entry in
`CODEOWNERS`. Use `ignore: false` in a `pull_request_target` workflow, where the file comes from the pull request and the
workflow does not, and `--no-ignore` when you scan a repository that you do not trust.

## What is read

| Group | Places |
| --- | --- |
| AI tools | config files (JSON, YAML, TOML, `.env`) directly in `~/.claude`, `~/.codex`, `~/.cursor`, `~/.opencode`, `~/.config/opencode`, `~/.local/share/opencode`, `~/.continue`, `~/.windsurf`, `~/.codeium/windsurf` and `~/.aider`; `~/.claude.json`; `~/.aider*` config files; the login of Cursor's CLI in `~/.config/cursor/auth.json` and of the GitHub CLI in `~/.config/gh/hosts.yml`, on Windows both below `AppData/Roaming`; anywhere in a repository `.claude/settings.json`, `.claude/settings.local.json`, `.codex/config.toml` and `.gemini/settings.json` |
| MCP servers | `claude_desktop_config.json` of Claude Desktop, `~/.cursor/mcp.json`, `.mcp.json`, `.cursor/mcp.json` and `.vscode/mcp.json` anywhere in a repository, and the servers configured in the files above: environment, headers, arguments and URLs |
| Local | `.env`, `.env.*` and `.envrc` in the home directory and anywhere in a repository, `.npmrc` in both, `~/.aws/credentials`, `~/.kube/config`, `~/.pypirc`, `~/.netrc`; tokens of a known kind in the [ignore file](#ignoring-a-finding) |
| CI (`--ci`) | in a repository: `.github/workflows/*.yml` and `*.yaml`, `.gitlab-ci.yml`, and the files of a runner installed at its root; in the home directory: the login files of a runner in `~/actions-runner` (`.runner`, `.credentials`, `.credentials_rsaparams`) and `~/.gitlab-runner/config.toml` |

A credential is recognised by its shape (46 known kinds of token), as a password or token in a
URL, or by a key name such as `DB_PASSWORD` or `apiKey` with a literal value. A name that only ends in
`KEY`, such as `MISTRAL_KEY`, or that goes on behind the name of a secret, such as `API_KEY_ALICE`, is a possible
secret when its value looks randomly generated. A name in the plural, such as `API_KEYS`, needs such a value too. References such as
`${VAR}`, `${{ secrets.X }}`, `op://...` or `encrypted:...` are not findings. A known token is found
anywhere in a file that is read: in a comment its key is `(comment)`, and in a place where no
credential belongs, such as the line `GITHUB_TOKEN: ghp_...` of an `.env` file or a comment in JSON, it is `(other text)`.
An AWS access key id (`AKIA...`) and the secret key next to it are two findings, because each can be
found without the other.

In workflows, tokencensus also flags `permissions: write-all`, `pull_request_target` jobs that have
secrets or check out the pull request, and self-hosted runners that run pull requests. An MCP
server that holds a credential is flagged when it is reached over plain `http` on another machine, or
runs a package or image without an exact version: none, `latest` or a range. The launchers it knows are
`npx`, `bunx`, `pnpx`, `npm exec`, `npm x`, `bun x`, `pnpm dlx`, `yarn dlx`, `uvx`, `uv tool run`,
`pipx run`, and `docker` or `podman` with `run` or `container run`, also behind `env` without options or as the first
command of one `sh -c`, `bash -lc` or `cmd /c`.

The check for a checkout of the pull request is a heuristic. It knows `actions/checkout` with a `ref` or
`repository` that names the head or the merge commit, `gh pr checkout`, and `git fetch`, `git pull` or
`git checkout` of `pull/<number>/head` or `/merge`. Code that arrives in another way is not noticed.

Since June 2026 `actions/checkout`
[refuses the code of a fork](https://github.blog/changelog/2026-06-18-safer-pull_request_target-defaults-for-github-actions-checkout/)
in such a job. A checkout by v7 or later, by 2.8, 3.7, 4.4, 5.1, 6.1 or later, or by a tag such as `v4` is
therefore not flagged, unless
- it sets `allow-unsafe-pr-checkout`,
- its `repository` is an expression that can name another repository of the author, or
- it takes `refs/pull/...` with a number from elsewhere than the pull request, and the workflow also runs on
  `issue_comment`, `workflow_dispatch`, `repository_dispatch` or `workflow_call`, where nothing is refused.

For a commit, the comment behind it (`# v4.4.0`) tells the version. Without one, or with only `# v4`, the
checkout is flagged.

A link in a repository is followed when its target is in the repository too. One that leads out is
never opened: it is listed as not inspected, with the reason `symlink`. An absolute link counts as
leading out, even when it points into the repository. Links in the home directory are followed.

## Scoring

Every score is a sum, and every report shows its terms.

| Base | Examples |
| --- | --- |
| 5 | `pull_request_target` job that checks out the pull request |
| 4 | AWS secret access key, classic GitHub token, npm, PyPI, Stripe live and organisation admin keys, GitLab access token, private key, static Kubernetes credential, runner token |
| 3 | static API key of an AI provider, OAuth and refresh token, login stored by an AI tool, `.netrc` password, `write-all` |
| 2 | fine-grained GitHub token, secret of unknown type, password in a URL, AWS access key id, session token of AWS |
| 1 | token that is valid for one job or one hour, id of a temporary AWS key, login in the OS keychain, possible secret |

| Condition, for credentials | Points |
| --- | --- |
| expired | 1 in total, whatever else is true |
| file not modified for longer than the credential can live: 12 hours for `bedrock-api-key-` keys, 24 for `ghs_` tokens, 36 for `ASIA` key ids, 184 days for `ghr_` tokens | 1 in total: taken for expired |
| expires within 24 hours | -1 |
| file in the home directory is readable by the group or everyone | +1 |
| no known expiry, and 90 to 179 days old | +1 |
| no known expiry, and 180 days or older | +2 |
| file is tracked by git | +2 |
| the same value is in two or more files of the home directory, or of the repositories | +1 |
| possible secret: only its key name and a random-looking value speak for it | no more than 3 in total |

5 or more points are CRITICAL, 4 HIGH, 2 and 3 MEDIUM, 1 LOW. So a possible secret, rule `possible-secret`, never
fails `check` with the default `--fail-on high`. Age does not count for GitLab job tokens, AWS
session tokens and the secret keys of temporary AWS credentials: they end on their own, at a time that
the file does not tell. A value that is in the home directory and in a repository gets no point for that,
so that a checkout cannot be used to test what your home directory holds; `triage` still puts both in one step.

## GitHub Action

The Action scans a checkout, writes a SARIF file and a step summary, and fails the job on a policy
violation. It runs on Linux and macOS runners, not on Windows. It builds tokencensus from its own
source, so it needs Go on the runner.
[examples/workflow.yml](examples/workflow.yml) is a complete workflow.

```yaml
- uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0
  with: {go-version: stable, cache: false}
- uses: alexremn/tokencensus@v0.4.0 # or the full SHA of the commit you reviewed
  with:
    fail-on: high
```

In v0.1.0 the Action is at another path: `alexremn/tokencensus/action@v0.1.0`. Dependabot does not change
a path, so a workflow that has the old one needs an edit by hand.

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | repository to scan; a path that is relative or in the workspace must not leave it |
| `ci` | `true` | read workflows, GitLab CI and runner configs |
| `home` | `false` | also scan the runner user's home directory, for self-hosted runners |
| `providers` | | as `--providers` |
| `ignore` | `true` | apply [`.tokencensus-ignore.yml`](#ignoring-a-finding) |
| `fail-on` | `high` | as `--fail-on`; empty turns the gate off |
| `max-age`, `fail-world-readable` | off | as the flags of `check` |
| `summary` | `counts` | `counts`, `full` or `none` |
| `sarif-file` | in the runner's temp directory | where to write SARIF; the same rule as for `path` |
| `binary` | | a prebuilt tokencensus instead of a build |

Outputs: `exit-code`, which is that of the gate, or 1 when the Action itself failed, and `sarif-file`.

The log and the step summary of a public repository are public. By default both show only
counts. **`summary: full` publishes the paths and key names of live credentials**; do not use it
in a public repository. The SARIF file stays on the runner unless your workflow uploads it, for
example with `github/codeql-action/upload-sarif` and `security-events: write`. Code scanning can show
findings in the repository; it cannot open a path in a home directory.

## Hand-off to keyspan

```bash
tokencensus scan --keyspan-export f.json && keyspan ingest gitleaks f.json
```

The export is a report in the format of gitleaks. Its `Secret` field does **not** hold a secret: it
holds `tokencensus-fp:` and the fingerprint of this run, so that keyspan links the places
where one credential was found. The link works within one export. A second export has other
fingerprints, and neither matches a real gitleaks report of the same secret. The file always has mode
`0600`. A path that is a link, or that leaves the current directory or a scanned repository through one,
is refused.

## Limits

**A clean report does not mean that a machine is clean.** These gaps matter most:

- Only the places [listed above](#what-is-read) are read. A directory moved with `CLAUDE_CONFIG_DIR`,
  `CODEX_HOME`, `KUBECONFIG`, `AWS_SHARED_CREDENTIALS_FILE` or a similar variable is not found: the only
  variable that chooses what is read is `HOME` (on Windows, `USERPROFILE`).
- Not read, among others:
  - OS keychains, Cursor's SQLite store, the database of opencode, browsers. Claude Code and `gh` logins
    in a keychain are reported as `login` where a config file shows them; those of Codex and Cursor are not.
  - `~/.aws/config`, `~/.aws/sso/cache`, `~/.aws/cli/cache`, `~/.config/gcloud`, `~/.ssh`,
    `~/.docker/config.json`, `~/.git-credentials`, `~/.config/anthropic` (the `ant` CLI),
    `~/.config/github-copilot`, `~/.gemini`, the user settings of VS Code, `~/actions-runner/.env`, shell history and rc files, transcripts and logs of AI tools.
  - In a repository: `.env-prod`, `.env_local`, `prod.env`, a `config.toml` at its root that is no GitLab
    runner config, git history, and everything in `node_modules`, `vendor`, `build`, `dist` and similar directories. None of this is listed as skipped.
  - Files that a config only refers to (`tokenFile`, `client-key`, `envFile`, `{file:...}`).
- A secret without a known shape is found only where a key name or the place says that it is one: as
  `DB_PASSWORD=...`, not as `DB_PASSWORD: ...` in an `.env` file.
- Age is the time since the file was modified, or since a token says it was issued. A checkout, an edit
  or a token refresh resets it, so the credential can be older. In a fresh checkout `--max-age` finds
  only tokens that carry their date.

**Reported, but harmless.** Test values in a committed file, such as `JWT_SECRET=test-secret` in
`.env.test`, look like weak real secrets: they score HIGH and fail `check`.
Write a value that contains `example`, end the file name in `.example`, refer to a variable, or
[ignore the finding](#ignoring-a-finding).
Placeholders with digits or mixed case (`changeme123`) and settings (`SHOW_PASSWORD=disabled`) are reported
too. A file's mode is its own: a `0644` file in a `0700` directory counts as readable by everyone.

A random-looking value under a name that only ends in `KEY`, or that goes on behind the name of a secret, can be
harmless as well, and is then a possible secret of MEDIUM at most: a cache key, digest or commit SHA (`CACHE_KEY=v1-deps-<md5>`), a key that every browser gets
(reCAPTCHA, Pusher, Algolia search, Segment, Amplitude), the id of a document (Figma, Google Sheets) or of an
access key, a PGP fingerprint, the public key of a WireGuard peer.

**Secrets of unknown shape that are missed**

- In CI files, comments, multi-line strings and arrays of TOML (`["API_TOKEN=..."]`), and example files:
  those that end in `.example`, `.sample`, `.template`, `.dist` or `.defaults`, also when `.env` is a
  link to one.
- A value under a key name, unless it has 8 to 4096 characters, no spaces and not only digits. In
  `~/.netrc`, `~/.aws/credentials` and `~/.kube/config` this does not apply. A value with fewer than five
  different characters is missed everywhere.
- Under a name that only ends in `KEY`, such as `MISTRAL_KEY`, that is in the plural, such as `API_KEYS`, or that goes
  on behind the name of a secret, such as `API_KEY_ALICE`: a value with fewer than 20 letters and digits,
  or one that looks like words, such as a passphrase or a key made of letters only. One in fifty random keys
  can look like that too. Nor is a UUID reported, though some services issue them as keys, a path, or a
  value that starts with `sha256:`, `AAAA` (SSH host key), `age1`, `pk.eyJ` (Mapbox), `pk_test_` or
  `pk_live_`, an address on a blockchain (`0x` and 40 digits), or a value with the word `public` or
  `publishable`. A name that only ends in `KEY` is also passed over when it has the word `ANON`, `SITE`, `SENTRY`,
  `POSTHOG`, `KMS`, `IDEMPOTENCY`, `PUBLIC` or `PUBLISHABLE`. `API_KEY`, `SECRET_KEY`,
  `ENCRYPTION_KEY` and the keys of vendors that tokencensus knows do not need a random value.
- Under a name that goes on behind the name of a secret with a word that tells what it holds instead, such as `ID`,
  `NAME`, `URL`, `HASH`, `HEADER` or `ADDRESS`, and under one that goes on behind `AUTH`, `AUTHORIZATION`,
  `BEARER`, `PASS` or `PAT`.
- In `.envrc`, a value or a URL password that the shell puts together, such as `prefix$NAME`.
- A value that repeats its key name (`SIGNING_KEY=signing-key`), unless it has a word like `secret`,
  `password` or `token`, and a URL password that equals the user name on a loopback address or a host without a
  dot, also when that is a production host (`postgres:postgres@prod-db`).
- Under a key or header that ends in `AUTH`, `AUTHORIZATION` or `CREDENTIALS`: a value made only of words
  about logging in, such as `scram-sha-256`, but also `password-1`.
- Under a name with `PUBLIC` or `PUBLISHABLE`, unless it also has a word like `SECRET` or `PASSWORD`. Google
  keys for Firebase or Maps and `anon` JSON Web Tokens with such names are public by design.
- What looks like a placeholder (contains `example`, or words such as `todo` or `your` without a digit), a
  reference (a closed `${name}`, `$(cmd)` or `{{...}}`) or a file path.
- In a URL: a token as the user name (`https://<token>@host/`), a secret in the path (Slack webhooks) and a
  password of fewer than 8 characters. Also a connection string without `://` under a harmless key name.

**MCP servers and workflows**

- For MCP servers in `opencode.jsonc`, version and `http` are not checked, and in the `args` list of
  Codex only known shapes are found. An image tag with a dot, such as `1.2`, counts as an exact version.
- The expiry of a login to an MCP server is read from a JSON Web Token only. An opaque one is scored
  as live.
- Workflows are read one by one and offline. Not evaluated: whether the repository is public, its
  default token permissions, protection rules of environments, runner groups, `workflow_run`,
  `issue_comment`, reusable workflows of other repositories, composite actions, the filter `secrets.*` and
  `include` in GitLab CI. A custom runner label can mean a self-hosted or a larger GitHub-hosted runner.

**Reading a report**

- One credential is reported per line of a value and per comment, the one that can do most. Scan again
  after you removed it. Where there is a PEM header, the key and every token of a known shape are reported.
- The secret key next to a session token is known to be temporary in `~/.aws/credentials` only. In an
  `.env` file it scores like a permanent one.
- A secret used as a key, server or file name is redacted when it has a known shape. Without one, it is
  redacted in key and server names when it looks random, and never in a file name.
- Caps: 8 MiB per file, 64 config files in a tool's directory, 1,000 findings per file; for each
  repository and for the home directory 10,000 findings and 10,000 paths not inspected; for each repository
  200,000 entries and 10,000 links. Reaching one is listed as not inspected, and so are a loop of links
  and a chain of more than 8. A repository made to be slow can take about a minute.

## Development

Everything runs in Docker through make:

```bash
make check          # format, vet, lint, tests with the race detector, shell and workflow lint
make test PKG=./internal/score/... RUN=TestApply
make test-hostile   # 8 MiB files made to be slow; 1 to 2 minutes
make vuln           # govulncheck
make build          # writes bin/tokencensus for this machine
make examples       # rewrite examples/outputs after a change of the output
make licenses       # rewrite THIRD_PARTY_LICENSES after a change of the dependencies
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [changelog](CHANGELOG.md).

## License

[Apache-2.0](LICENSE). The libraries in the binary have their own:
[THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
