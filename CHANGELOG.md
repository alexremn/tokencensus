# Changelog

What changed in each release.

## [Unreleased]

## [0.5.0] - 2026-12-23

### Changed

- `permissions: write-all` in a workflow with the trigger `pull_request_target` has a rule of its own, `gha-write-all-prt`, so that an
  entry of the ignore file for `gha-write-all` no longer accepts it there. The score is the same. If you accepted it in such a
  workflow, change `rule` in the entry to `gha-write-all-prt`; until then the finding is reported again, and a `check` with
  `--fail-on medium` that passed fails. Code scanning closes the alert of the old rule and opens a new one.

## [0.4.0] - 2026-12-22

### Added

- An ignore file. `.tokencensus-ignore.yml` in the root of a repository names findings that are accepted, each by its rule,
  path and key and with a reason. `scan` and `check` leave them out and say how many there were, and `scan -o json` lists
  them in `ignored`. An entry accepts one finding at one place, with no wildcards. Entries without effect are listed. A file
  with a mistake accepts nothing and fails `check`. `triage` does not apply the file. `--no-ignore`, or `ignore: false` in
  the Action, turns it off.
- In JSON, a scan also has `summary.ignored` and `unused_ignores`, and a skipped path can have a `line`.

### Changed

- `gha-prt-secrets` and `gha-self-hosted-pr` have another rule for each degree of risk, so that accepting a small risk does not
  accept a large one. A `pull_request_target` job that checks out the pull request is `gha-prt-checkout`, no longer `gha-prt-secrets`. A runner is
  `gha-self-hosted-pr` or, with `pull_request_target`, `gha-self-hosted-prt`; when it is not certain to be self-hosted, it is
  `gha-custom-runner-pr` or `gha-custom-runner-prt`. The scores are the same. Code scanning closes the alerts of the old rules and
  opens new ones.

## [0.3.0] - 2026-12-22

These changes find more. A `check` that passed can fail now.

### Added

- Names that were missed. `API_KEY_PRD`, `ENCRYPTION_KEY_BASE64` and the like count as `API_KEY` and
  `ENCRYPTION_KEY` do. A name in the plural, such as `API_KEYS` or `AUTH_TOKENS`, does too when its value looks
  randomly generated. A name that goes on behind the name of a secret, such as `API_KEY_ALICE`, is then a
  `possible-secret`, which is MEDIUM at most; the secret key or session token of AWS stays what it is.
- Eleven more kinds of token: Amazon Bedrock API keys, long-term and short-term; Slack app-level tokens and
  browser sessions; GitLab trigger, agent, SCIM, feed, incoming email and feature flags tokens and OAuth
  application secrets. The `AQ.` keys that Google AI Studio makes since May 2026 are Google API keys.
- More files: in a repository `.claude/settings.json`, `.claude/settings.local.json`, `.codex/config.toml`,
  `.gemini/settings.json` and `.vscode/mcp.json`; `.envrc` in a repository and in the home directory; the login of
  Cursor's CLI on Linux and Windows and of the GitHub CLI on Windows.
- A `pull_request_target` job that checks out only the `repository` of the fork, without a `ref`, is found.

### Changed

- A `pull_request_target` job whose `actions/checkout` refuses the code of forks is no longer CRITICAL. That is
  what its releases do since June 2026, unless `allow-unsafe-pr-checkout` is set. Such a job is MEDIUM when it has
  secrets, so it does not fail a `check` with the default `--fail-on high`.

### Fixed

- Two tokens glued together in a path are redacted whole. Of a JSON Web Token behind another token, a part was shown.
- The Action sets its output `exit-code` to 1 also when it fails before the gate, as documented, and when it is
  interrupted. A crash of the gate is an error, 1, and no policy violation, 2.
- GitLab runner and job tokens with a "." in them are read whole, so that two of them are not taken for one.

## [0.2.0] - 2026-12-20

### Changed

- **The Action has another path: `alexremn/tokencensus` instead of `alexremn/tokencensus/action`.**
  Dependabot keeps the old path when it updates the version, which then fails, so change the `uses:`
  line by hand.

### Added

- A key name that only ends in `KEY`, such as `MISTRAL_KEY` or `SUPABASE_SERVICE_ROLE_KEY`, is a
  finding, `possible-secret`, when its value looks randomly generated. It is MEDIUM at most, because cache
  keys and identifiers look the same. So it does not fail a `check` with the default `--fail-on high`, but it
  can with `--fail-on medium`, `--max-age` or `--fail-world-readable`. A credential of another kind with the same
  value in another file gets the point for reuse.
- Names that end in `PW`, `PASSCODE` or `CREDS` are treated like those that end in `PASSWORD` or
  `CREDENTIALS`. A `check` that passed can fail now because of such a name.
- The release archives hold the licences of the libraries in the binary, as `THIRD_PARTY_LICENSES`.

### Fixed

- GitHub App installation tokens and the `GITHUB_TOKEN` of Actions are found in their new form,
  `ghs_APPID_JWT`, and scored like the old one. Before, they were missed in workflows, comments and
  example files, and scored as a secret of unknown type under a key name.
- Restricted Stripe keys and the second form of GitLab runner tokens are shown with their own prefix,
  `rk_live_` and `glrtr-`, not with `sk_live_` and `glrt-`.
- A token behind a PEM header in the same value is found also after an escape such as `\t`, is reported
  with its key path, and makes an MCP server that is not pinned a finding. All tokens next to and
  between the lines of a PEM block are reported, not only one of them, also when the block is on one line
  with `\n` in it, and none hides a private key. That can fail a `check` that passed.
- `tokencensus version` prints `0.1.0` after `go install`, as the released builds do, not `v0.1.0`.
- The Action stamps the version that it builds, so SARIF names the tag or commit and not `dev`.
- On a Windows runner, which it never supported, the Action says so instead of blaming `sarif-file`.
- Files whose lines end in a carriage return only are read line by line.
- A workflow or template that fills a private key in from a secret, and holds none, is no longer
  reported as one.

## [0.1.0] - 2026-12-19

First release.

### Added

- `scan`: an inventory of the logins of AI coding tools, the credentials of MCP servers,
  `.env` files, cloud and package-registry credentials and, with `--ci`, workflows, GitLab CI
  and runner configs. Each finding has a score with its reasons, and no part of the secret.
  Output as text, JSON, Markdown and SARIF.
- `triage`: a rotation checklist for an incident, one step per distinct credential.
- `check`: a gate for CI that exits with 2 on a violation.
- `scan --keyspan-export`: a hand-off to [keyspan](https://github.com/alexremn/keyspan).
- A GitHub Action that scans a checkout, writes SARIF and shows only counts by default.

[Unreleased]: https://github.com/alexremn/tokencensus/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/alexremn/tokencensus/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/alexremn/tokencensus/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/alexremn/tokencensus/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/alexremn/tokencensus/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/alexremn/tokencensus/releases/tag/v0.1.0
