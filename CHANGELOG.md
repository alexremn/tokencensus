# Changelog

What changed in each release.

## [Unreleased]

### Added

- A key name that only ends in `KEY`, such as `MISTRAL_KEY` or `SUPABASE_SERVICE_ROLE_KEY`, is a
  finding when its value looks randomly generated. Names that end in `PW`, `PASSCODE` or `CREDS` are
  treated like those that end in `PASSWORD` or `CREDENTIALS`. A `check` that passed can fail now.

### Fixed

- GitHub App installation tokens and the `GITHUB_TOKEN` of Actions are found in their new form,
  `ghs_APPID_JWT`, and scored like the old one. Before, they were missed in workflows, comments and
  example files, and scored as a secret of unknown type under a key name.
- Restricted Stripe keys and the second form of GitLab runner tokens are shown with their own prefix,
  `rk_live_` and `glrtr-`, not with `sk_live_` and `glrt-`.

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

[Unreleased]: https://github.com/alexremn/tokencensus/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/alexremn/tokencensus/releases/tag/v0.1.0
