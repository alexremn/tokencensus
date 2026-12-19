# Contributing to tokencensus

Bug reports, wrong findings and missed credentials are as welcome as code.

## Before you start

- **Never put a real credential or a real report in an issue or a pull request.** A
  made-up value of the same shape is enough.
- For a feature or a change of behaviour, open an issue first. The JSON and SARIF reports
  and the exit codes are contracts.
- For a vulnerability, do not open an issue: see [SECURITY.md](SECURITY.md). A secret value
  in any output is one.

## Development

Everything runs in Docker through make; the host needs only `docker`, `make` and `git`.

```bash
make check          # format, vet, lint, tests with the race detector, shell and workflow lint
make test PKG=./internal/score/... RUN=TestApply
make test-hostile   # files made to be slow; 1 to 2 minutes
make vuln           # govulncheck
make examples       # rewrite examples/outputs after a change of the output
make licenses       # rewrite THIRD_PARTY_LICENSES after a change of the dependencies
```

`make check` must pass before a pull request is reviewed.

## Ground rules

- **The invariant comes first.** No output, error message, exported file or test artifact
  holds a secret value or a part of one. [SECURITY.md](SECURITY.md#the-invariant) says how
  that is enforced; the tests in `internal/security` must stay green.
- **Read only, no network.** No new HTTP client, process start or logger; lint refuses them.
- **Test tokens are generated**, or put together from parts, so that no committed file holds
  something that looks like a token.
- A new token format comes with a link to its provider's documentation, and with tests for a
  match, a near miss and a placeholder.
- Every new `.go` file starts with `// SPDX-License-Identifier: Apache-2.0`.

## Pull requests

- One change per pull request, with a test that fails without it.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/).
- Update the README when a user sees a difference, and add a line to the `Unreleased`
  section of [CHANGELOG.md](CHANGELOG.md).

By contributing, you agree that your contribution is licensed under the
[Apache License 2.0](LICENSE), as the rest of the project is.

## Code of conduct

Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).
