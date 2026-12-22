# Security Policy

## Supported Versions

Security fixes go into the latest release only. Upgrade to it before you report.

## Reporting a Vulnerability

Please report security issues **privately**: through **Security → Report a
vulnerability** on this repository, or by email to `security@doneright.dev`.

Do **not** open a public issue for a vulnerability, and do not put a real
credential in a report: a made-up value of the same shape is enough.

A secret value, or any part of one after its public type prefix, in any output of
tokencensus is a vulnerability. Please report it as one.

You will get an answer as early as possible, within a week at the latest. A fix and an
advisory follow once the problem is confirmed, with credit for reporters who want it.

## The Invariant

tokencensus never prints, logs or stores a raw secret value: not in a report, an
error message, an exported file or a test artifact. This is how it is enforced:

- **No field can hold a value.** One function looks at raw values. What it returns
  has no field for the value, and neither has a finding.
- **A prefix is a constant.** The `ghp_` or `sk-ant-api03-` in a report comes from
  a table in the source code and is never cut from the value. Length, entropy and last
  characters are never shown.
- **A fingerprint cannot be reversed.** It is the first 16 hexadecimal digits of
  `HMAC-SHA-256(salt, value)`. The salt is 256 random bits made for each run; it is
  never shown or stored, and no flag or variable sets it.
- **Names are cleaned.** Paths, key names and server names can hold a token by accident.
  Known token shapes in them are redacted, also when tokens are glued together, and control
  and invisible characters are replaced. Key names and other names from inside a file also
  lose words that look random. When a long name is shortened, no rest of a token stays.
- **Error messages are fixed texts.** They name the flag, and never repeat anything from the
  command line. Parser errors quote their input, so they are dropped and only a fixed reason
  is reported.
- **A URL that is a value is never shown**, because it can carry a password or a token. In a
  URL that is used as a name, the part before the `@` is redacted and the query is not.
- **Claims of a JWT**: `exp`, `iat`, and `scope` or `scp` are shown, after the same cleaning.
  `role` is only compared with one constant. No other claim is used.
- **A crash prints a fixed line**, without the panic value.
- **Lint rules** ban printing to the process's streams outside `main.go`, any logger, any
  HTTP client and any start of another program.
- **The tests in `internal/security`** run every command and every output format over files
  full of generated tokens, and fail when a token or any 8-byte piece of its secret part
  appears on stdout, on stderr or in the exported file. They also put secrets in every place
  of the command line, and damage the files at random places.

## What It Reads and Writes

- Under the home directory it reads files with fixed names and, in the directories of the AI
  tools, every file with the suffix of a config file (`.json`, `.jsonc`, `.yaml`, `.yml`,
  `.toml`, `.env`). In the repositories you name it reads files with known names. The README
  lists all places. It opens files read-only, up to 8 MiB each, and never reads an OS keychain.
  To tell whether a file is tracked, it also reads the git index and config that `.git` leads
  to, which can be outside the repository, as for a linked work tree.
- **A repository is not trusted.** Any other link in it that leads out is never opened, and the
  report does not say whether its target exists. Links in the home directory are followed.
- Of the texts in a repository's `.tokencensus-ignore.yml`, only the reason of an entry that matches is shown, in
  JSON, after the same cleaning as a key name.
- It writes to stdout, to stderr and, only with `--keyspan-export`, to the file you name. The
  export is written to a temporary file in the same directory, with mode `0600`, and renamed
  over the final name. It is refused when that name is a link or another special file, or when
  the path leaves the current directory or a scanned repository through a link. When the process is killed, the
  temporary file (`.tokencensus-export-*`) can stay behind. There is no cache, no state and no
  log.
- It makes no network calls.

The GitHub Action adds to this: it writes a SARIF file and the step summary, keeps its
intermediate reports in the runner's temporary directory until it ends, and, when you
pass no `binary`, builds tokencensus from source, for which Go can download modules and a
toolchain. It refuses a `path` or `sarif-file` that is relative or in the workspace and leaves it, as through a link. A SARIF file
that it creates has mode `0600`; one that exists keeps its mode. The Action is tested by
running its script in a container, and CI runs it on this repository with a prebuilt binary.

## Its Output Is Sensitive

A report holds no secret, but it says where live credentials are: paths, key names,
providers and ages. That is a map for an attacker. **Treat every report as
confidential**, the SARIF file and the keyspan export included, and do not commit one.

Step summaries and logs of a public repository are public. The Action therefore shows
only counts by default. `summary: full` publishes paths and key names in both; do not set
it in a public repository. The SARIF file stays on the runner unless your workflow
uploads it.

## Residual Risk (stated, not hidden)

- **Values are in memory.** While a file is parsed, its values are in the memory of the
  process. They are not zeroed afterwards. Whoever can read the memory of the process, a
  core dump or swap can read them, and can usually read the files as well.
- **The comment behind a commit is trusted.** `actions/checkout@<commit> # v7.0.1` is taken for that
  version. Whoever may change a workflow can write a comment that hides a checkout of a fork.
- **The ignore file is the repository's.** Whoever may change `.tokencensus-ignore.yml` can keep a finding out of the
  gate, also in the pull request that adds the credential. `scan` and `check` show how many findings were ignored.
  An entry names a place, so it also accepts a later value of the same kind there. `--no-ignore`, or `ignore: false` in the
  Action, turns the file off; do that in a `pull_request_target` workflow, which the author of the pull request cannot
  change while the file is theirs. A secret of unknown shape that is written in a reason can be shown.
- **Fingerprints are per run.** Equal fingerprints mean equal values within one report.
  They cannot be compared between two reports.
- **There is a window between checking a file and opening it.** tokencensus refuses
  anything that is not a regular file. A local attacker who swaps the file for a FIFO
  between the check and the open can make the run block.
- **The file mode is the file's own.** A `0644` file inside a `0700` directory is
  reported as world-readable although other users cannot reach it.
- **Redaction of names has limits.** A secret with no known shape that is used as a key or
  server name is shown when it is shorter than 20 characters, is cut by punctuation, or
  does not look random. One used as a *file* name is always shown. In a name,
  `user:password@host` without `//` before it, and a URL password with an unescaped `/` or
  space, are shown as they are.
- **A clean report is not proof.** Only known places and shapes are covered. Paths that
  could not be read are listed as not inspected, and in a repository they make `check` fail,
  except for links that lead out of it. In the Action, the last line of the gate
  in the log and the `counts` summary say how many there were; only `summary: full` says
  which. With `summary: none` and an empty `fail-on`, the Action shows neither.
