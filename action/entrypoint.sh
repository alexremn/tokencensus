#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Runs tokencensus for ../action.yml, which maps every input to a TC_* variable.
# Inputs are hostile: they are only compared, or passed on as one quoted
# argument, and are never echoed. Works with bash 3.2 (macOS runners), where
# expanding an empty array is an error under set -u.
set -euo pipefail

# The reports say where credentials are: only the runner's user may read them.
umask 077

marker='<!-- tokencensus:details -->'

# Whatever ends the script before the gate has a verdict is an error, 1. Without
# this, bash 3.2 ends with 0 when a variable is not set, and a program that
# crashes with 2 would look like a violation.
tmp=""
verdict=""
finish() {
  local code="${verdict:-1}"
  if [ -n "$tmp" ]; then rm -rf "$tmp"; fi
  printf 'exit-code=%s\n' "$code" >> "$GITHUB_OUTPUT"
  exit "$code"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM # without it, a signal can end bash before finish has run

fail() {
  printf 'tokencensus action: %s\n' "$1" >&2
  exit 1
}

require_bool() {
  case "$2" in
    true | false) ;;
    *) fail "$1 must be true or false" ;;
  esac
}

# Its paths, D:\a\_temp and the like, are not the ones that the checks below know.
if [ "${RUNNER_OS:-}" = Windows ]; then
  fail "this Action runs on Linux and macOS runners, not on Windows"
fi

# --- inputs ---------------------------------------------------------------
require_bool ci "$TC_CI"
require_bool home "$TC_HOME"
require_bool ignore "$TC_IGNORE"
require_bool fail-world-readable "$TC_FAIL_WORLD_READABLE"
case "$TC_SUMMARY" in
  counts | full | none) ;;
  *) fail "summary must be counts, full or none" ;;
esac
# Without this, a policy that was asked for would silently never be checked.
if [ -z "$TC_FAIL_ON" ] && { [ -n "$TC_MAX_AGE" ] || [ "$TC_FAIL_WORLD_READABLE" = true ]; }; then
  fail "an empty fail-on turns the gate off and cannot be combined with max-age or fail-world-readable"
fi

# Prints nothing and leaves the physical path of directory $2 in $physical. Not
# $(pwd -P): command substitution drops line breaks at the end of a name. With
# -P, ".." after a link is where the link leads to, as for the system; with -L,
# it removes the link from the path, as in the program.
resolve_dir() {
  local here="$PWD"
  cd "$1" -- "$2" 2>/dev/null || return 1
  cd -P -- . || fail "cannot resolve a directory"
  physical="$PWD"
  cd -- "$here"
}

# Fails with message $2 if path $1 starts in the workspace and $physical, the
# directory that it leads to, is not in it.
stay_in_workspace() {
  case "$1" in
    ./* | "$GITHUB_WORKSPACE"/* | "$workspace"/*)
      case "$physical/" in
        "$workspace"/*) ;;
        *) fail "$2" ;;
      esac
      ;;
  esac
}

resolve_dir -P "$GITHUB_WORKSPACE" || fail "the workspace directory does not exist"
workspace="$physical"

# The pull request under test may have committed a link at either path or above
# it. The program itself reports a directory to scan that does not exist.
case "$TC_PATH" in
  /*) scanned="$TC_PATH" ;;
  *) scanned="./$TC_PATH" ;;
esac
if resolve_dir -L "$scanned"; then
  stay_in_workspace "$scanned" "path must not leave the workspace"
fi

sarif="${TC_SARIF_FILE:-$RUNNER_TEMP/tokencensus.sarif}"
case "$sarif" in
  /*) ;;
  *) sarif="./$sarif" ;;
esac
resolve_dir -P "${sarif%/*}/" || fail "the directory of sarif-file does not exist"
stay_in_workspace "$sarif" "sarif-file must not leave the workspace through a link"
sarif="$physical/${sarif##*/}"
# A line break would add a line to GITHUB_OUTPUT. Under /dev, bash opens sockets
# (/dev/tcp) and /dev/stdout would put the report in the log.
case "$sarif" in
  /dev/* | *$'\n'* | *$'\r'*) fail "sarif-file must be the path of a regular file" ;;
esac
if [ -L "$sarif" ] || { [ -e "$sarif" ] && [ ! -f "$sarif" ]; }; then
  fail "sarif-file must be the path of a regular file"
fi

# --- binary ---------------------------------------------------------------
if [ -n "$TC_BINARY" ]; then
  bin="$TC_BINARY"
  # Without a slash, bash would look the name up on PATH.
  case "$bin" in
    */*) ;;
    *) bin="./$bin" ;;
  esac
  if [ ! -f "$bin" ] || [ ! -x "$bin" ]; then
    fail "binary must be the path of an executable file"
  fi
else
  command -v go >/dev/null ||
    fail "this Action builds tokencensus from source; install Go 1.21+ before this step or pass \`binary\`"
  bin="$RUNNER_TEMP/tokencensus"
  # The tag, branch or commit that the workflow names after "@". A local action has none.
  case "$TC_ACTION_REF" in
    '' | *[!A-Za-z0-9._/-]*) version=dev ;; # anything else could add a flag for the linker
    v[0-9]*) version="${TC_ACTION_REF#v}" ;; # as in a released build
    *) version="$TC_ACTION_REF" ;;
  esac
  # actions/setup-go exports GOTOOLCHAIN=local; auto lets Go fetch the version go.mod asks for.
  GOTOOLCHAIN=auto go build -C "$GITHUB_ACTION_PATH" -trimpath -ldflags "-X main.version=$version" \
    -o "$bin" ./cmd/tokencensus
fi

# --- arguments ------------------------------------------------------------
source_args=(--repo "$TC_PATH")
if [ "$TC_HOME" != true ]; then source_args=(--no-home "${source_args[@]}"); fi
if [ "$TC_CI" = true ]; then source_args+=(--ci); fi
if [ -n "$TC_PROVIDERS" ]; then source_args+=(--providers "$TC_PROVIDERS"); fi
if [ "$TC_IGNORE" = false ]; then source_args+=(--no-ignore); fi

gate_args=(--fail-on "$TC_FAIL_ON")
if [ -n "$TC_MAX_AGE" ]; then gate_args+=(--max-age "$TC_MAX_AGE"); fi
if [ "$TC_FAIL_WORLD_READABLE" = true ]; then gate_args+=(--fail-world-readable); fi

# --- reports --------------------------------------------------------------
tmp="$(mktemp -d "$RUNNER_TEMP/tokencensus.XXXXXX")"

"$bin" scan "${source_args[@]}" -o sarif > "$sarif"
printf 'sarif-file=%s\n' "$sarif" >> "$GITHUB_OUTPUT"

if [ "$TC_SUMMARY" != none ] && [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  "$bin" scan "${source_args[@]}" -o markdown > "$tmp/scan.md"
  if [ "$TC_SUMMARY" = full ]; then
    cat "$tmp/scan.md" >> "$GITHUB_STEP_SUMMARY"
  else
    # Without the marker nothing says where the details begin: publish nothing.
    grep -qxF -e "$marker" "$tmp/scan.md" ||
      fail "the report has no details marker; its summary is withheld"
    {
      sed -n "/^$marker\$/q;p" "$tmp/scan.md"
      # shellcheck disable=SC2016 # the backticks are markdown
      printf '%s\n' 'Paths and key names are withheld. To see them, run `tokencensus scan` on a checkout, or set `summary: full`, which shows them to everyone who can read this run.'
    } >> "$GITHUB_STEP_SUMMARY"
  fi
fi

# --- gate -----------------------------------------------------------------
code=0
if [ -n "$TC_FAIL_ON" ]; then
  "$bin" check "${source_args[@]}" "${gate_args[@]}" > "$tmp/check.txt" || code=$?
  if [ "$TC_SUMMARY" = full ]; then
    cat "$tmp/check.txt"
  else
    # The other lines name paths and keys. The totals are the fixed last line,
    # which also says how many paths were not inspected.
    sed -n '/^check: /p' "$tmp/check.txt"
  fi
fi
# 0 and 2 are verdicts. Anything else is an error, such as 137 when it was killed,
# and so is a 2 without the totals: a Go program that crashes ends with 2 as well.
if [ "$code" = 0 ] || { [ "$code" = 2 ] && grep -q '^check: ' "$tmp/check.txt"; }; then
  verdict="$code"
fi
