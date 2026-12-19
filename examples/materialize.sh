#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Turns the templates in fixture/ into <dest>/home and <dest>/repo: fills in
# generated tokens and sets the modes, ages and git state of manifest.tsv.
#
# No file of this repository holds something that looks like a token: every
# value is made here, from a prefix and a generated body. The values are the
# same in every run and are valid nowhere. Works with bash 3.2 and with GNU and
# BSD tools.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: materialize.sh <dest> <now, in seconds since 1970>" >&2
  exit 1
fi
dest="$1"
now="$2"
fixture="$(cd "$(dirname "$0")" && pwd)/fixture"
manifest="$(dirname "$fixture")/manifest.tsv"
for dir in "$dest/home" "$dest/repo"; do
  if [ -e "$dir" ]; then
    echo "materialize.sh: $dir exists" >&2
    exit 1
  fi
done

upper=ABCDEFGHIJKLMNOPQRSTUVWXYZ
alnum=abcdefghijklmnopqrstuvwxyz${upper}0123456789

# body <seed> <length> <alphabet> prints generated characters.
body() {
  local state="$1" alphabet="$3" out="" i
  for ((i = 0; i < $2; i++)); do
    state=$(((state * 1103515245 + 12345) % 2147483648))
    out+="${alphabet:$(((state / 65536) % ${#alphabet})):1}"
  done
  printf '%s' "$out"
}

# The Claude access token expires three hours after <now>.
fill=(-e "s|__TC_EXPIRES_AT__|$(((now + 3 * 3600) * 1000))|g")

# token <name> <prefix> <length> <alphabet>
token() {
  fill+=(-e "s|__TC_DUMMY_$1__|$2$(body "${#fill[@]}" "$3" "$4")|g")
}
token ANTHROPIC_KEY sk-ant-api03- 93 "$alnum"
token AWS_KEY_ID AKIA 16 "${upper}234567"
token AWS_SECRET "" 40 "$alnum+/"
token CLAUDE_ACCESS sk-ant-oat01- 93 "$alnum"
token CLAUDE_REFRESH sk-ant-ort01- 93 "$alnum"
token DB_PASSWORD "" 24 "$alnum"
token GITHUB_PAT github_pat_ 82 "$alnum"
token KUBE_TOKEN "" 64 "$alnum"
token OPENAI_KEY sk-proj- 120 "$alnum"
token STRIPE_KEY sk_live_ 24 "$alnum"
token OPENCODE_KEY "" 40 "$alnum"

git init -q "$dest/repo"
while IFS=$'\t' read -r path mode days state; do
  mkdir -p "$(dirname "$dest/$path")"
  sed "${fill[@]}" "$fixture/$path" > "$dest/$path"
  chmod "$mode" "$dest/$path"
  written=$((now - days * 86400))
  # GNU date, or else BSD date.
  stamp="$(date -u -d "@$written" +%Y%m%d%H%M.%S 2>/dev/null || date -u -r "$written" +%Y%m%d%H%M.%S)"
  TZ=UTC touch -t "$stamp" "$dest/$path"
  if [ "$state" = tracked ]; then
    # -f: a global gitignore often lists .env.
    git -C "$dest/repo" add -f -- "${path#repo/}"
  fi
done < "$manifest"

# A link that leads out of the repository: a checkout must not choose what is read.
mkdir "$dest/repo/ops"
ln -s ../../home/.aws/credentials "$dest/repo/ops/.env"
git -C "$dest/repo" add -f -- ops/.env
