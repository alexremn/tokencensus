#!/bin/sh
# Verifies that LICENSE is the Apache license and that every .go file starts
# with the SPDX header. Files are listed with find, not git ls-files: git
# refuses a bind-mounted tree owned by another user, and new files are untracked.
set -eu

cd "$(dirname "$0")/.."
fail=0

if ! grep -q 'Apache License' LICENSE; then
	echo "LICENSE is missing or is not the Apache License" >&2
	fail=1
fi

missing=$(find . -name '*.go' -exec sh -c '
	for f do
		[ "$(head -n 1 "$f")" = "// SPDX-License-Identifier: Apache-2.0" ] || echo "$f"
	done' sh {} +)
if [ -n "$missing" ]; then
	echo "SPDX header missing in:" >&2
	echo "$missing" >&2
	fail=1
fi

exit "$fail"
