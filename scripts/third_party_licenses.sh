#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Prints the license texts of everything that is built into a released binary:
# Go and the modules of all three systems. THIRD_PARTY_LICENSES is its output.
# It has no version numbers, so an update changes the file only with a license.
set -eu

cd "$(dirname "$0")/.."
export CGO_ENABLED=0
self=$(go list -m)

section() {
	printf '\n%s\n%s\n\n' '--------------------------------------------------------------------------------' "$1"
	cat "$2"
}

echo "tokencensus is built from its own code (see LICENSE) and from the following."
section "The Go standard library and runtime: LICENSE" "$(go env GOROOT)/LICENSE"

modules=$(for os in linux darwin windows; do
	GOOS=$os go list -deps -f '{{with .Module}}{{.Path}}	{{.Dir}}{{end}}' ./cmd/tokencensus
done | LC_ALL=C sort -u)
printf '%s\n' "$modules" | while IFS='	' read -r path dir; do
	if [ "$path" = "$self" ]; then continue; fi
	found=0
	for file in "$dir"/LICENSE* "$dir"/COPYING* "$dir"/NOTICE*; do
		if [ ! -f "$file" ]; then continue; fi
		section "$path: $(basename "$file")" "$file"
		case "$file" in */NOTICE*) ;; *) found=1 ;; esac
	done
	if [ "$found" = 0 ]; then
		echo "no license file in $path" >&2
		exit 1
	fi
done
