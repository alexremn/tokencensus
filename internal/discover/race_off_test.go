// SPDX-License-Identifier: Apache-2.0

//go:build !race

package discover_test

// hostileSize is the largest file that is read. Run with:
//
//	make test PKG='-race=false -v ./internal/discover/...' RUN=Hostile
const hostileSize = 8 << 20
