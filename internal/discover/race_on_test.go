// SPDX-License-Identifier: Apache-2.0

//go:build race

package discover_test

// hostileSize is smaller with the race detector, which makes a scan many
// times slower. A cost that is not linear still breaks hostileLimit.
const hostileSize = 256 << 10
