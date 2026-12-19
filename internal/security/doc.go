// SPDX-License-Identifier: Apache-2.0

// Package security holds no code. Its tests run the real binary and every
// renderer over files full of generated canary tokens and fail when any part of
// one appears on stdout, on stderr or in an exported file.
package security
