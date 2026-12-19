// SPDX-License-Identifier: Apache-2.0

package classify_test

import (
	"bytes"
	"encoding/base64"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/alexremn/tokencensus/internal/classify"
)

const (
	lower  = "abcdefghijklmnopqrstuvwxyz"
	upper  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digits = "0123456789"
	alnum  = lower + upper + digits
)

// body returns n generated characters. Tokens are always built at run time as
// prefix + body, so that no realistic token is contiguous in this repository.
func body(seed uint64, alphabet string, n int) string {
	r := rand.New(rand.NewPCG(seed, 1))
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.IntN(len(alphabet))]
	}
	return string(b)
}

func githubPAT() string { return "ghp_" + body(11, alnum, 36) }

// statelessToken returns an installation token in the form ghs_APPID_JWT.
func statelessToken(seed uint64) string {
	return "ghs_" + body(seed, digits, 7) + "_" + jwt(`{"iss":"github","n":"`+body(seed+1, alnum, 200)+`"}`)
}

// shapeless returns a literal secret that no pattern recognises.
func shapeless() string { return body(12, alnum, 24) }

func jwt(claims string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc([]byte(claims)) + "." + body(13, alnum+"-_", 43)
}

var testSalt = bytes.Repeat([]byte{7}, 32)

func inspect(value string, h classify.Hint) (classify.Token, bool) {
	return classify.NewInspector(testSalt).Inspect(value, h)
}

func mustInspect(t *testing.T, value string, h classify.Hint) classify.Token {
	t.Helper()
	tok, ok := inspect(value, h)
	if !ok {
		t.Fatal("not recognised as a credential")
	}
	return tok
}

// leaks reports whether text contains an 8-byte window of secret.
func leaks(text, secret string) bool {
	for i := 0; i+8 <= len(secret); i++ {
		if strings.Contains(text, secret[i:i+8]) {
			return true
		}
	}
	return false
}

// inspectsInTime fails the test when value takes so long that the cost cannot be linear.
func inspectsInTime(t *testing.T, name, value string, h classify.Hint) {
	t.Helper()
	const limit = time.Minute
	done := make(chan struct{})
	go func() {
		inspect(value, h)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("%s: %d bytes take more than %v", name, len(value), limit)
	}
}
