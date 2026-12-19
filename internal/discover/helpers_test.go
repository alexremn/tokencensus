// SPDX-License-Identifier: Apache-2.0

package discover_test

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alexremn/tokencensus/internal/classify"
	"github.com/alexremn/tokencensus/internal/discover"
	"github.com/alexremn/tokencensus/internal/finding"
)

const (
	letters  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	alnum    = letters + "0123456789"
	base32   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	base64Al = alnum + "+/"
)

// planted holds the secret part of every secret the tests generated. scan
// checks every Result against all of them.
var planted []string

// body returns n generated characters and remembers them as secret. Tokens are
// always built at run time as prefix + body, so that no realistic token is
// contiguous in this repository.
func body(alphabet string, n int) string {
	r := rand.New(rand.NewPCG(uint64(len(planted)), 2))
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.IntN(len(alphabet))]
	}
	planted = append(planted, string(b))
	return string(b)
}

func githubPAT() string    { return "ghp_" + body(alnum, 36) }
func anthropicKey() string { return "sk-ant-" + "api03-" + body(alnum, 60) }
func awsKeyID() string     { return "AKIA" + body(base32, 16) }

// shapeless returns a literal secret that no pattern recognises.
func shapeless() string { return body(alnum, 24) }

func jwt(claims string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc([]byte(claims)) + "." + body(alnum, 43)
}

const (
	pemHeader = "-----BEGIN " + "PRIVATE KEY-----"
	pemFooter = "-----END " + "PRIVATE KEY-----"

	certHeader = "-----BEGIN " + "CERTIFICATE-----"
	certFooter = "-----END " + "CERTIFICATE-----"
)

// pemKey returns a private key of several lines, separated by eol.
func pemKey(eol string) string {
	lines := []string{pemHeader}
	for range 12 {
		lines = append(lines, body(base64Al, 64))
	}
	return strings.Join(append(lines, pemFooter), eol)
}

// tree maps slash-separated paths to file contents.
type tree map[string]string

func write(t *testing.T, dir string, files tree) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// scan runs discover.Scan and fails when the result holds a part of any secret
// the tests generated.
func scan(t *testing.T, o discover.Options) discover.Result {
	t.Helper()
	res := scanUnchecked(o)
	assertNoSecretIn(t, fmt.Sprintf("%+v", res))
	return res
}

func scanUnchecked(o discover.Options) discover.Result {
	o.Inspector = classify.NewInspector(bytes.Repeat([]byte{7}, 32))
	return discover.Scan(o)
}

func assertNoSecretIn(t *testing.T, text string) {
	t.Helper()
	for n, secret := range planted {
		for i := 0; i+8 <= len(secret); i++ {
			if strings.Contains(text, secret[i:i+8]) {
				t.Errorf("the result holds a part of generated secret number %d", n)
				break
			}
		}
	}
}

func scanHome(t *testing.T, files tree) discover.Result {
	t.Helper()
	home := t.TempDir()
	write(t, home, files)
	return scan(t, discover.Options{Home: home})
}

// scanRepo scans files as a repository the user called ".", with the CI group.
func scanRepo(t *testing.T, files tree) discover.Result {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, files)
	return scan(t, repoOptions(dir))
}

func repoOptions(dir string) discover.Options {
	return discover.Options{Repos: []discover.Repo{{Dir: dir, Label: "."}}, CI: true}
}

// describe writes a finding as "path:line key | rule | tool group | class provider".
func describe(f finding.Finding) string {
	class := string(f.Class)
	if class == "" {
		class = "-"
	}
	return fmt.Sprintf("%s:%d %s | %s | %s %s | %s %s", f.Path, f.Line, f.Key, f.Rule, f.Tool, f.Group, class, f.Provider)
}

// assertFindings compares all findings, in order, with one line of want each.
func assertFindings(t *testing.T, res discover.Result, want ...string) {
	t.Helper()
	var got []string
	for _, f := range res.Findings {
		got = append(got, describe(f))
		if isHome := strings.HasPrefix(f.Path, "~/"); isHome != (f.Scope == finding.ScopeHome) {
			t.Errorf("%s has scope %q", f.Path, f.Scope)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("findings:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// assertSkipped compares all skips. A path that starts with "~" must have the
// scope of the home directory, and any other that of a repository.
func assertSkipped(t *testing.T, res discover.Result, want ...finding.Skip) {
	t.Helper()
	for i := range want {
		want[i].Scope = finding.ScopeRepo
		if strings.HasPrefix(want[i].Path, "~") {
			want[i].Scope = finding.ScopeHome
		}
	}
	if !slices.Equal(res.Skipped, want) {
		t.Errorf("skipped %v, want %v", res.Skipped, want)
	}
}

// one returns the only finding.
func one(t *testing.T, res discover.Result) finding.Finding {
	t.Helper()
	if len(res.Findings) != 1 {
		t.Fatalf("%d findings, want 1", len(res.Findings))
	}
	return res.Findings[0]
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{
		"-c", "init.defaultBranch=main", "-c", "user.name=t", "-c", "user.email=t@example.com",
	}, args...)...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}
