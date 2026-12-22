// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const ignoreFile = ".tokencensus-ignore.yml"

// ignoredRepo is a repository with one finding, HIGH because of its rule, that
// its ignore file accepts.
func ignoredRepo(t *testing.T) string {
	t.Helper()
	return tempDir(t, map[string]credentialFile{
		".env":     tokenFile(1, 0o600),
		ignoreFile: {"- rule: github-pat-classic\n  path: .env\n  key: GITHUB_TOKEN\n  reason: revoked\n", 0o644, 1},
	})
}

func TestCheckPassesWhatTheIgnoreFileAccepts(t *testing.T) {
	const failed = "check: FAIL · 1 violation (1 fail-on, 0 max-age, 0 world-readable, 0 not-inspected) · 1 finding"
	for name, tc := range map[string]struct {
		change func(repo string) // after the file was accepted
		flags  string
		code   int
		last   string
	}{
		"accepted":             {nil, "", 0, "check: PASS · 0 violations · 0 findings · 1 ignored"},
		"by every policy":      {nil, "--fail-on medium --max-age 1 --fail-world-readable", 0, "check: PASS · 0 violations · 0 findings · 1 ignored"},
		"turned off":           {nil, "--no-ignore", 2, failed},
		"of another provider":  {nil, "--providers aws", 0, "check: PASS · 0 violations · 0 findings"},
		"a new one next to it": {func(repo string) { write(t, repo, map[string]credentialFile{"b/.env": tokenFile(1, 0o600)}) }, "", 2, failed + " · 1 ignored"},
		"the file is broken": {
			func(repo string) {
				write(t, repo, map[string]credentialFile{ignoreFile: {"- rule: github-pat-classic\n", 0o644, 1}})
			}, "", 2,
			"check: FAIL · 2 violations (1 fail-on, 0 max-age, 0 world-readable, 1 not-inspected) · 1 finding · ignore file not valid (line 1) · 1 not inspected",
		},
	} {
		repo := ignoredRepo(t)
		if tc.change != nil {
			tc.change(repo)
		}
		e, stdout, stderr := testEnv(t)

		code := run(append([]string{"check", "--no-home", "--repo", repo}, strings.Fields(tc.flags)...), e)

		if code != tc.code || stderr.Len() != 0 || !strings.HasSuffix("\n"+stdout.String(), "\n"+tc.last+"\n") {
			t.Errorf("%s: exit %d, want %d and the last line %q, got %q, stderr %q", name, code, tc.code, tc.last, stdout, stderr)
		}
	}
}

func TestScanLeavesOutWhatTheIgnoreFileAccepts(t *testing.T) {
	repo := ignoredRepo(t)
	for name, tc := range map[string]struct {
		args   string
		holds  string
		hasKey bool // names the key of the accepted finding
	}{
		"scan":              {"scan", "0 findings · 1 ignored\n", false},
		"scan, turned off":  {"scan --no-ignore", "· 1 finding\n", true},
		"json":              {"scan -o json", `"ignore_reason": "revoked"`, true},
		"sarif":             {"scan -o sarif", `"results": []`, false},
		"triage, always on": {"triage", "1 step: ", true},
	} {
		e, stdout, stderr := testEnv(t)

		code := run(append(strings.Fields(tc.args), "--no-home", "--repo", repo), e)

		if code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), tc.holds) || strings.Contains(stdout.String(), "GITHUB_TOKEN") != tc.hasKey {
			t.Errorf("%s: exit %d, stderr %q, stdout %q", name, code, stderr, stdout)
		}
	}
}

func TestTheExportLeavesOutWhatTheIgnoreFileAccepts(t *testing.T) {
	repo := ignoredRepo(t)
	for flag, want := range map[string]string{"--no-ignore": "GITHUB_TOKEN", "--no-home": "[]"} {
		e, _, stderr := testEnv(t)
		export := filepath.Join(t.TempDir(), "export.json")

		code := run([]string{"scan", "--no-home", "--repo", repo, "--keyspan-export", export, flag}, e)

		if text, err := os.ReadFile(export); code != 0 || err != nil || !strings.Contains(string(text), want) {
			t.Errorf("%s: exit %d, stderr %q, %v, export %q", flag, code, stderr, err, text)
		}
	}
}

func TestAnAcceptedPlaceStillCountsForTheReuseOfTheOthers(t *testing.T) {
	repo := ignoredRepo(t)
	write(t, repo, map[string]credentialFile{"b/.env": tokenFile(1, 0o600)})
	e, stdout, _ := testEnv(t)

	run([]string{"scan", "--no-home", "--repo", repo}, e)

	if !strings.Contains(stdout.String(), "same credential found in 2 files") || !strings.Contains(stdout.String(), " · 1 finding · 1 ignored\n") {
		t.Errorf("the finding that is left does not say that its value is in two files: %q", stdout)
	}
}

func TestTheIgnoreFileWorksHoweverTheRepositoryIsNamed(t *testing.T) {
	repo := ignoredRepo(t)
	t.Chdir(filepath.Dir(repo))
	for _, name := range []string{repo, filepath.Base(repo), "./" + filepath.Base(repo) + "/", "../" + filepath.Base(filepath.Dir(repo)) + "/" + filepath.Base(repo)} {
		e, stdout, _ := testEnv(t)

		if code := run([]string{"check", "--no-home", "--repo", name}, e); code != 0 || !strings.Contains(stdout.String(), " · 1 ignored\n") {
			t.Errorf("--repo %s: exit %d, stdout %q", name, code, stdout)
		}
	}
}
