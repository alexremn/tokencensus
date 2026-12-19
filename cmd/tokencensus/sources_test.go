// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// credentialFile is a fixture file: its content, mode and age at the fixed clock of testEnv.
type credentialFile struct {
	content string
	mode    os.FileMode
	days    int
}

// write creates files below dir, with exact modes and modification times.
func write(t *testing.T, dir string, files map[string]credentialFile) {
	t.Helper()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for name, f := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(f.content), f.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, f.mode); err != nil {
			t.Fatal(err)
		}
		written := now.AddDate(0, 0, -f.days)
		if err := os.Chtimes(path, written, written); err != nil {
			t.Fatal(err)
		}
	}
}

// tokenFile holds a classic GitHub token: base 4, HIGH on its own.
func tokenFile(days int, mode os.FileMode) credentialFile {
	token, _ := canary()
	return credentialFile{"GITHUB_TOKEN=" + token + "\n", mode, days}
}

func anthropicFile() credentialFile {
	_, body := canary()
	return credentialFile{"ANTHROPIC_API_KEY=sk-ant-" + "api03-" + body + "\n", 0o600, 1}
}

var writeAllWorkflow = credentialFile{"on: push\npermissions: write-all\njobs: {a: {runs-on: ubuntu-latest}}\n", 0o644, 1}

const workflowPath = ".github/workflows/ci.yml"

// tempDir returns a directory with the given files.
func tempDir(t *testing.T, files map[string]credentialFile) string {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, files)
	return dir
}

func TestTheHomeDirectoryIsTheDefaultSource(t *testing.T) {
	e, stdout, stderr := testEnv(t)
	home, _ := e.homeDir()
	write(t, home, map[string]credentialFile{".env": tokenFile(1, 0o600)})

	for _, args := range [][]string{{"scan"}, {"scan", "--home", "~"}, {"scan", "--home=" + home}, {"scan", "--home", home, "--no-home=false"}} {
		stdout.Reset()
		if code := run(args, e); code != 0 || stderr.Len() != 0 {
			t.Fatalf("%v: exit %d, stderr %q", args, code, stderr)
		}
		if !strings.Contains(stdout.String(), "~/.env:1") {
			t.Errorf("%v: the token in the home directory is not reported", args)
		}
		if strings.Contains(stdout.String(), home) {
			t.Errorf("%v: the path of the home directory is shown", args)
		}
	}
}

func TestATildePathIsExpanded(t *testing.T) {
	e, stdout, _ := testEnv(t)
	home, _ := e.homeDir()
	write(t, home, map[string]credentialFile{"other/.env": tokenFile(1, 0o600)})

	code := run([]string{"scan", "--home", "~/other"}, e)

	if code != 0 || !strings.Contains(stdout.String(), "~/.env:1") || strings.Contains(stdout.String(), home) {
		t.Errorf("exit %d, or the token is not shown as ~/.env", code)
	}
}

func TestRepoPathsAreShownAsTheUserWroteThem(t *testing.T) {
	dir := tempDir(t, map[string]credentialFile{"services/api/.env": tokenFile(1, 0o600)})
	t.Chdir(dir)
	for arg, want := range map[string]string{
		".":               " services/api/.env:1 ",
		"./services/api/": " services/api/.env:1 ",
		"services":        " services/api/.env:1 ",
		dir:               " " + dir + "/services/api/.env:1 ",
	} {
		e, stdout, _ := testEnv(t)

		code := run([]string{"scan", "--no-home", "--repo", arg}, e)

		if code != 0 || !strings.Contains(stdout.String(), want) {
			t.Errorf("--repo %s: exit %d, or the path is not shown as %q", arg, code, want)
		}
	}
}

func TestSeveralReposAreScanned(t *testing.T) {
	t.Chdir(tempDir(t, map[string]credentialFile{"a,b/.env": tokenFile(1, 0o600), "c/.env": anthropicFile()}))
	e, stdout, _ := testEnv(t)

	code := run([]string{"scan", "--no-home", "--repo", "a,b", "--repo", "c"}, e)

	if code != 0 || !strings.Contains(stdout.String(), " a,b/.env:1 ") || !strings.Contains(stdout.String(), " c/.env:1 ") {
		t.Errorf("exit %d, or a repository is missing from the report", code)
	}
}

func TestInvalidSourcesAreUsageErrors(t *testing.T) {
	dir := tempDir(t, map[string]credentialFile{"file": {"x", 0o600, 1}})
	missing := filepath.Join(dir, "missing")
	for _, command := range []string{"scan", "triage", "check"} {
		for name, tc := range map[string]struct {
			args []string
			want string // part of the message
		}{
			"home and no home":     {[]string{"--home", dir, "--no-home", "--repo", dir}, "--home and --no-home"},
			"nothing to scan":      {[]string{"--no-home"}, "--repo"},
			"home is missing":      {[]string{"--home", missing}, "--home"},
			"home is a file":       {[]string{"--home", filepath.Join(dir, "file")}, "--home"},
			"home is empty":        {[]string{"--home", ""}, "--home"},
			"repo is missing":      {[]string{"--repo", dir, "--repo", missing}, "--repo"},
			"repo is a file":       {[]string{"--repo", filepath.Join(dir, "file")}, "--repo"},
			"repo is empty":        {[]string{"--repo", ""}, "--repo"},
			"unknown provider":     {[]string{"--providers", "github,nonsense"}, "anthropic, aws, github"},
			"positional argument":  {[]string{"extra"}, "this command takes no arguments"},
			"no provider":          {[]string{"--providers", ""}, "--providers must name at least one provider"},
			"malformed CI setting": {[]string{"--ci=perhaps"}, "invalid value for --ci\n"},
		} {
			e, stdout, stderr := testEnv(t)

			code := run(append([]string{command}, tc.args...), e)

			if code != 1 || stdout.Len() != 0 || !isOneErrorLine(stderr.String()) || !strings.Contains(stderr.String(), tc.want) {
				t.Errorf("%s, %s: exit %d, %d bytes of stdout, stderr %q", command, name, code, stdout.Len(), stderr)
			}
			if strings.Contains(stderr.String(), missing) || strings.Contains(stderr.String(), "nonsense") {
				t.Errorf("%s, %s: the bad value is echoed", command, name)
			}
		}
	}
}

func TestAnUnknownHomeDirectoryIsAnError(t *testing.T) {
	e, _, stderr := testEnv(t)
	e.homeDir = func() (string, error) { return "", os.ErrNotExist }

	want := "tokencensus: the home directory is unknown: set HOME, or pass --home or --no-home\n"
	if code := run([]string{"scan"}, e); code != 1 || stderr.String() != want {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
	if code := run([]string{"scan", "--no-home", "--repo", t.TempDir()}, e); code != 0 {
		t.Errorf("exit %d without the home scanners, want 0", code)
	}
}

func TestProvidersKeepsOnlyTheNamedProviders(t *testing.T) {
	t.Chdir(tempDir(t, map[string]credentialFile{
		"a/.env": tokenFile(1, 0o600), "b/.env": anthropicFile(),
		"c/.env": {"AWS_SECRET_ACCESS_KEY=" + strings.Repeat("aB3dE6gH", 5) + "\n", 0o600, 1},
	}))
	for _, filter := range [][]string{
		{"--providers", "anthropic,github"}, {"--providers", "anthropic", "--providers", "github"},
	} {
		e, stdout, _ := testEnv(t)

		code := run(append([]string{"scan", "--no-home", "--repo", "."}, filter...), e)

		out := stdout.String()
		if code != 0 || !strings.Contains(out, " a/.env:1 ") || !strings.Contains(out, " b/.env:1 ") || strings.Contains(out, "c/.env") {
			t.Errorf("%v: exit %d, or the report does not hold exactly the two providers", filter, code)
		}
	}
}

// A repeat in another provider's file must still count, so the filter comes last.
func TestReuseIsCountedBeforeTheProviderFilter(t *testing.T) {
	secret := strings.Repeat("aB3dE6gH", 5)
	t.Chdir(tempDir(t, map[string]credentialFile{
		"a/.env": {"AWS_SECRET_ACCESS_KEY=" + secret + "\n", 0o600, 1},
		"b/.env": {"DB_PASSWORD=" + secret + "\n", 0o600, 1},
	}))
	e, stdout, _ := testEnv(t)

	run([]string{"scan", "--no-home", "--repo", ".", "--providers", "aws"}, e)

	if out := stdout.String(); !strings.Contains(out, "same credential found in 2 files") || strings.Contains(out, "b/.env") {
		t.Error("the second location is not counted, or is shown")
	}
}
