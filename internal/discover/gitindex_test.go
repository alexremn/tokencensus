// SPDX-License-Identifier: Apache-2.0

package discover_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/alexremn/tokencensus/internal/discover"
	"github.com/alexremn/tokencensus/internal/finding"
)

// envFile returns a file with one credential.
func envFile() string { return "GITHUB_TOKEN=" + githubPAT() + "\n" }

// gitStates scans dir as a repository and returns the state of each file.
func gitStates(t *testing.T, dir string) map[string]finding.Git {
	t.Helper()
	states := map[string]finding.Git{}
	for _, f := range scan(t, repoOptions(dir)).Findings {
		states[f.Path] = f.Git
	}
	return states
}

func assertStates(t *testing.T, dir string, want map[string]finding.Git) {
	t.Helper()
	got := gitStates(t, dir)
	if len(got) != len(want) {
		t.Errorf("%d files with findings, want %d", len(got), len(want))
	}
	for path, state := range want {
		if got[path] != state {
			t.Errorf("%s is %q, want %q", path, got[path], state)
		}
	}
}

// repository returns a repository with tracked files of several name lengths,
// because index entries are padded by the length of the name.
func repository(t *testing.T, initArgs ...string) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, append([]string{"init", "-q"}, initArgs...)...)
	write(t, dir, tree{
		".env": envFile(), ".env.a": envFile(), ".env.local": envFile(), "a/.env": envFile(), "a/b/.env.production": envFile(), "z/.env": envFile(),
		"a/one": "", "a/three": "", "a/b/c": "", "m": "",
	})
	git(t, dir, "add", ".env", ".env.local", "a", "m")
	return dir
}

func wantStates(tracked finding.Git, untracked finding.Git) map[string]finding.Git {
	return map[string]finding.Git{
		".env": tracked, ".env.a": untracked, ".env.local": tracked, "a/.env": tracked, "a/b/.env.production": tracked, "z/.env": untracked,
	}
}

func TestStagedAndCommittedFilesAreTracked(t *testing.T) {
	dir := repository(t)
	assertStates(t, dir, wantStates(finding.GitTracked, finding.GitUntracked))
	git(t, dir, "commit", "-q", "-m", "x")
	assertStates(t, dir, wantStates(finding.GitTracked, finding.GitUntracked))
}

func TestFilesOutsideARepositoryHaveNoGitState(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, tree{".env": envFile()})
	assertStates(t, dir, map[string]finding.Git{".env": finding.GitNone})
}

func TestNothingIsTrackedInARepositoryWithoutAnIndex(t *testing.T) {
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	write(t, dir, tree{".env": envFile()})
	assertStates(t, dir, map[string]finding.Git{".env": finding.GitUntracked})
}

func TestIndexVersions3And4AreRead(t *testing.T) {
	dir := repository(t)
	git(t, dir, "update-index", "--index-version", "4")
	assertIndexVersion(t, dir, 4)
	assertStates(t, dir, wantStates(finding.GitTracked, finding.GitUntracked))

	dir = repository(t)
	git(t, dir, "add", "--intent-to-add", ".env.a")
	assertIndexVersion(t, dir, 3)
	// The name is in the index, but the content was never added.
	assertStates(t, dir, wantStates(finding.GitTracked, finding.GitUntracked))
	git(t, dir, "update-index", "--index-version", "4")
	assertStates(t, dir, wantStates(finding.GitTracked, finding.GitUntracked))

	git(t, dir, "add", ".env.a")
	want := wantStates(finding.GitTracked, finding.GitUntracked)
	want[".env.a"] = finding.GitTracked
	assertStates(t, dir, want)
}

func assertIndexVersion(t *testing.T, dir string, want byte) {
	t.Helper()
	index, err := os.ReadFile(filepath.Join(dir, ".git", "index"))
	if err != nil || index[7] != want {
		t.Fatalf("index version %d, want %d (%v)", index[7], want, err)
	}
}

func TestALinkedWorktreeHasItsOwnIndex(t *testing.T) {
	for format, want := range map[string]map[string]finding.Git{
		"sha1":   wantStates(finding.GitTracked, finding.GitUntracked),
		"sha256": wantStates(finding.GitUnknown, finding.GitUnknown),
	} {
		main := repository(t, "--object-format="+format)
		assertStates(t, main, want)
		git(t, main, "commit", "-q", "-m", "x")
		linked := filepath.Join(t.TempDir(), "linked")
		git(t, main, "worktree", "add", "-q", linked)
		write(t, linked, tree{".env.a": envFile(), "z/.env": envFile()})
		assertStates(t, linked, want)
	}
}

func TestAnIndexThatCannotBeUnderstoodGivesUnknown(t *testing.T) {
	unknown := wantStates(finding.GitUnknown, finding.GitUnknown)
	for name, change := range map[string]func(index []byte) []byte{
		"truncated header": func(b []byte) []byte { return b[:8] },
		"truncated entry":  func(b []byte) []byte { return b[:40] },
		"empty":            func([]byte) []byte { return nil },
		"wrong magic":      func(b []byte) []byte { return append([]byte("XXXX"), b[4:]...) },
		"unknown version":  func(b []byte) []byte { b[7] = 5; return b },
		"name without end": func(b []byte) []byte { return append(b[:12+62], make32KiB('a')...) },
	} {
		dir := repository(t)
		path := filepath.Join(dir, ".git", "index")
		index, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, change(index), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Run(name, func(t *testing.T) { assertStates(t, dir, unknown) })
	}

	dir := repository(t)
	git(t, dir, "update-index", "--split-index")
	assertStates(t, dir, unknown)

	dir = t.TempDir()
	write(t, dir, tree{".git": "not a pointer", ".env": envFile()})
	assertStates(t, dir, map[string]finding.Git{".env": finding.GitUnknown})
}

func make32KiB(c byte) []byte {
	b := make([]byte, 32<<10)
	for i := range b {
		b[i] = c
	}
	return b
}

func TestAnIndexThatEndsTooEarlyStillProvesWhatItLists(t *testing.T) {
	dir := repository(t)
	path := filepath.Join(dir, ".git", "index")
	index, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, index[:12+72+20], 0o600); err != nil { // header, ".env", part of the next
		t.Fatal(err)
	}
	want := wantStates(finding.GitUnknown, finding.GitUnknown)
	want[".env"] = finding.GitTracked
	assertStates(t, dir, want)
}

func TestAHomeFileLinkedIntoARepositoryIsTracked(t *testing.T) {
	dotfiles, home := t.TempDir(), t.TempDir()
	git(t, dotfiles, "init", "-q")
	write(t, dotfiles, tree{"npmrc": "//h/:_authToken=" + shapeless()})
	git(t, dotfiles, "add", "npmrc")
	if err := os.Symlink(filepath.Join(dotfiles, "npmrc"), filepath.Join(home, ".npmrc")); err != nil {
		t.Fatal(err)
	}
	if f := one(t, scan(t, discover.Options{Home: home})); f.Git != finding.GitTracked {
		t.Errorf("git state %s", f.Git)
	}
}

func TestASubdirectoryFindsTheRepositoryAboveIt(t *testing.T) {
	dir := repository(t)
	assertStates(t, filepath.Join(dir, "a"), map[string]finding.Git{".env": finding.GitTracked, "b/.env.production": finding.GitTracked})
	assertStates(t, filepath.Join(dir, "z"), map[string]finding.Git{".env": finding.GitUntracked})
}

func TestANestedRepositoryDecidesForItsOwnFiles(t *testing.T) {
	dir := repository(t)
	git(t, filepath.Join(dir, "z"), "init", "-q")
	git(t, filepath.Join(dir, "z"), "add", ".env")
	want := wantStates(finding.GitTracked, finding.GitUntracked)
	want["z/.env"] = finding.GitTracked
	assertStates(t, dir, want)
}
