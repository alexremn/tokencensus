// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// assertNoTemporaryExport fails when the directory still holds the file in which
// an export is prepared.
func assertNoTemporaryExport(t *testing.T, what, dir string) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(dir, ".tokencensus-export-*"))
	if err != nil || len(left) > 0 {
		t.Errorf("%s: %d temporary files are left, %v", what, len(left), err)
	}
}

func link(t *testing.T, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

func TestAnExportThatCannotBeWrittenIsRefusedBeforeAnythingIsPrinted(t *testing.T) {
	base := tempDir(t, map[string]credentialFile{
		"repo/.env": tokenFile(1, 0o600), "outside/kept": {"known content", 0o600, 1}, "directory/x": {"", 0o600, 1},
	})
	t.Chdir(base)
	link(t, filepath.Join("..", "outside", "kept"), "repo/linked.json")
	link(t, "nowhere", "dangling.json")
	link(t, filepath.Join("..", "outside"), "repo/out")
	link(t, "repo", "other-name")
	for name, export := range map[string]string{
		"a link to a file":                     "repo/linked.json",
		"a link to nothing":                    "dangling.json",
		"a directory":                          "directory",
		"a device":                             os.DevNull,
		"an empty path":                        "",
		"no such directory":                    "missing/export.json",
		"a file as the directory":              "outside/kept/export.json",
		"a trailing slash":                     "directory/",
		"out of the repository by a link":      "repo/out/export.json",
		"the same, absolute":                   filepath.Join(base, "repo", "out", "export.json"),
		"the same, by another name of the dir": "other-name/out/export.json",
	} {
		e, stdout, stderr := testEnv(t)

		code := run([]string{"scan", "--no-home", "--repo", "repo", "--keyspan-export", export}, e)

		if code != 1 || stdout.Len() != 0 || !isOneErrorLine(stderr.String()) ||
			!strings.HasPrefix(stderr.String(), "tokencensus: --keyspan-export: cannot write the file: ") {
			t.Errorf("%s: exit %d, %d bytes of stdout, stderr %q", name, code, stdout.Len(), stderr)
		}
		for _, dir := range []string{".", "repo", "outside", "directory"} {
			assertNoTemporaryExport(t, name, dir)
		}
	}
	if kept, err := os.ReadFile("outside/kept"); err != nil || string(kept) != "known content" {
		t.Errorf("the target of the link was changed, %v", err)
	}
	if entries, err := os.ReadDir("outside"); err != nil || len(entries) != 1 {
		t.Errorf("a file was created outside the repository, %v", err)
	}
}

func TestTheReasonOfARefusedExportIsTheRightOne(t *testing.T) {
	base := tempDir(t, map[string]credentialFile{
		"work/repo/.env": tokenFile(1, 0o600), "work/inside/kept": {"", 0o600, 1}, "outside/kept": {"", 0o600, 1},
	})
	t.Chdir(filepath.Join(base, "work"))
	link(t, filepath.Join("..", "inside"), "repo/out")
	link(t, filepath.Join("..", "outside"), "away")
	const (
		leaves = "the path leaves the current directory or a scanned repository through a link"
		noName = "the path must end with the name of a file"
	)
	for export, want := range map[string]string{
		"repo/missing/x.json": "no such file or directory",
		"repo/.env/x.json":    "not a directory",
		"repo/out/x.json":     leaves,
		"repo/out":            "the path exists and is not a regular file",
		"":                    noName,
		"new/":                noName,
		"inside/":             noName,
		".":                   noName,
		"inside/..":           noName,
		// The checkout of a pull request, in which another directory is scanned.
		"away/x.json": leaves,
		filepath.Join(base, "work", "away", "x.json"): leaves,
	} {
		e, _, stderr := testEnv(t)

		run([]string{"scan", "--no-home", "--repo", "repo", "--keyspan-export", export}, e)

		if stderr.String() != "tokencensus: --keyspan-export: cannot write the file: "+want+"\n" {
			t.Errorf("%s: stderr %q, want %q", export, stderr, want)
		}
	}
}

// A path that does not lead through the current directory is the user's choice,
// whatever its links: /tmp is one on macOS.
func TestAnExportMayFollowLinksOutsideTheCurrentDirectory(t *testing.T) {
	base := tempDir(t, map[string]credentialFile{"work/repo/.env": tokenFile(1, 0o600), "real/kept": {"", 0o600, 1}})
	t.Chdir(filepath.Join(base, "work"))
	link(t, "real", filepath.Join(base, "tmp"))
	for _, export := range []string{filepath.Join(base, "tmp", "a.json"), "../tmp/b.json"} {
		e, _, stderr := testEnv(t)

		code := run([]string{"scan", "--no-home", "--repo", "repo", "--keyspan-export", export}, e)

		if _, err := os.Stat(filepath.Join(base, "real", filepath.Base(export))); code != 0 || err != nil {
			t.Errorf("%s: exit %d, stderr %q, %v", filepath.Base(export), code, stderr, err)
		}
	}
}

func TestAnExportReplacesAFileAndHasMode0600(t *testing.T) {
	t.Chdir(tempDir(t, map[string]credentialFile{"repo/.env": tokenFile(1, 0o600), "repo/old.json": {"old", 0o644, 1}}))
	link(t, "repo", "a-link-of-the-user")
	if err := os.Mkdir("repo/real", 0o755); err != nil {
		t.Fatal(err)
	}
	link(t, "real", "repo/inside")
	for name, tc := range map[string]struct{ export, written string }{
		"an existing file":                      {"repo/old.json", "repo/old.json"},
		"a link of the user above the path":     {"a-link-of-the-user/new.json", "repo/new.json"},
		"a link that stays in the repository":   {"repo/inside/new.json", "repo/real/new.json"},
		"a directory outside every source root": {"new.json", "new.json"},
	} {
		e, stdout, stderr := testEnv(t)

		code := run([]string{"scan", "--no-home", "--repo", "repo", "--keyspan-export", tc.export}, e)

		if code != 0 || stdout.Len() == 0 {
			t.Errorf("%s: exit %d, stderr %q", name, code, stderr)
			continue
		}
		info, err := os.Lstat(tc.written)
		if err != nil || info.Mode() != 0o600 {
			t.Errorf("%s: %v, %v", name, info, err)
		}
		if raw, err := os.ReadFile(tc.written); err != nil || !strings.Contains(string(raw), "github-pat-classic") {
			t.Errorf("%s: the file does not hold the export, %v", name, err)
		}
		assertNoTemporaryExport(t, name, filepath.Dir(tc.written))
	}
}

func TestAFailedScanLeavesNoExport(t *testing.T) {
	dir := t.TempDir()
	e, _, _ := testEnv(t)
	e.newSalt = func() []byte { panic("the scan fails") }

	code := run([]string{"scan", "--keyspan-export", filepath.Join(dir, "export.json")}, e)

	if entries, err := os.ReadDir(dir); code != 1 || err != nil || len(entries) > 0 {
		t.Errorf("exit %d, want 1, and %d files are left, %v", code, len(entries), err)
	}
}
