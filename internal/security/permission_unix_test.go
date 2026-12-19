// SPDX-License-Identifier: Apache-2.0

//go:build unix

package security_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Root can read every file, and tests run as root in the Docker image, so the
// binary runs as an ordinary user here.
func TestWhatCannotBeReadIsReportedAndDoesNotFailTheScan(t *testing.T) {
	const nobody = 65534
	f := emptyFixture(t, 1)
	for _, name := range []string{"home/.env", "home/.npmrc", "repo/.env", "repo/locked/.env"} {
		f.files[name] = "GITHUB_TOKEN=" + f.token("github-pat-classic") + "\n"
	}
	f.write(t)
	f.commit(t)
	for path, mode := range map[string]os.FileMode{
		filepath.Dir(binary): 0o755, filepath.Dir(f.dir): 0o755, f.dir: 0o755,
		filepath.Join(f.dir, "home/.npmrc"): 0, filepath.Join(f.dir, "repo/locked"): 0,
		filepath.Join(f.dir, "repo/.env"): 0o644,
	} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(f.dir, "repo/locked"), 0o700) })
	run := func(args ...string) result {
		cmd := exec.Command(binary, append(args, "--home", "home", "--repo", "repo")...)
		cmd.Dir = f.dir
		if os.Geteuid() == 0 {
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobody, Gid: nobody}}
		}
		r := execute(t, cmd)
		f.assertInert(t, args[0], f.leaks(), r)
		return r
	}

	scan := run("scan", "-o", "json")
	check := run("check")

	if scan.code != 0 || scan.stderr != "" {
		t.Fatalf("exit %d, %d bytes of stderr", scan.code, len(scan.stderr))
	}
	report := decode[scanJSON](t, scan.stdout)
	var found, skipped []string
	for _, item := range report.Findings {
		found = append(found, item.Path)
	}
	for _, skip := range report.Skipped {
		skipped = append(skipped, skip.Path+" "+skip.Reason)
	}
	assertSame(t, "findings", found, []string{"~/.env", "repo/.env"})
	assertSame(t, "not inspected", skipped, []string{"~/.npmrc permission_denied", "repo/locked permission_denied"})
	if check.code != 2 || !strings.HasSuffix(check.stdout, " · 2 findings · 2 not inspected\n") {
		t.Errorf("check: exit %d, or it does not say that 2 paths were not inspected", check.code)
	}
}
