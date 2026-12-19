// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckAppliesThePolicy(t *testing.T) {
	high := map[string]credentialFile{".env": tokenFile(1, 0o600)}
	stale := map[string]credentialFile{".env": anthropicFile()}
	stale[".env"] = credentialFile{stale[".env"].content, 0o600, 100} // 3 points, 1 for its age in no policy of its own
	readable := map[string]credentialFile{".env": {anthropicFile().content, 0o644, 1}}
	for name, tc := range map[string]struct {
		files map[string]credentialFile
		flags string
		code  int
		last  string
	}{
		"nothing found":                  {nil, "", 0, "check: PASS · 0 violations · 0 findings"},
		"high, default policy":           {high, "", 2, "check: FAIL · 1 violation (1 fail-on, 0 max-age, 0 world-readable, 0 not-inspected) · 1 finding"},
		"high, policy critical":          {high, "--fail-on critical", 0, "check: PASS · 0 violations · 1 finding"},
		"high, policy in capitals":       {high, "--fail-on HIGH", 2, "check: FAIL · 1 violation (1 fail-on, 0 max-age, 0 world-readable, 0 not-inspected) · 1 finding"},
		"medium, default policy":         {map[string]credentialFile{".env": anthropicFile()}, "", 0, "check: PASS · 0 violations · 1 finding"},
		"medium, policy medium":          {map[string]credentialFile{".env": anthropicFile()}, "--fail-on medium", 2, "check: FAIL · 1 violation (1 fail-on, 0 max-age, 0 world-readable, 0 not-inspected) · 1 finding"},
		"100 days, limit 90":             {stale, "--fail-on critical --max-age 90", 2, "check: FAIL · 1 violation (0 fail-on, 1 max-age, 0 world-readable, 0 not-inspected) · 1 finding"},
		"100 days, limit 100":            {stale, "--fail-on critical --max-age 100", 0, "check: PASS · 0 violations · 1 finding"},
		"100 days, no limit":             {stale, "--fail-on critical --max-age 0", 0, "check: PASS · 0 violations · 1 finding"},
		"world-readable, not asked":      {readable, "--fail-on critical", 0, "check: PASS · 0 violations · 1 finding"},
		"world-readable, not allowed":    {readable, "--fail-on critical --fail-world-readable", 2, "check: FAIL · 1 violation (0 fail-on, 0 max-age, 1 world-readable, 0 not-inspected) · 1 finding"},
		"the violation is filtered away": {high, "--providers aws", 0, "check: PASS · 0 violations · 0 findings"},
	} {
		e, stdout, stderr := testEnv(t)
		home, _ := e.homeDir()
		write(t, home, tc.files)

		code := run(append([]string{"check"}, strings.Fields(tc.flags)...), e)

		if code != tc.code || stderr.Len() != 0 || !strings.HasSuffix("\n"+stdout.String(), "\n"+tc.last+"\n") {
			t.Errorf("%s: exit %d, stderr %q, want exit %d and the last line %q", name, code, stderr, tc.code, tc.last)
		}
	}
}

func TestTheDefaultPolicyPassesWhatIsOnlyAPossibleSecret(t *testing.T) {
	_, random := canary() // has capitals, small letters and digits
	const hex = "5d41402abc4b2a76b9719d911017c592"
	for name, tc := range map[string]struct {
		files map[string]string
		code  int
		last  string
	}{
		"harmless values": {map[string]string{
			".env": "CACHE_KEY=v1-deps-" + hex + "\nPUSHER_KEY=" + hex[:20] + "\nFIGMA_FILE_KEY=" + random[:22] + "\n" +
				"PRIMARY_KEY=550e8400-e29b-41d4-a716-446655440000\nS3_KEY=uploads/2026/" + hex + ".png\n",
			".mcp.json": `{"mcpServers":{"a":{"command":"x","env":{"cacheKey":"v2-` + hex + `","fileKey":"` + random[2:24] + `"}}}}`,
		}, 0, "check: PASS · 0 violations · 5 findings"},
		"one value in two files": {
			map[string]string{".env": "DATADOG_KEY=" + hex + "\n", "b/.env": "DATADOG_KEY=" + hex + "\n"},
			0, "check: PASS · 0 violations · 2 findings",
		},
		"the name of a secret": {
			map[string]string{".env": "DATADOG_API_KEY=" + hex + "\n"},
			2, "check: FAIL · 1 violation (1 fail-on, 0 max-age, 0 world-readable, 0 not-inspected) · 1 finding",
		},
	} {
		files := map[string]credentialFile{}
		for path, text := range tc.files {
			files[path] = credentialFile{text, 0o644, 1}
		}
		repo := tempDir(t, files)
		for _, args := range [][]string{{"init", "-q"}, {"add", "."}} {
			if out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
				t.Fatalf("git %s: %v, %s", args[0], err, out)
			}
		}
		e, stdout, stderr := testEnv(t)

		code := run([]string{"check", "--no-home", "--repo", repo, "--fail-on", "high"}, e)

		if code != tc.code || stderr.Len() != 0 || !strings.HasSuffix("\n"+stdout.String(), "\n"+tc.last+"\n") {
			t.Errorf("%s: exit %d, want %d and the last line %q, got %q", name, code, tc.code, tc.last, stdout)
		}
	}
}

func TestAnInvalidPolicyIsRefused(t *testing.T) {
	for name, tc := range map[string]struct{ flag, want string }{
		"low":               {"--fail-on=low", "critical, high, medium"},
		"empty":             {"--fail-on=", "critical, high, medium"},
		"negative age":      {"--max-age=-1", "--max-age"},
		"age with a unit":   {"--max-age=90d", "--max-age"},
		"age too large":     {"--max-age=99999999999999999999", "--max-age"},
		"readable, unknown": {"--fail-world-readable=perhaps", "--fail-world-readable"},
	} {
		e, stdout, stderr := testEnv(t)

		code := run([]string{"check", tc.flag}, e)

		if code != 1 || stdout.Len() != 0 || !isOneErrorLine(stderr.String()) || !strings.Contains(stderr.String(), tc.want) {
			t.Errorf("%s: exit %d, stderr %q", name, code, stderr)
		}
	}
}

func TestAnErrorWinsOverAViolation(t *testing.T) {
	e, _, stderr := testEnv(t)
	home, _ := e.homeDir()
	write(t, home, map[string]credentialFile{".env": tokenFile(1, 0o600)})

	if code := run([]string{"check", "--repo", "missing"}, e); code != 1 || !isOneErrorLine(stderr.String()) {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}

func TestASkippedPathIsCountedButIsNoViolation(t *testing.T) {
	e, stdout, _ := testEnv(t)
	home, _ := e.homeDir()
	write(t, home, map[string]credentialFile{".npmrc/x": {"", 0o600, 1}}) // a directory with the name of a credential file

	code := run([]string{"check"}, e)

	if code != 0 || !strings.HasSuffix(stdout.String(), "\ncheck: PASS · 0 violations · 0 findings · 1 not inspected\n") {
		t.Errorf("exit %d, stdout %q", code, stdout)
	}
}

func TestARepositoryThatWasNotFullyInspectedFailsCheck(t *testing.T) {
	outside := tempDir(t, map[string]credentialFile{"credentials": tokenFile(1, 0o600)})
	for name, tc := range map[string]struct {
		files map[string]credentialFile
		link  string // target of repo/.env
		code  int
		last  string
	}{
		"a config that is not JSON": {
			map[string]credentialFile{".mcp.json": {"{not json", 0o644, 1}}, "", 2,
			"check: FAIL · 1 violation (0 fail-on, 0 max-age, 0 world-readable, 1 not-inspected) · 0 findings · 1 not inspected",
		},
		"a link that leaves it":   {nil, filepath.Join(outside, "credentials"), 0, "check: PASS · 0 violations · 0 findings · 1 not inspected"},
		"the same, to nothing":    {nil, filepath.Join(outside, "missing"), 0, "check: PASS · 0 violations · 0 findings · 1 not inspected"},
		"a link to nothing in it": {nil, "missing", 0, "check: PASS · 0 violations · 0 findings"},
		"a link to a file inside it": {
			map[string]credentialFile{"config/local": tokenFile(1, 0o600)}, filepath.Join("config", "local"), 2,
			"check: FAIL · 1 violation (1 fail-on, 0 max-age, 0 world-readable, 0 not-inspected) · 1 finding",
		},
	} {
		repo := tempDir(t, tc.files)
		if tc.link != "" {
			link(t, tc.link, filepath.Join(repo, ".env"))
		}
		e, stdout, stderr := testEnv(t)

		code := run([]string{"check", "--no-home", "--repo", repo}, e)

		if code != tc.code || stderr.Len() != 0 || !strings.HasSuffix("\n"+stdout.String(), "\n"+tc.last+"\n") {
			t.Errorf("%s: exit %d, want %d and the last line %q, got %q", name, code, tc.code, tc.last, stdout)
		}
	}
}
