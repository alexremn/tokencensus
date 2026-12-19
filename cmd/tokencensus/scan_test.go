// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestScanWritesTheChosenFormat(t *testing.T) {
	t.Chdir(tempDir(t, map[string]credentialFile{".env": tokenFile(1, 0o600)}))
	for format, start := range map[string]string{
		"":         "tokencensus dev · 2026-12-01T00:00:00Z · scanned: .\n",
		"human":    "tokencensus dev · 2026-12-01T00:00:00Z · scanned: .\n",
		"json":     "{\n  \"schema\": \"tokencensus.scan/v1\"",
		"markdown": "# tokencensus scan\n",
		"sarif":    "{\n  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\"",
	} {
		e, stdout, stderr := testEnv(t)
		args := []string{"scan", "--no-home", "--repo", "."}
		if format != "" {
			args = append(args, "-o", format)
		}

		code := run(args, e)

		if code != 0 || stderr.Len() != 0 || !strings.HasPrefix(stdout.String(), start) {
			t.Errorf("format %q: exit %d, stderr %q, or another format", format, code, stderr)
		}
		if !strings.Contains(stdout.String(), "GITHUB_TOKEN") {
			t.Errorf("format %q: the token is not reported", format)
		}
	}
}

func TestAnUnknownFormatIsRefusedWithoutEchoingIt(t *testing.T) {
	for command, allowed := range map[string]string{
		"scan": "human, json, markdown, sarif", "triage": "human, markdown, json",
	} {
		e, stdout, stderr := testEnv(t)

		code := run([]string{command, "--output", "nonsense"}, e)

		if code != 1 || stdout.Len() != 0 || !isOneErrorLine(stderr.String()) {
			t.Errorf("%s: exit %d, stderr %q", command, code, stderr)
		}
		if !strings.Contains(stderr.String(), allowed) || strings.Contains(stderr.String(), "nonsense") {
			t.Errorf("%s: stderr %q does not list %s, or echoes the value", command, stderr, allowed)
		}
	}
}

func TestWorkflowsAreReadOnlyWithCI(t *testing.T) {
	t.Chdir(tempDir(t, map[string]credentialFile{workflowPath: writeAllWorkflow}))
	for _, withCI := range []bool{false, true} {
		e, stdout, _ := testEnv(t)
		args := []string{"scan", "--no-home", "--repo", "."}
		if withCI {
			args = append(args, "--ci")
		}

		code := run(args, e)

		if found := strings.Contains(stdout.String(), "GITHUB_TOKEN has write access"); code != 0 || found != withCI {
			t.Errorf("--ci %v: exit %d, reported %v", withCI, code, found)
		}
	}
}

func TestKeyspanExportIsWrittenWithMode0600(t *testing.T) {
	t.Chdir(tempDir(t, map[string]credentialFile{"a/.env": tokenFile(1, 0o600), "b/.env": tokenFile(1, 0o600)}))
	e, stdout, _ := testEnv(t)
	export := filepath.Join(t.TempDir(), "export.json")

	code := run([]string{"scan", "--no-home", "--repo", ".", "--keyspan-export", export}, e)

	raw, err := os.ReadFile(export)
	if code != 0 || err != nil || !strings.Contains(stdout.String(), "2 findings") {
		t.Fatalf("exit %d, %v, or no report on stdout", code, err)
	}
	if info, err := os.Stat(export); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", info.Mode(), err)
	}
	var records []struct {
		RuleID, File, Fingerprint, Secret string
		StartLine                         int
	}
	if err := json.Unmarshal(raw, &records); err != nil || len(records) != 2 {
		t.Fatalf("%d records, %v", len(records), err)
	}
	if r := records[0]; r.RuleID != "github-pat-classic" || r.File != "a/.env" || r.StartLine != 1 || r.Fingerprint == "" {
		t.Errorf("unexpected record for %s:%d", r.File, r.StartLine)
	}
	if !regexp.MustCompile(`^tokencensus-fp:[0-9a-f]{16}$`).MatchString(records[0].Secret) || records[0].Secret != records[1].Secret {
		t.Error("the two places of one token are not linked by its fingerprint")
	}
}

func TestACommandThatCannotWriteItsReportFails(t *testing.T) {
	for _, command := range []string{"scan", "triage", "check"} {
		e, _, stderr := testEnv(t)
		home, _ := e.homeDir()
		write(t, home, map[string]credentialFile{".env": tokenFile(1, 0o600)}) // a violation for check
		e.stdout = failingWriter{}

		if code := run([]string{command}, e); code != 1 || !isOneErrorLine(stderr.String()) {
			t.Errorf("%s: exit %d, stderr %q", command, code, stderr)
		}
	}
}

func TestColourIsUsedOnlyOnATerminal(t *testing.T) {
	for _, command := range []string{"scan", "triage", "check"} {
		for _, color := range []bool{false, true} {
			e, stdout, _ := testEnv(t)
			home, _ := e.homeDir()
			write(t, home, map[string]credentialFile{".env": tokenFile(1, 0o600)})
			e.color = color

			run([]string{command}, e)

			if got := strings.Contains(stdout.String(), "\x1b["); got != color {
				t.Errorf("%s: colour %v, want %v", command, got, color)
			}
		}
	}
}
