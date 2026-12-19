// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
)

func TestTriageWritesTheChosenFormat(t *testing.T) {
	t.Chdir(tempDir(t, map[string]credentialFile{".env": tokenFile(1, 0o600)}))
	for format, start := range map[string]string{
		"":         "tokencensus triage · incident: all · scanned: .\n",
		"human":    "tokencensus triage · incident: all · scanned: .\n",
		"markdown": "# tokencensus triage\n\nIncident: all\n",
		"json":     "{\n  \"schema\": \"tokencensus.triage/v1\"",
	} {
		e, stdout, stderr := testEnv(t)
		args := []string{"triage", "--no-home", "--repo", "."}
		if format != "" {
			args = append(args, "-o", format)
		}

		code := run(args, e)

		if code != 0 || stderr.Len() != 0 || !strings.HasPrefix(stdout.String(), start) {
			t.Errorf("format %q: exit %d, stderr %q, or another format", format, code, stderr)
		}
		if !strings.Contains(stdout.String(), "Personal access tokens") {
			t.Errorf("format %q: no rotation instruction", format)
		}
	}
}

func TestThePresetDecidesWhetherWorkflowsAreRead(t *testing.T) {
	t.Chdir(tempDir(t, map[string]credentialFile{workflowPath: writeAllWorkflow}))
	for preset, want := range map[string]bool{"github-ci": true, "all": true, "": true, "mcp": false, "aws": false} {
		e, stdout, _ := testEnv(t)
		args := []string{"triage", "--no-home", "--repo", "."}
		if preset != "" {
			args = append(args, "--incident", preset)
		}

		code := run(args, e)

		if got := strings.Contains(stdout.String(), "write-all"); code != 0 || got != want {
			t.Errorf("preset %q: exit %d, workflow reported %v", preset, code, got)
		}
	}
}

func TestAnUnknownPresetIsRefusedWithoutEchoingIt(t *testing.T) {
	e, stdout, stderr := testEnv(t)

	code := run([]string{"triage", "--incident", "nonsense"}, e)

	if code != 1 || stdout.Len() != 0 || !isOneErrorLine(stderr.String()) ||
		!strings.Contains(stderr.String(), "ai-cli, mcp, github-ci, anthropic, openai, aws, all") || strings.Contains(stderr.String(), "nonsense") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}

func TestSinceMarksWhatWasNotRewritten(t *testing.T) {
	t.Chdir(tempDir(t, map[string]credentialFile{".env": tokenFile(5, 0o600)}))
	for since, want := range map[string]string{
		"72h":   "window: 72h (since 2026-11-28T00:00:00Z) · scanned: .\n\n 1. [HIGH] GitHub personal access token (classic) · unchanged since",
		"7d":    "window: 168h (since 2026-11-24T00:00:00Z) · scanned: .\n\n 1. [HIGH] GitHub personal access token (classic) · changed since",
		"1h30m": "window: 1h30m (since 2026-11-30T22:30:00Z)",
	} {
		e, stdout, stderr := testEnv(t)

		code := run([]string{"triage", "--no-home", "--repo", ".", "--since", since}, e)

		if code != 0 || !strings.Contains(stdout.String(), want) {
			t.Errorf("--since %s: exit %d, stderr %q, or not %q", since, code, stderr, want)
		}
	}
}

func TestAnInvalidSinceIsRefusedWithoutEchoingIt(t *testing.T) {
	for _, since := range []string{"", "0", "0d", "-1h", "-3d", "soon", "d", "1.5d", "999999999999d", "9999999h", "0.1ns"} {
		e, stdout, stderr := testEnv(t)

		code := run([]string{"triage", "--since=" + since}, e)

		if code != 1 || stdout.Len() != 0 || !isOneErrorLine(stderr.String()) || !strings.Contains(stderr.String(), "72h or 7d") {
			t.Errorf("%q: exit %d, stderr %q", since, code, stderr)
		}
	}
}
