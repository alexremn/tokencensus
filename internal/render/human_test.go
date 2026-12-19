// SPDX-License-Identifier: Apache-2.0

package render_test

import (
	"io"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/alexremn/tokencensus/internal/finding"
	"github.com/alexremn/tokencensus/internal/render"
)

func human(t *testing.T, r finding.Report, color bool) string {
	t.Helper()
	return output(t, func(w io.Writer) error { return render.Human(w, r, color) })
}

func TestHumanShowsEachFindingWithItsReasons(t *testing.T) {
	got := withoutSpacing(human(t, fullReport(), false))

	mustContain(t, got,
		"tokencensus dev · 2026-12-01T00:00:00Z · scanned: ~, repo\n",
		"SEVERITY KIND CLASS PROVIDER PREFIX LOCATION KEY AGE MODE FINGERPRINT\n",
		"CRITICAL credential cloud_key aws - ~/.aws/credentials:3 [default].aws_secret_access_key 412d 0644 5f0c2a9b1c3d4e5f\n"+
			"why: static cloud key (base 4); file mode 0644 is group/world-readable (+1); "+
			"not modified for 412 days (>= 180) and no known expiry (+2)\n",
		"HIGH credential pat github ghp_… repo/.env:7 GITHUB_TOKEN 20d 0600 0123456789abcdef\n",
		"Not inspected (1):\npermission_denied ~/.kube/config\n",
	)
	if !strings.HasSuffix(got, "\n1 critical, 1 high, 1 medium, 1 low · 4 findings\n") {
		t.Errorf("last line is not the summary:\n%s", got)
	}
}

func TestHumanShowsUnknownValuesAsDashes(t *testing.T) {
	got := withoutSpacing(human(t, report(keychainLogin(), writeAll(), headerOnlyKey()), false))

	mustContain(t, got,
		"LOW login oauth_token anthropic - ~/.claude.json - - - -\n",
		"MEDIUM posture - github - repo/.github/workflows/ci.yml:5 permissions 0d 0644 -\n",
		"HIGH credential pat github -----BEGIN… repo/deploy.env:1 DEPLOY_KEY 20d 0600 -\n",
	)
}

func TestHumanAlignsColumnsAcrossReasonLines(t *testing.T) {
	var columns []int
	for _, line := range strings.Split(human(t, fullReport(), false), "\n") {
		for _, location := range []string{"LOCATION", "~/.aws", "repo/.", "~/.claude"} {
			if i := strings.Index(line, location); i > 0 {
				columns = append(columns, len([]rune(line[:i])))
				break
			}
		}
	}
	if len(columns) != 5 {
		t.Fatalf("found %d location cells, want a header and 4 rows", len(columns))
	}
	for _, column := range columns {
		if column != columns[0] {
			t.Fatalf("location columns start at %v, want one offset", columns)
		}
	}
}

func TestHumanSaysWhenNothingWasFound(t *testing.T) {
	r := report()
	r.Skipped = fullReport().Skipped

	got := human(t, r, false)

	mustContain(t, got, "No credentials found in: ~, repo\n", "Not inspected (1):\n", "· 0 findings\n")
	if strings.Contains(got, "SEVERITY") {
		t.Error("an empty report shows a table header")
	}
}

func TestHumanColoursOnlyTheSeverityWordAndOnlyWhenAsked(t *testing.T) {
	plain, coloured := human(t, fullReport(), false), human(t, fullReport(), true)

	mustContain(t, coloured,
		"\n\x1b[1;31mCRITICAL\x1b[0m", "\n\x1b[33mHIGH\x1b[0m", "\n\x1b[36mMEDIUM\x1b[0m", "\n\x1b[37mLOW\x1b[0m")
	if n := strings.Count(coloured, "\x1b"); n != 8 {
		t.Errorf("%d escape codes, want a pair for each of 4 findings", n)
	}
	if stripped := regexp.MustCompile(`\x1b\[[0-9;]*m`).ReplaceAllString(coloured, ""); stripped != plain {
		t.Error("colour changes more than the severity word")
	}
	if strings.Contains(plain, "\x1b") {
		t.Error("escape codes without colour")
	}
}

func triageHuman(t *testing.T, tr finding.Triage, color bool) string {
	t.Helper()
	return output(t, func(w io.Writer) error { return render.TriageHuman(w, tr, color) })
}

func TestTriageHumanIsANumberedChecklist(t *testing.T) {
	got := triageHuman(t, fullTriage(), false)

	mustContain(t, got,
		"tokencensus triage · incident: ai-cli · window: 72h (since 2026-11-28T00:00:00Z) · scanned: ~, repo\n",
		" 1. [CRITICAL] AWS secret access key · unchanged since the incident began: assume exposed\n"+
			"    do: Rotate this credential.\n"+
			"    at ~/.aws/credentials:3  key [default].aws_secret_access_key  (cloud_key, -, 5f0c2a9b1c3d4e5f)\n",
		" 2. [HIGH] GitHub personal access token (classic) · "+
			"changed since the incident began: confirm it was rotated, not just refreshed\n",
		"    at repo/.env:7  key GITHUB_TOKEN  (pat, ghp_…, 0123456789abcdef)\n",
		" 3. [MEDIUM] Workflow token can write everything\n",
		" 4. [LOW] Login held in the OS keychain · not inspected: treat as exposed\n",
		"    at ~/.claude.json  key -  (oauth_token, -, -)\n",
		"Not inspected (1):\n",
	)
	if !strings.HasSuffix(got, "\n4 steps: 1 critical, 1 high, 1 medium, 1 low\n") {
		t.Errorf("last line is not the step count:\n%s", got)
	}
}

func TestTriageHumanShowsTheWindowInItsShortestForm(t *testing.T) {
	for since, want := range map[time.Duration]string{
		168 * time.Hour:  "168h",
		90 * time.Minute: "1h30m",
		10 * time.Minute: "10m",
		30 * time.Second: "30s",
	} {
		tr := fullTriage()
		tr.Since = since
		mustContain(t, triageHuman(t, tr, false), " · window: "+want+" (since ")
	}
}

func TestTriageHumanWithoutAWindowDoesNotMentionOne(t *testing.T) {
	tr := fullTriage()
	tr.Since, tr.Steps = 0, []finding.Step{step(finding.SinceNotAsked, awsKey())}

	got := triageHuman(t, tr, false)

	mustContain(t, got, "tokencensus triage · incident: ai-cli · scanned: ~, repo\n", "[CRITICAL] AWS secret access key\n")
}

func TestTriageHumanListsEveryLocationOfAStep(t *testing.T) {
	other := awsKey()
	other.Path, other.Line = "repo/.env", 9
	tr := fullTriage()
	tr.Steps = []finding.Step{step(finding.SinceUnchanged, awsKey(), other)}

	mustContain(t, triageHuman(t, tr, false), "    at ~/.aws/credentials:3  ", "    at repo/.env:9  ", "\n1 step: ")
}

func TestTriageHumanSaysWhenThereIsNothingToRotate(t *testing.T) {
	tr := fullTriage()
	tr.Steps = nil

	mustContain(t, triageHuman(t, tr, false), "Nothing to rotate for incident ai-cli in: ~, repo\n", "Not inspected (1):\n")
}

func TestTriageHumanColoursTheSeverityWord(t *testing.T) {
	mustContain(t, triageHuman(t, fullTriage(), true), " 1. [\x1b[1;31mCRITICAL\x1b[0m] ", " 2. [\x1b[33mHIGH\x1b[0m] ")
}
