// SPDX-License-Identifier: Apache-2.0

package render_test

import (
	"io"
	"testing"

	"github.com/alexremn/tokencensus/internal/finding"
	"github.com/alexremn/tokencensus/internal/render"
)

func check(t *testing.T, v finding.Verdict, color bool) string {
	t.Helper()
	return output(t, func(w io.Writer) error { return render.Check(w, v, color) })
}

func TestCheckPrintsOneLinePerViolationAndTheTotals(t *testing.T) {
	want := `FAIL fail-on        CRITICAL  ~/.aws/credentials:3  key [default].aws_secret_access_key  (aws-secret-access-key)
FAIL max-age        CRITICAL  ~/.aws/credentials:3  key [default].aws_secret_access_key  (412d > 90d)
FAIL world-readable CRITICAL  ~/.aws/credentials:3  key [default].aws_secret_access_key  (mode 0644)
FAIL fail-on        HIGH      repo/.env:7  key GITHUB_TOKEN  (github-pat-classic)
Not inspected (1):
  permission_denied  ~/.kube/config
check: FAIL · 4 violations (2 fail-on, 1 max-age, 1 world-readable, 0 not-inspected) · 4 findings · 1 not inspected
`
	if got := check(t, fullVerdict(), false); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestCheckPassPrintsOnlySkipsAndTheTotals(t *testing.T) {
	v := fullVerdict()
	v.Violations = nil
	v.Report.Skipped = append(v.Report.Skipped, finding.Skip{Path: "repo/.env", Reason: finding.SkipSymlink, Scope: finding.ScopeRepo})

	want := "Not inspected (2):\n  permission_denied  ~/.kube/config\n  symlink            repo/.env\n" +
		"check: PASS · 0 violations · 4 findings · 2 not inspected\n"
	if got := check(t, v, false); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestCheckDoesNotMentionSkipsWhenEverythingWasInspected(t *testing.T) {
	v := fullVerdict()
	v.Violations, v.Report.Skipped = nil, nil

	if got, want := check(t, v, false), "check: PASS · 0 violations · 4 findings\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestCheckColoursTheSeverityWord(t *testing.T) {
	mustContain(t, check(t, fullVerdict(), true), "FAIL fail-on        \x1b[1;31mCRITICAL\x1b[0m  ~/")
}

func notInspected(path string) finding.Violation {
	return finding.Violation{
		Policy: finding.PolicyNotInspected,
		Skip:   finding.Skip{Path: path, Reason: finding.SkipParse, Scope: finding.ScopeRepo},
	}
}

func TestCheckFailsOnAPathThatWasNotInspected(t *testing.T) {
	violation := notInspected("repo/.mcp.json")
	v := finding.Verdict{Report: report(), Violations: []finding.Violation{violation}}
	v.Report.Skipped = []finding.Skip{violation.Skip}

	want := `FAIL not-inspected  repo/.mcp.json  (parse_error)
Not inspected (1):
  parse_error        repo/.mcp.json
check: FAIL · 1 violation (0 fail-on, 0 max-age, 0 world-readable, 1 not-inspected) · 0 findings · 1 not inspected
`
	for _, color := range []bool{false, true} { // there is no severity to colour
		if got := check(t, v, color); got != want {
			t.Errorf("color=%v: got:\n%s\nwant:\n%s", color, got, want)
		}
	}
}

func TestCheckCountsUninspectedPathsNextToFindings(t *testing.T) {
	v := fullVerdict()
	v.Violations = append(v.Violations, notInspected("repo/a.json"), notInspected("repo/b.json"))

	mustContain(t, check(t, v, false),
		"(github-pat-classic)\nFAIL not-inspected  repo/a.json  (parse_error)\nFAIL not-inspected  repo/b.json  (parse_error)\n",
		"check: FAIL · 6 violations (2 fail-on, 1 max-age, 1 world-readable, 2 not-inspected) · 4 findings")
}
