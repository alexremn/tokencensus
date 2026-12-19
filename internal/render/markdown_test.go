// SPDX-License-Identifier: Apache-2.0

package render_test

import (
	"io"
	"strings"
	"testing"

	"github.com/alexremn/tokencensus/internal/finding"
	"github.com/alexremn/tokencensus/internal/render"
)

const marker = "<!-- tokencensus:details -->"

func markdown(t *testing.T, r finding.Report) string {
	t.Helper()
	return output(t, func(w io.Writer) error { return render.Markdown(w, r) })
}

// cells splits a table row at its unescaped pipes. strict also honours an
// escaped backslash, as some renderers do and GitHub does not; a safe row is
// read the same way by both.
func cells(row string, strict bool) []string {
	var out []string
	var cell strings.Builder
	escaped := false
	for _, c := range strings.TrimPrefix(row, "|") {
		if c == '|' && !escaped {
			out = append(out, strings.TrimSpace(cell.String()))
			cell.Reset()
			continue
		}
		cell.WriteRune(c)
		escaped = c == '\\' && (!strict || !escaped)
	}
	return out
}

func isOneCodeSpan(s string) bool {
	return len(s) > 2 && s[0] == '`' && s[len(s)-1] == '`' && strings.Count(s, "`") == 2
}

func TestMarkdownShowsCountsThenTheMarkerThenTheFindings(t *testing.T) {
	got := markdown(t, fullReport())

	want := "# tokencensus scan\n\n| Severity | Count |\n| --- | --- |\n| CRITICAL | 1 |\n| HIGH | 1 |\n| MEDIUM | 1 |\n| LOW | 1 |\n\n" +
		"1 path was not inspected.\n\n" + marker + "\n\n" +
		"| Severity | Kind | Class | Provider | Prefix | Location | Key | Age | Mode | Why |\n" +
		"| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n" +
		"| CRITICAL | credential | cloud_key | aws | - | `~/.aws/credentials:3` | `[default].aws_secret_access_key` | 412d | 0644 | " +
		"static cloud key (base 4); file mode 0644 is group/world-readable (+1); " +
		"not modified for 412 days (>= 180) and no known expiry (+2) |\n" +
		"| HIGH | credential | pat | github | `ghp_…` | `repo/.env:7` | `GITHUB_TOKEN` | 20d | 0600 | " +
		"classic token with account-wide scopes (base 4) |\n" +
		"| MEDIUM | posture | - | github | - | `repo/.github/workflows/ci.yml:5` | `permissions` | 0d | 0644 | permissions: write-all (base 3) |\n" +
		"| LOW | login | oauth_token | anthropic | - | `~/.claude.json` | - | - | - | token is held by the OS keychain (base 1) |\n\n" +
		"## Not inspected\n\n- permission_denied: `~/.kube/config`\n"
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestMarkdownPutsNothingFileDerivedAboveTheMarkerLine(t *testing.T) {
	r := report(awsKey())
	r.Findings[0].Path, r.Findings[0].Key, r.Roots[1].Label = marker, marker, marker
	r.Skipped = []finding.Skip{{Path: marker, Reason: finding.SkipRead}, {Path: "b", Reason: finding.SkipRead}}

	got := markdown(t, r)

	counts, _, _ := strings.Cut(got, marker)
	want := "# tokencensus scan\n\n| Severity | Count |\n| --- | --- |\n| CRITICAL | 1 |\n| HIGH | 0 |\n| MEDIUM | 0 |\n| LOW | 0 |\n\n" +
		"2 paths were not inspected.\n\n"
	if counts != want {
		t.Errorf("text above the marker = %q, want %q", counts, want)
	}
	if n := strings.Count(got, "\n"+marker+"\n"); n != 1 {
		t.Errorf("%d marker lines, want 1", n)
	}
}

func TestMarkdownOfAnEmptyReportKeepsTheMarker(t *testing.T) {
	got := markdown(t, report())

	mustContain(t, got, "| LOW | 0 |\n\n"+marker+"\n\nNo credentials found in: `~`, `repo`\n")
	for _, absent := range []string{"| Kind |", "not inspected", "Not inspected"} {
		if strings.Contains(got, absent) {
			t.Errorf("an empty report shows %q", absent)
		}
	}
}

func TestMarkdownKeepsHostileTextInOneCodeSpan(t *testing.T) {
	rows, skips := 0, 0
	_, details, _ := strings.Cut(markdown(t, hostileReport()), marker)
	for _, line := range strings.Split(details, "\n") {
		if skipped, ok := strings.CutPrefix(line, "- parse_error: "); ok {
			skips++
			if !isOneCodeSpan(skipped) {
				t.Errorf("skipped path leaves its code span: %q", line)
			}
		}
		if !strings.HasPrefix(line, "| CRITICAL") {
			continue
		}
		rows++
		for _, strict := range []bool{false, true} {
			row := cells(line, strict)
			if len(row) != 10 || !isOneCodeSpan(row[5]) || !isOneCodeSpan(row[6]) {
				t.Errorf("strict=%v: row is broken into %d cells: %q", strict, len(row), line)
			}
		}
	}
	if rows != len(hostile) || skips != len(hostile) {
		t.Errorf("%d rows and %d skips, want %d of each", rows, skips, len(hostile))
	}
}

func TestMarkdownEscapesAPipeOnlyInsideATable(t *testing.T) {
	r := report(awsKey())
	r.Findings[0].Key = "a|b"
	r.Skipped = []finding.Skip{{Path: "c|d", Reason: finding.SkipRead}}

	mustContain(t, markdown(t, r), "| `a\\|b` |", "- read_error: `c|d`\n")
}

func triageMarkdown(t *testing.T, tr finding.Triage) string {
	t.Helper()
	return output(t, func(w io.Writer) error { return render.TriageMarkdown(w, tr) })
}

func TestTriageMarkdownIsATaskList(t *testing.T) {
	got := triageMarkdown(t, fullTriage())

	mustContain(t, got,
		"# tokencensus triage\n\nIncident: ai-cli · window: 72h (since 2026-11-28T00:00:00Z)\n\n",
		"- [ ] **CRITICAL** AWS secret access key — Rotate this credential.\n"+
			"  - at `~/.aws/credentials:3` key `[default].aws_secret_access_key`\n"+
			"  - unchanged since the incident began: assume exposed\n",
		"  - changed since the incident began: confirm it was rotated, not just refreshed\n",
		"- [ ] **MEDIUM** Workflow token can write everything — Rotate this credential.\n"+
			"  - at `repo/.github/workflows/ci.yml:5` key `permissions`\n"+
			"- [ ] **LOW** Login held in the OS keychain — Rotate this credential.\n"+
			"  - at `~/.claude.json` key -\n"+
			"  - not inspected: treat as exposed\n",
		"## Not inspected\n\n- permission_denied: `~/.kube/config`\n",
	)
}

func TestTriageMarkdownKeepsHostileTextInCodeSpans(t *testing.T) {
	locations := 0
	for _, line := range strings.Split(output(t, formats(hostileReport())["triage markdown"]), "\n") {
		location, ok := strings.CutPrefix(line, "  - at ")
		if !ok {
			continue
		}
		locations++
		path, key, _ := strings.Cut(location, " key ")
		if !isOneCodeSpan(path) || !isOneCodeSpan(key) {
			t.Errorf("location leaves its code spans: %q", line)
		}
	}
	if locations != len(hostile) {
		t.Errorf("%d locations, want %d", locations, len(hostile))
	}
}

func TestTriageMarkdownSaysWhenThereIsNothingToRotate(t *testing.T) {
	got := triageMarkdown(t, finding.Triage{Report: report(), Incident: "mcp"})

	mustContain(t, got, "\nIncident: mcp\n\nNothing to rotate for incident mcp in: `~`, `repo`\n")
}
