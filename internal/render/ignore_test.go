// SPDX-License-Identifier: Apache-2.0

package render_test

import (
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/alexremn/tokencensus/internal/finding"
	"github.com/alexremn/tokencensus/internal/render"
)

// ignoringReport has one finding, one that is ignored, an entry without
// effect and a second ignore file that is broken.
func ignoringReport() finding.Report {
	r := report(writeAll())
	accepted := githubToken()
	accepted.Ignored = "revoked | see ## [x](y)"
	r.Ignored = []finding.Finding{accepted}
	r.Unused = []finding.Place{{Path: "repo/.tokencensus-ignore.yml", Line: 5}}
	r.Skipped = []finding.Skip{{Path: "b/.tokencensus-ignore.yml", Line: 9, Reason: finding.SkipBadIgnore, Scope: finding.ScopeRepo}}
	return r
}

func TestEveryFormatSaysHowManyFindingsWereIgnored(t *testing.T) {
	r := ignoringReport()
	verdict := finding.Verdict{Report: r, Violations: []finding.Violation{{Policy: finding.PolicyNotInspected, Skip: r.Skipped[0]}}}

	human := output(t, func(w io.Writer) error { return render.Human(w, r, false) })
	mustContain(t, human, "· 1 finding · 1 ignored · 1 ignore entry without effect · ignore file not valid (line 9)\n",
		"Ignore entries without effect in this scan (1):\n  repo/.tokencensus-ignore.yml:5\n", "bad_ignore_file    b/.tokencensus-ignore.yml:9\n")

	check := output(t, func(w io.Writer) error { return render.Check(w, verdict, false) })
	mustContain(t, check, "· 1 finding · 1 ignored · 1 ignore entry without effect · ignore file not valid (line 9) · 1 not inspected\n",
		"Ignore entries without effect in this scan (1):\n", "FAIL not-inspected  b/.tokencensus-ignore.yml:9  (bad_ignore_file)\n")

	markdown := output(t, func(w io.Writer) error { return render.Markdown(w, r) })
	public, details, _ := strings.Cut(markdown, "<!-- tokencensus:details -->")
	mustContain(t, public, "1 finding was ignored.\n", "1 ignore entry has no effect.\n", "An ignore file is not valid (line 9), so none of its entries counts.\n")
	mustContain(t, details, "## Ignore entries without effect\n\n- `repo/.tokencensus-ignore.yml:5`\n", "- bad_ignore_file: `b/.tokencensus-ignore.yml:9`\n")
	for name, text := range map[string]string{"human": human, "check": check, "markdown": markdown} {
		if strings.Contains(text, "repo/.env") || strings.Contains(text, "revoked") {
			t.Errorf("%s shows the finding that is ignored", name)
		}
	}
}

func TestJSONListsWhatWasIgnoredAndWhy(t *testing.T) {
	var doc struct {
		Summary struct{ High, Total, Ignored int }
		Ignored []struct {
			Rule, Path string
			Reason     string `json:"ignore_reason"`
		}
		Findings []struct{ Rule string }
		Unused   []struct {
			Path string
			Line int
		} `json:"unused_ignores"`
		Skipped []struct {
			Path string
			Line int
		}
	}
	text := output(t, func(w io.Writer) error { return render.JSON(w, ignoringReport()) })
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatal(err)
	}

	if doc.Summary.High != 0 || doc.Summary.Total != 1 || doc.Summary.Ignored != 1 {
		t.Errorf("summary %+v", doc.Summary)
	}
	if len(doc.Findings) != 1 || doc.Findings[0].Rule != "gha-write-all" {
		t.Errorf("findings %+v", doc.Findings)
	}
	if len(doc.Ignored) != 1 || doc.Ignored[0].Path != "repo/.env" || doc.Ignored[0].Reason != "revoked | see ## [x](y)" {
		t.Errorf("ignored %+v", doc.Ignored)
	}
	if len(doc.Unused) != 1 || doc.Unused[0].Line != 5 || len(doc.Skipped) != 1 || doc.Skipped[0].Line != 9 {
		t.Errorf("unused %+v, skipped %+v", doc.Unused, doc.Skipped)
	}
}

func TestSARIFAndTheExportHoldNothingThatWasIgnored(t *testing.T) {
	for name, renderTo := range map[string]func(io.Writer) error{
		"sarif":   func(w io.Writer) error { return render.SARIF(w, ignoringReport()) },
		"keyspan": func(w io.Writer) error { return render.Keyspan(w, ignoringReport()) },
	} {
		if text := output(t, renderTo); strings.Contains(text, "github-pat-classic") || strings.Contains(text, "revoked") {
			t.Errorf("%s holds the finding that is ignored: %s", name, text)
		}
	}
}

func TestAScanWithOnlyIgnoredFindingsDoesNotSayThatThereAreNone(t *testing.T) {
	r := ignoringReport()
	r.Findings = nil
	for name, renderTo := range map[string]func(io.Writer) error{
		"human":    func(w io.Writer) error { return render.Human(w, r, false) },
		"markdown": func(w io.Writer) error { return render.Markdown(w, r) },
	} {
		text := output(t, renderTo)
		mustContain(t, text, "Only ignored credentials found in: ")
		if strings.Contains(text, "No credentials found") {
			t.Errorf("%s says that there are none", name)
		}
	}
}

func TestWithoutAnIgnoreFileNoLineMentionsIt(t *testing.T) {
	for name, renderTo := range formats(fullReport()) {
		if text := output(t, renderTo); name != "json" && strings.Contains(strings.ToLower(text), "ignore") {
			t.Errorf("%s mentions ignored findings", name)
		}
	}
}
