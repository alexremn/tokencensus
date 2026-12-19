// SPDX-License-Identifier: Apache-2.0

package render_test

import (
	"errors"
	"io"
	"regexp"
	"strings"
	"testing"
	"unicode"

	"github.com/alexremn/tokencensus/internal/finding"
)

// hostile holds file-derived text that tries to break out of each format.
var hostile = []string{
	"::error::x",
	"::add-mask::y",
	"a ##[add-mask]z",
	"a ###[error]z",
	"a\n::error::x",
	"a\r\n::stop-commands::x",
	"tab\tvertical\vform\f",
	"esc\x1b[2J\x1b]8;;https://evil.example\x07link",
	"c1\u009b2J bidi\u202e zero\u200b tag\U000e0041 sep\u2028",
	"bad utf8 \xff\xfe",
	"` | <img src=x> @user <!-- -->",
	`trailing \`,
	`back\|slash \\| pipe`,
	"```",
	"[click](https://evil.example) {0}",
}

func hostileReport() finding.Report {
	r := report()
	for _, text := range hostile {
		f := awsKey()
		f.Path, f.Key, f.Scopes = text, text, []string{text}
		r.Findings = append(r.Findings, f)
		r.Skipped = append(r.Skipped, finding.Skip{Path: text, Reason: finding.SkipParse, Scope: finding.ScopeRepo})
		r.Roots = append(r.Roots, finding.Root{Scope: finding.ScopeRepo, Label: text})
	}
	return r
}

func TestNoFormatEmitsAWorkflowCommand(t *testing.T) {
	for name, renderTo := range formats(hostileReport()) {
		got := output(t, renderTo)
		if got == "" {
			t.Errorf("%s: no output", name)
		}
		for _, line := range strings.Split(got, "\n") {
			// The Actions runner honours "::cmd::" at the start of a line and
			// the older "##[cmd]" anywhere in it.
			if strings.HasPrefix(strings.TrimSpace(line), "::") || strings.Contains(line, "##[") {
				t.Errorf("%s: workflow command in line %q", name, line)
			}
		}
	}
}

func TestNoFormatEmitsAnInvisibleOrControlCharacter(t *testing.T) {
	for name, renderTo := range formats(hostileReport()) {
		got := output(t, renderTo)
		if got == "" {
			t.Errorf("%s: no output", name)
		}
		for _, c := range got {
			if c != '\n' && !unicode.IsGraphic(c) {
				t.Errorf("%s: output contains %U", name, c)
			}
		}
	}
}

func TestHostileTextNeverAddsALine(t *testing.T) {
	calm := hostileReport()
	for i := range calm.Findings {
		calm.Findings[i].Path, calm.Findings[i].Key, calm.Findings[i].Scopes = "p", "k", []string{"s"}
		calm.Skipped[i].Path = "p"
		calm.Roots[i+2].Label = "p"
	}
	want := formats(calm)
	for name, renderTo := range formats(hostileReport()) {
		got, expected := strings.Count(output(t, renderTo), "\n"), strings.Count(output(t, want[name]), "\n")
		if got != expected || got == 0 {
			t.Errorf("%s: %d lines, want %d", name, got, expected)
		}
	}
}

func TestTextLinesStartWithFixedText(t *testing.T) {
	fixed := regexp.MustCompile(`^(tokencensus |SEVERITY |CRITICAL |why: |Not inspected \(|parse_error |\d+ critical, |` +
		`\d+\. \[CRITICAL\] |do: |at |\d+ steps: |FAIL |check: |# |## |\| |<!-- tokencensus:details -->$|` +
		`\d+ paths were not inspected\.$|- parse_error: |- at |- unchanged since |- \[ \] \*\*CRITICAL\*\* |Incident: )`)
	for _, name := range []string{"human", "markdown", "triage human", "triage markdown", "check"} {
		got := output(t, formats(hostileReport())[name])
		if got == "" {
			t.Errorf("%s: no output", name)
		}
		for _, line := range strings.Split(got, "\n") {
			if line = strings.TrimSpace(line); line != "" && !fixed.MatchString(line) {
				t.Errorf("%s: line starts with unexpected text: %q", name, line)
			}
		}
	}
}

func TestRenderingTwiceGivesIdenticalBytes(t *testing.T) {
	first, second := formats(fullReport()), formats(fullReport())
	for name := range first {
		a, b := output(t, first[name]), output(t, second[name])
		if a == "" || a != b {
			t.Errorf("%s: two renderings differ or are empty", name)
		}
	}
}

var errDiskFull = errors.New("disk full")

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errDiskFull }

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestAFailedWriteIsReported(t *testing.T) {
	for name, renderTo := range formats(fullReport()) {
		if err := renderTo(failingWriter{}); !errors.Is(err, errDiskFull) {
			t.Errorf("%s: error = %v, want the writer's error", name, err)
		}
		if err := renderTo(shortWriter{}); !errors.Is(err, io.ErrShortWrite) {
			t.Errorf("%s: error = %v, want a short-write error", name, err)
		}
	}
}

func TestEveryFormatWithSkipsNamesLinksAndFindingLimits(t *testing.T) {
	r := report()
	r.Skipped = []finding.Skip{
		{Path: "repo", Reason: finding.SkipFindingLimit, Scope: finding.ScopeRepo},
		{Path: "repo/.env", Reason: finding.SkipSymlink, Scope: finding.ScopeRepo},
	}
	all := formats(r)

	for _, name := range []string{"human", "triage human", "check"} {
		mustContain(t, output(t, all[name]), "Not inspected (2):\n  finding_limit      repo\n  symlink            repo/.env\n")
	}
	for _, name := range []string{"markdown", "triage markdown"} {
		mustContain(t, output(t, all[name]), "- finding_limit: `repo`\n- symlink: `repo/.env`\n")
	}
	for _, name := range []string{"json", "triage json"} {
		mustEqual(t, name+" skipped", decode(t, all[name])["skipped"], []any{
			map[string]any{"path": "repo", "reason": "finding_limit", "scope": "repo"},
			map[string]any{"path": "repo/.env", "reason": "symlink", "scope": "repo"},
		})
	}
}
