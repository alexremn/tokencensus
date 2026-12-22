// SPDX-License-Identifier: Apache-2.0

package render

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/alexremn/tokencensus/internal/finding"
)

const colorReset = "\x1b[0m"

var severityColors = map[finding.Severity]string{
	finding.Critical: "\x1b[1;31m",
	finding.High:     "\x1b[33m",
	finding.Medium:   "\x1b[36m",
	finding.Low:      "\x1b[37m",
}

// page collects the lines of a human-readable output. Every line starts with
// fixed text: a CI log obeys a line that starts with "::error::".
type page struct {
	strings.Builder
	color bool
}

func (p *page) line(format string, args ...any) {
	p.WriteString(plain(fmt.Sprintf(format, args...)) + "\n")
}

// severityLine writes a line in which s is the first severity word, and
// colours that word.
func (p *page) severityLine(s finding.Severity, format string, args ...any) {
	text := plain(fmt.Sprintf(format, args...))
	if p.color {
		text = strings.Replace(text, string(s), severityColors[s]+string(s)+colorReset, 1)
	}
	p.WriteString(text + "\n")
}

func (p *page) skipped(skips []finding.Skip) {
	if len(skips) == 0 {
		return
	}
	p.line("Not inspected (%d):", len(skips))
	for _, skip := range skips {
		p.line("  %-17s  %s", skip.Reason, atLine(skip.Path, skip.Line))
	}
}

func (p *page) unmatched(entries []finding.Place) {
	if len(entries) == 0 {
		return
	}
	p.line("Ignore entries that match nothing (%d):", len(entries))
	for _, entry := range entries {
		p.line("  %s", atLine(entry.Path, entry.Line))
	}
}

// Human writes a scan as a table with the reasons under each finding.
func Human(w io.Writer, r finding.Report, color bool) error {
	p := page{color: color}
	roots := rootList(r.Roots, plain)
	p.line("tokencensus %s · %s · scanned: %s", r.Version, timestamp(r.Generated), roots)
	p.line("")
	if len(r.Findings) == 0 {
		p.line("%s%s", emptyScan(r), roots)
	} else {
		p.findings(r)
	}
	p.line("")
	if len(r.Skipped) > 0 {
		p.skipped(r.Skipped)
		p.line("")
	}
	if len(r.Unmatched) > 0 {
		p.unmatched(r.Unmatched)
		p.line("")
	}
	critical, high, medium, low := finding.Counts(r.Findings)
	p.line("%d critical, %d high, %d medium, %d low · %s",
		critical, high, medium, low, totals(r))
	return write(w, p.String())
}

func (p *page) findings(r finding.Report) {
	// The table is laid out first: a "why:" line between two rows would end the
	// columns. No cell holds a line break, so table line i+1 is finding i.
	var table strings.Builder
	tw := tabwriter.NewWriter(&table, 0, 0, 2, ' ', 0)
	row := func(cells ...string) {
		for i := range cells {
			cells[i] = plain(cells[i])
		}
		fmt.Fprintln(tw, strings.Join(cells, "\t"))
	}
	row("SEVERITY", "KIND", "CLASS", "PROVIDER", "PREFIX", "LOCATION", "KEY", "AGE", "MODE", "FINGERPRINT")
	for _, f := range r.Findings {
		row(string(f.Severity), string(f.Kind), orNone(string(f.Class)), f.Provider, prefix(f), location(f),
			orNone(f.Key), age(f, r.Generated), mode(f), orNone(f.Fingerprint))
	}
	tw.Flush()

	lines := strings.Split(table.String(), "\n")
	p.line("%s", lines[0])
	for i, f := range r.Findings {
		p.severityLine(f.Severity, "%s", lines[i+1])
		p.line("          why: %s", why(f))
	}
}

// TriageHuman writes the rotation checklist as numbered steps.
func TriageHuman(w io.Writer, t finding.Triage, color bool) error {
	p := page{color: color}
	roots := rootList(t.Report.Roots, plain)
	header := "tokencensus triage · incident: " + t.Incident
	if t.Since > 0 {
		header += " · window: " + window(t)
	}
	p.line("%s · scanned: %s", header, roots)
	p.line("")
	if len(t.Steps) == 0 {
		p.line("Nothing to rotate for incident %s in: %s", t.Incident, roots)
	}
	for i, step := range t.Steps {
		title := step.Title
		if hint := sinceHints[step.Since]; hint != "" {
			title += " · " + hint
		}
		p.severityLine(step.Severity, "%2d. [%s] %s", i+1, step.Severity, title)
		p.line("    do: %s", step.Action)
		for _, f := range step.Findings {
			p.line("    at %s  key %s  (%s, %s, %s)",
				location(f), orNone(f.Key), orNone(string(f.Class)), prefix(f), orNone(f.Fingerprint))
		}
	}
	p.line("")
	if len(t.Report.Skipped) > 0 {
		p.skipped(t.Report.Skipped)
		p.line("")
	}
	critical, high, medium, low := stepCounts(t.Steps)
	p.line("%s: %d critical, %d high, %d medium, %d low", count(len(t.Steps), "step"), critical, high, medium, low)
	return write(w, p.String())
}

// Check writes one line per violation, the paths that were not inspected, and
// the verdict as the last line. The GitHub Action reads that line.
func Check(w io.Writer, v finding.Verdict, color bool) error {
	p := page{color: color}
	perPolicy := map[string]int{}
	for _, violation := range v.Violations {
		perPolicy[violation.Policy]++
		if violation.Policy == finding.PolicyNotInspected { // it has a path, but no finding
			p.line("FAIL %-14s %s  (%s)", violation.Policy, atLine(violation.Skip.Path, violation.Skip.Line), violation.Skip.Reason)
			continue
		}
		f := violation.Finding
		p.severityLine(f.Severity, "FAIL %-14s %-8s  %s  key %s  (%s)",
			violation.Policy, f.Severity, location(f), orNone(f.Key), violationDetail(violation, v))
	}
	p.skipped(v.Report.Skipped)
	p.unmatched(v.Report.Unmatched)

	verdict := "PASS · 0 violations"
	if n := len(v.Violations); n > 0 {
		verdict = fmt.Sprintf("FAIL · %s (%d fail-on, %d max-age, %d world-readable, %d not-inspected)",
			count(n, "violation"), perPolicy[finding.PolicyFailOn], perPolicy[finding.PolicyMaxAge],
			perPolicy[finding.PolicyWorldReadable], perPolicy[finding.PolicyNotInspected])
	}
	verdict += " · " + totals(v.Report)
	if n := len(v.Report.Skipped); n > 0 {
		verdict += fmt.Sprintf(" · %d not inspected", n)
	}
	p.line("check: %s", verdict)
	return write(w, p.String())
}

// violationDetail names what broke the policy.
func violationDetail(violation finding.Violation, v finding.Verdict) string {
	switch violation.Policy {
	case finding.PolicyMaxAge:
		return fmt.Sprintf("%s > %dd", age(violation.Finding, v.Report.Generated), v.Policy.MaxAgeDays)
	case finding.PolicyWorldReadable:
		return "mode " + mode(violation.Finding)
	}
	return violation.Finding.Rule
}
