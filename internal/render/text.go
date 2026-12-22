// SPDX-License-Identifier: Apache-2.0

// Package render writes scan, triage and check results in each output format.
// Paths, key names and scopes are text chosen by whoever wrote the scanned
// files, so every format escapes them for the place where its output is read.
package render

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/alexremn/tokencensus/internal/finding"
)

// none stands for a value that is unknown or does not apply.
const none = "-"

const (
	hintUnchanged = "unchanged since the incident began: assume exposed"
	hintChanged   = "changed since the incident began: confirm it was rotated, not just refreshed"
	hintUnknown   = "not inspected: treat as exposed"
)

var sinceHints = map[finding.Since]string{
	finding.SinceUnchanged: hintUnchanged,
	finding.SinceChanged:   hintChanged,
	finding.SinceUnknown:   hintUnknown,
}

// plain makes text inert on a terminal and in a CI log. It keeps the text on
// one line and free of escape sequences, and breaks up "##", because the
// GitHub Actions runner obeys "##[add-mask]x" anywhere in a line.
func plain(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsGraphic(r) {
			return '?'
		}
		return r
	}, s)
	return strings.ReplaceAll(s, "##", "#?")
}

// write sends the finished output in one call, so that a short or failed write
// is always reported.
func write(w io.Writer, s string) error {
	_, err := strings.NewReader(s).WriteTo(w)
	return err
}

func orNone(s string) string {
	if s == "" {
		return none
	}
	return s
}

func location(f finding.Finding) string { return atLine(f.Path, f.Line) }

func atLine(path string, line int) string {
	if line == 0 {
		return path
	}
	return path + ":" + strconv.Itoa(line)
}

// emptyScan starts the sentence of a scan without findings.
func emptyScan(r finding.Report) string {
	if len(r.Ignored) > 0 {
		return "Only ignored credentials found in: "
	}
	return "No credentials found in: "
}

// totals is "2 findings" and what the ignore files did. It names no path of a
// finding and no key: the Action shows it to everybody.
func totals(r finding.Report) string {
	s := count(len(r.Findings), "finding")
	if n := len(r.Ignored); n > 0 {
		s += fmt.Sprintf(" · %d ignored", n)
	}
	if n := len(r.Unused); n == 1 {
		s += " · 1 ignore entry without effect"
	} else if n > 1 {
		s += fmt.Sprintf(" · %d ignore entries without effect", n)
	}
	if where, ok := badIgnoreFile(r); ok {
		s += " · ignore file not valid" + where
	}
	return s
}

// badIgnoreFile reports whether an ignore file has a mistake, and where the
// first one is: " (line 3)", or "" when that is not known.
func badIgnoreFile(r finding.Report) (where string, ok bool) {
	for _, skip := range r.Skipped {
		if skip.Reason == finding.SkipBadIgnore {
			if skip.Line > 0 {
				where = fmt.Sprintf(" (line %d)", skip.Line)
			}
			return where, true
		}
	}
	return "", false
}

// prefix marks the safe prefix as the start of something longer.
func prefix(f finding.Finding) string {
	if f.Prefix == "" {
		return none
	}
	return f.Prefix + "…"
}

func mode(f finding.Finding) string {
	if !f.PermKnown {
		return none
	}
	return fmt.Sprintf("%04o", f.Perm)
}

func age(f finding.Finding, now time.Time) string {
	days, ok := f.AgeDays(now)
	if !ok {
		return none
	}
	return strconv.Itoa(days) + "d"
}

func why(f finding.Finding) string {
	return strings.Join(f.Reasons, "; ")
}

func timestamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

// window describes the incident window, for example "72h (since 2026-...)".
func window(t finding.Triage) string {
	length := t.Since.String() // "72h0m0s"
	if strings.HasSuffix(length, "m0s") {
		length = strings.TrimSuffix(length, "0s")
	}
	if strings.HasSuffix(length, "h0m") {
		length = strings.TrimSuffix(length, "0m")
	}
	return length + " (since " + timestamp(t.Report.Generated.Add(-t.Since)) + ")"
}

// rootList joins the scanned roots, each passed through escape.
func rootList(roots []finding.Root, escape func(string) string) string {
	labels := make([]string, len(roots))
	for i, root := range roots {
		labels[i] = escape(root.Label)
	}
	return strings.Join(labels, ", ")
}

// count is "1 finding", "2 findings".
func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

// stepCounts returns the number of steps per severity.
func stepCounts(steps []finding.Step) (critical, high, medium, low int) {
	fs := make([]finding.Finding, len(steps))
	for i, step := range steps {
		fs[i].Severity = step.Severity
	}
	return finding.Counts(fs)
}
