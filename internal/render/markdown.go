// SPDX-License-Identifier: Apache-2.0

package render

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/alexremn/tokencensus/internal/finding"
)

// detailsMarker separates the counts, which are safe to publish, from paths
// and key names. The GitHub Action cuts the summary here.
const detailsMarker = "<!-- tokencensus:details -->"

// cellEscaper keeps a pipe inside its table cell. A backslash before a pipe is
// replaced, because renderers disagree on whether `\\|` ends the cell.
var cellEscaper = strings.NewReplacer(`\|`, `/\|`, `|`, `\|`)

// mdCode puts s in a code span that its content cannot close, so that HTML,
// links and mentions in it stay text.
func mdCode(s string) string {
	if s == "" {
		return none
	}
	return "`" + strings.ReplaceAll(plain(s), "`", "'") + "`"
}

func mdRow(b *strings.Builder, cells ...string) {
	for _, cell := range cells {
		b.WriteString("| " + cellEscaper.Replace(cell) + " ")
	}
	b.WriteString("|\n")
}

// Markdown writes a scan for a pull request or a step summary.
func Markdown(w io.Writer, r finding.Report) error {
	var b strings.Builder
	b.WriteString("# tokencensus scan\n\n")
	critical, high, medium, low := finding.Counts(r.Findings)
	mdRow(&b, "Severity", "Count")
	mdRow(&b, "---", "---")
	mdRow(&b, string(finding.Critical), strconv.Itoa(critical))
	mdRow(&b, string(finding.High), strconv.Itoa(high))
	mdRow(&b, string(finding.Medium), strconv.Itoa(medium))
	mdRow(&b, string(finding.Low), strconv.Itoa(low))
	b.WriteString("\n")
	if n := len(r.Skipped); n == 1 {
		b.WriteString("1 path was not inspected.\n\n")
	} else if n > 1 {
		fmt.Fprintf(&b, "%d paths were not inspected.\n\n", n)
	}
	if n := len(r.Ignored); n == 1 {
		b.WriteString("1 finding was ignored.\n\n")
	} else if n > 1 {
		fmt.Fprintf(&b, "%d findings were ignored.\n\n", n)
	}
	if n := len(r.Unused); n == 1 {
		b.WriteString("1 ignore entry has no effect.\n\n")
	} else if n > 1 {
		fmt.Fprintf(&b, "%d ignore entries have no effect.\n\n", n)
	}
	if where, ok := badIgnoreFile(r); ok {
		b.WriteString("An ignore file is not valid" + where + ", so none of its entries counts.\n\n")
	}
	b.WriteString(detailsMarker + "\n\n")

	if len(r.Findings) == 0 {
		b.WriteString(emptyScan(r) + rootList(r.Roots, mdCode) + "\n")
	} else {
		mdFindings(&b, r)
	}
	mdSkipped(&b, r.Skipped)
	if len(r.Unused) > 0 {
		b.WriteString("\n## Ignore entries without effect\n\n")
		for _, entry := range r.Unused {
			b.WriteString("- " + mdCode(atLine(entry.Path, entry.Line)) + "\n")
		}
	}
	return write(w, b.String())
}

func mdFindings(b *strings.Builder, r finding.Report) {
	mdRow(b, "Severity", "Kind", "Class", "Provider", "Prefix", "Location", "Key", "Age", "Mode", "Why")
	mdRow(b, "---", "---", "---", "---", "---", "---", "---", "---", "---", "---")
	for _, f := range r.Findings {
		shownPrefix := none
		if f.Prefix != "" {
			shownPrefix = mdCode(prefix(f))
		}
		mdRow(b, string(f.Severity), string(f.Kind), orNone(string(f.Class)), f.Provider, shownPrefix,
			mdCode(location(f)), mdCode(f.Key), age(f, r.Generated), mode(f), plain(why(f)))
	}
}

func mdSkipped(b *strings.Builder, skips []finding.Skip) {
	if len(skips) == 0 {
		return
	}
	b.WriteString("\n## Not inspected\n\n")
	for _, skip := range skips {
		b.WriteString("- " + string(skip.Reason) + ": " + mdCode(atLine(skip.Path, skip.Line)) + "\n")
	}
}

// TriageMarkdown writes the rotation checklist as a task list.
func TriageMarkdown(w io.Writer, t finding.Triage) error {
	var b strings.Builder
	b.WriteString("# tokencensus triage\n\nIncident: " + t.Incident)
	if t.Since > 0 {
		b.WriteString(" · window: " + window(t))
	}
	b.WriteString("\n\n")
	if len(t.Steps) == 0 {
		b.WriteString("Nothing to rotate for incident " + t.Incident + " in: " + rootList(t.Report.Roots, mdCode) + "\n")
	}
	for _, step := range t.Steps {
		fmt.Fprintf(&b, "- [ ] **%s** %s — %s\n", step.Severity, step.Title, step.Action)
		for _, f := range step.Findings {
			b.WriteString("  - at " + mdCode(location(f)) + " key " + mdCode(f.Key) + "\n")
		}
		if hint := sinceHints[step.Since]; hint != "" {
			b.WriteString("  - " + hint + "\n")
		}
	}
	mdSkipped(&b, t.Report.Skipped)
	return write(w, b.String())
}
