// SPDX-License-Identifier: Apache-2.0

package render

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/alexremn/tokencensus/internal/finding"
)

type scanJSON struct {
	Schema    string          `json:"schema"` // "tokencensus.scan/v1"
	Version   string          `json:"version"`
	Generated string          `json:"generated_at"`
	Roots     []rootJSON      `json:"roots"`
	Summary   scanSummaryJSON `json:"summary"`
	Findings  []findingJSON   `json:"findings"`
	Ignored   []ignoredJSON   `json:"ignored"` // accepted by the ignore file of a repository
	Skipped   []skipJSON      `json:"skipped"`
	Unmatched []placeJSON     `json:"unmatched_ignores"` // entries of ignore files that match no finding; only with --ci
}

type rootJSON struct {
	Scope string `json:"scope"` // home | repo
	Path  string `json:"path"`
}

type summaryJSON struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// scanSummaryJSON does not count the ignored findings in its other fields.
type scanSummaryJSON struct {
	summaryJSON
	Ignored int `json:"ignored"`
}

type ignoredJSON struct {
	findingJSON
	Reason string `json:"ignore_reason"`
}

type placeJSON struct {
	Path string `json:"path"`
	Line int    `json:"line"`
}

type skipJSON struct {
	Path   string `json:"path"`
	Line   int    `json:"line,omitempty"`
	Reason string `json:"reason"`
	Scope  string `json:"scope"` // home | repo
}

type findingJSON struct {
	ID            string   `json:"id"`
	Kind          string   `json:"kind"` // credential | login | posture
	Rule          string   `json:"rule"`
	Title         string   `json:"title"`
	Severity      string   `json:"severity"` // CRITICAL | HIGH | MEDIUM | LOW
	Points        int      `json:"points"`
	Reasons       []string `json:"reasons"`
	Group         string   `json:"group"` // ai-cli | mcp | local | ci
	Tool          string   `json:"tool"`
	Provider      string   `json:"provider"`
	Class         string   `json:"class,omitempty"`
	Prefix        string   `json:"prefix,omitempty"`
	Fingerprint   string   `json:"fingerprint,omitempty"`
	Reuse         int      `json:"reuse,omitempty"`
	Path          string   `json:"path"`
	Line          int      `json:"line,omitempty"`
	Key           string   `json:"key,omitempty"`
	Scope         string   `json:"scope"`                    // home | repo
	Mode          string   `json:"mode,omitempty"`           // "0600"; absent when unknown
	GroupReadable *bool    `json:"group_readable,omitempty"` // absent when mode unknown
	WorldReadable *bool    `json:"world_readable,omitempty"`
	ModifiedAt    string   `json:"modified_at,omitempty"`
	AgeDays       *int     `json:"age_days,omitempty"` // absent when unknown
	Git           string   `json:"git"`                // none | untracked | tracked | unknown
	ExpiresAt     string   `json:"expires_at,omitempty"`
	IssuedAt      string   `json:"issued_at,omitempty"`
	Scopes        []string `json:"scopes,omitempty"`
}

type triageJSON struct {
	Schema        string      `json:"schema"` // "tokencensus.triage/v1"
	Version       string      `json:"version"`
	Generated     string      `json:"generated_at"`
	Incident      string      `json:"incident"`
	Since         string      `json:"since,omitempty"`          // as time.Duration.String gives it
	IncidentStart string      `json:"incident_start,omitempty"` // generated_at minus since
	Roots         []rootJSON  `json:"roots"`
	Summary       summaryJSON `json:"summary"` // counts of steps by severity
	Steps         []stepJSON  `json:"steps"`
	Skipped       []skipJSON  `json:"skipped"`
}

type stepJSON struct {
	Severity string        `json:"severity"`
	Title    string        `json:"title"`
	Action   string        `json:"action"`
	Since    string        `json:"since,omitempty"` // unchanged | changed | unknown
	Findings []findingJSON `json:"findings"`
}

// JSON writes a scan as a tokencensus.scan/v1 document.
func JSON(w io.Writer, r finding.Report) error {
	critical, high, medium, low := finding.Counts(r.Findings)
	ignored := make([]ignoredJSON, len(r.Ignored))
	for i, f := range r.Ignored {
		ignored[i] = ignoredJSON{jsonFinding(f, r.Generated), f.Ignored}
	}
	unmatched := make([]placeJSON, len(r.Unmatched))
	for i, entry := range r.Unmatched {
		unmatched[i] = placeJSON(entry)
	}
	return writeJSON(w, scanJSON{
		Schema:    "tokencensus.scan/v1",
		Version:   r.Version,
		Generated: timestamp(r.Generated),
		Roots:     jsonRoots(r.Roots),
		Summary:   scanSummaryJSON{summaryJSON{critical, high, medium, low, len(r.Findings)}, len(r.Ignored)},
		Findings:  jsonFindings(r.Findings, r.Generated),
		Ignored:   ignored,
		Skipped:   jsonSkips(r.Skipped),
		Unmatched: unmatched,
	})
}

// TriageJSON writes the rotation checklist as a tokencensus.triage/v1 document.
func TriageJSON(w io.Writer, t finding.Triage) error {
	critical, high, medium, low := stepCounts(t.Steps)
	doc := triageJSON{
		Schema:    "tokencensus.triage/v1",
		Version:   t.Report.Version,
		Generated: timestamp(t.Report.Generated),
		Incident:  t.Incident,
		Roots:     jsonRoots(t.Report.Roots),
		Summary:   summaryJSON{critical, high, medium, low, len(t.Steps)},
		Steps:     make([]stepJSON, len(t.Steps)),
		Skipped:   jsonSkips(t.Report.Skipped),
	}
	if t.Since > 0 {
		doc.Since = t.Since.String()
		doc.IncidentStart = timestamp(t.Report.Generated.Add(-t.Since))
	}
	for i, step := range t.Steps {
		doc.Steps[i] = stepJSON{
			Severity: string(step.Severity),
			Title:    step.Title,
			Action:   step.Action,
			Since:    string(step.Since),
			Findings: jsonFindings(step.Findings, t.Report.Generated),
		}
	}
	return writeJSON(w, doc)
}

func jsonRoots(roots []finding.Root) []rootJSON {
	out := make([]rootJSON, len(roots))
	for i, root := range roots {
		out[i] = rootJSON{Scope: string(root.Scope), Path: root.Label}
	}
	return out
}

func jsonSkips(skips []finding.Skip) []skipJSON {
	out := make([]skipJSON, len(skips))
	for i, skip := range skips {
		out[i] = skipJSON{Path: skip.Path, Line: skip.Line, Reason: string(skip.Reason), Scope: string(skip.Scope)}
	}
	return out
}

func jsonFindings(fs []finding.Finding, now time.Time) []findingJSON {
	out := make([]findingJSON, len(fs))
	for i, f := range fs {
		out[i] = jsonFinding(f, now)
	}
	return out
}

func jsonFinding(f finding.Finding, now time.Time) findingJSON {
	out := findingJSON{
		ID:          f.ID,
		Kind:        string(f.Kind),
		Rule:        f.Rule,
		Title:       f.Title,
		Severity:    string(f.Severity),
		Points:      f.Points,
		Reasons:     append([]string{}, f.Reasons...),
		Group:       string(f.Group),
		Tool:        f.Tool,
		Provider:    f.Provider,
		Class:       string(f.Class),
		Prefix:      f.Prefix,
		Fingerprint: f.Fingerprint,
		Reuse:       f.Reuse,
		Path:        f.Path,
		Line:        f.Line,
		Key:         f.Key,
		Scope:       string(f.Scope),
		ModifiedAt:  knownTime(f.ModTime),
		Git:         string(f.Git),
		ExpiresAt:   knownTime(f.Expires),
		IssuedAt:    knownTime(f.Issued),
		Scopes:      f.Scopes,
	}
	if f.PermKnown {
		group, world := f.GroupReadable(), f.WorldReadable()
		out.Mode, out.GroupReadable, out.WorldReadable = mode(f), &group, &world
	}
	if days, ok := f.AgeDays(now); ok {
		out.AgeDays = &days
	}
	return out
}

// knownTime is "" for the zero time.
func knownTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return timestamp(t)
}

func writeJSON(w io.Writer, doc any) error {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return err
	}
	return write(w, inertJSON(b.String()))
}

// inertJSON does for a JSON document what plain does for text, without loss:
// non-graphic characters and the second "#" of "##" become \u escapes. Neither
// occurs outside a string, except the encoder's own line breaks.
func inertJSON(doc string) string {
	var b strings.Builder
	afterHash := false
	for _, r := range doc {
		hidden := afterHash && r == '#' || r != '\n' && !unicode.IsGraphic(r)
		afterHash = r == '#' && !hidden
		if !hidden {
			b.WriteRune(r)
			continue
		}
		for _, unit := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&b, `\u%04x`, unit)
		}
	}
	return b.String()
}
