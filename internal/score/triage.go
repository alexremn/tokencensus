// SPDX-License-Identifier: Apache-2.0

package score

import (
	"cmp"
	"slices"
	"time"

	"github.com/alexremn/tokencensus/internal/finding"
)

const (
	presetGitHubCI = "github-ci"
	presetAll      = "all"
)

// Presets returns the incident presets that Triage knows.
func Presets() []string {
	return []string{"ai-cli", "mcp", presetGitHubCI, "anthropic", "openai", "aws", presetAll}
}

// PresetNeedsCI reports whether the preset is useless without the CI scanners.
func PresetNeedsCI(incident string) bool {
	return incident == presetGitHubCI || incident == presetAll
}

// concerns reports whether a finding matters in an incident of the given preset.
func concerns(incident string, f finding.Finding) bool {
	switch incident {
	case presetAll:
		return true
	case presetGitHubCI:
		return f.Group == finding.GroupCI || f.Class == finding.ClassRunnerToken || f.Provider == "github"
	case string(finding.GroupAICLI): // an MCP server runs inside an AI tool
		return f.Group == finding.GroupAICLI || f.Group == finding.GroupMCP
	case string(finding.GroupMCP):
		return f.Group == finding.GroupMCP
	default: // the other presets are named after a provider
		return f.Provider == incident
	}
}

// Triage narrows a scored report to the credentials an incident preset selects,
// with every place they were found, and builds the rotation checklist. A
// positive since is how long ago the incident began. ok is false for an unknown
// preset.
func Triage(r finding.Report, incident string, since time.Duration) (t finding.Triage, ok bool) {
	if !slices.Contains(Presets(), incident) {
		return finding.Triage{}, false
	}
	selected := map[string]bool{} // by fingerprint
	for _, f := range r.Findings {
		if hasFingerprint(f) && concerns(incident, f) {
			selected[f.Fingerprint] = true
		}
	}
	r.Findings = filter(r.Findings, func(f finding.Finding) bool {
		return concerns(incident, f) || selected[f.Fingerprint]
	})
	steps := checklist(r.Findings)
	if since > 0 {
		start := r.Generated.Add(-since)
		for i := range steps {
			steps[i].Since = sinceState(steps[i].Findings, start)
		}
	}
	// Steps of one severity are already in path order, which a stable sort keeps.
	slices.SortStableFunc(steps, func(a, b finding.Step) int {
		return cmp.Or(
			cmp.Compare(b.Severity.Rank(), a.Severity.Rank()),
			cmp.Compare(slices.Index(sinceOrder, a.Since), slices.Index(sinceOrder, b.Since)),
			cmp.Compare(a.Title, b.Title),
		)
	})
	return finding.Triage{Report: r, Incident: incident, Since: since, Steps: steps}, true
}

// checklist makes one step per distinct credential and one per other finding.
// fs is sorted by severity, so the first finding of a step is its worst.
func checklist(fs []finding.Finding) []finding.Step {
	var steps []finding.Step
	stepOf := map[string]int{} // by fingerprint
	for _, f := range fs {
		if i, seen := stepOf[f.Fingerprint]; seen {
			steps[i].Findings = append(steps[i].Findings, f)
			continue
		}
		if hasFingerprint(f) {
			stepOf[f.Fingerprint] = len(steps)
		}
		steps = append(steps, finding.Step{
			Severity: f.Severity, Title: f.Title, Action: actionFor(f), Findings: []finding.Finding{f},
		})
	}
	return steps
}

var sinceOrder = []finding.Since{
	finding.SinceUnchanged, finding.SinceUnknown, finding.SinceChanged, finding.SinceNotAsked,
}

// sinceState compares the files of one step with the start of the incident.
// One file that was not rewritten since then still holds the exposed value.
func sinceState(fs []finding.Finding, start time.Time) finding.Since {
	if fs[0].Kind == finding.KindPosture {
		return finding.SinceNotAsked
	}
	state := finding.SinceChanged
	for _, f := range fs {
		switch {
		case f.ModTime.IsZero():
			state = finding.SinceUnknown
		case f.ModTime.Before(start):
			return finding.SinceUnchanged
		}
	}
	return state
}
