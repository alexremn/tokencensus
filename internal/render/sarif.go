// SPDX-License-Identifier: Apache-2.0

package render

import (
	"fmt"
	"io"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/alexremn/tokencensus/internal/finding"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID                   string              `json:"id"`
	Name                 string              `json:"name"`
	ShortDescription     sarifText           `json:"shortDescription"`
	FullDescription      sarifText           `json:"fullDescription"`
	Help                 sarifText           `json:"help"`
	DefaultConfiguration sarifConfiguration  `json:"defaultConfiguration"`
	Properties           sarifRuleProperties `json:"properties"`
}

type sarifConfiguration struct {
	Level string `json:"level"`
}

type sarifRuleProperties struct {
	Tags             []string `json:"tags"`
	SecuritySeverity string   `json:"security-severity"`
}

type sarifResult struct {
	RuleID              string                `json:"ruleId"`
	RuleIndex           int                   `json:"ruleIndex"`
	Level               string                `json:"level"`
	Message             sarifText             `json:"message"`
	Locations           []sarifLocation       `json:"locations"`
	PartialFingerprints map[string]string     `json:"partialFingerprints"`
	Properties          sarifResultProperties `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId,omitempty"`
}

// sarifRegion has no columns: a column range would reveal a value's length.
type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifResultProperties struct {
	Severity    string `json:"severity"`
	Points      int    `json:"points"`
	Kind        string `json:"kind"`
	Class       string `json:"class,omitempty"`
	Provider    string `json:"provider"`
	Prefix      string `json:"prefix,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Git         string `json:"git"`
}

// SARIF writes a scan as a SARIF 2.1.0 log for code scanning.
func SARIF(w io.Writer, r finding.Report) error {
	rules := sarifRules(r.Findings)
	results := make([]sarifResult, len(r.Findings))
	for i, f := range r.Findings {
		results[i] = sarifFinding(f)
		results[i].RuleIndex = slices.IndexFunc(rules, func(rule sarifRule) bool { return rule.ID == f.Rule })
	}
	return writeJSON(w, sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "tokencensus",
				Version:        r.Version,
				InformationURI: "https://github.com/alexremn/tokencensus",
				Rules:          rules,
			}},
			Results: results,
		}},
	})
}

// sarifRules describes each distinct rule, sorted by id. A rule shows the
// highest base of its findings: one rule can cover a static key and a temporary
// one, and the level must not depend on which of them comes first.
func sarifRules(fs []finding.Finding) []sarifRule {
	highest := map[string]finding.Finding{}
	for _, f := range fs {
		if known, ok := highest[f.Rule]; !ok || f.Base > known.Base {
			highest[f.Rule] = f
		}
	}
	rules := []sarifRule{}
	for _, id := range slices.Sorted(maps.Keys(highest)) {
		f := highest[id]
		level, score := sarifSeverity(finding.SeverityOf(f.Base))
		rules = append(rules, sarifRule{
			ID:                   id,
			Name:                 f.Title,
			ShortDescription:     sarifText{f.Title},
			FullDescription:      sarifText{f.Why},
			Help:                 sarifText{f.Why + ". Run `tokencensus triage` for rotation steps."},
			DefaultConfiguration: sarifConfiguration{level},
			Properties:           sarifRuleProperties{Tags: []string{"security"}, SecuritySeverity: score},
		})
	}
	return rules
}

// sarifSeverity returns the SARIF level and a score in GitHub's band for s.
func sarifSeverity(s finding.Severity) (level, score string) {
	switch s {
	case finding.Critical:
		return "error", "9.5"
	case finding.High:
		return "error", "8.0"
	case finding.Medium:
		return "warning", "5.5"
	default:
		return "note", "2.0"
	}
}

func sarifFinding(f finding.Finding) sarifResult {
	level, _ := sarifSeverity(f.Severity)
	what := f.Title
	if f.Key != "" {
		what += " at key " + f.Key
	}
	return sarifResult{
		RuleID: f.Rule,
		Level:  level,
		Message: sarifText{sarifMessage(
			fmt.Sprintf("%s: %s (%s). %s.", what, f.Severity, count(f.Points, "point"), why(f)))},
		Locations: []sarifLocation{{PhysicalLocation: sarifPhysicalLocation{
			ArtifactLocation: sarifPath(f),
			Region:           sarifRegion{StartLine: max(f.Line, 1)},
		}}},
		PartialFingerprints: map[string]string{"tokencensus/v1": f.ID},
		Properties: sarifResultProperties{
			Severity:    string(f.Severity),
			Points:      f.Points,
			Kind:        string(f.Kind),
			Class:       string(f.Class),
			Provider:    f.Provider,
			Prefix:      f.Prefix,
			Fingerprint: f.Fingerprint,
			Git:         string(f.Git),
		},
	}
}

// messageEscaper removes the two constructs that are active in a plain-text
// SARIF message: {0} is a placeholder and [text](uri) is a link (SARIF 2.1.0,
// 3.11.5 and 3.11.6). A backslash before the bracket would not do, because the
// text can bring its own backslash.
var messageEscaper = strings.NewReplacer("{", "{{", "}", "}}", "](", "] (")

func sarifMessage(s string) string {
	return messageEscaper.Replace(plain(s))
}

// sarifPath locates the file. Only a relative path inside a repository can be
// resolved by code scanning, so only that one gets a base id.
func sarifPath(f finding.Finding) sarifArtifact {
	switch {
	case strings.HasPrefix(f.Path, "/"):
		return sarifArtifact{URI: "file://" + escapePath(f.Path)}
	case hasWindowsDrive(f):
		return sarifArtifact{URI: "file:///" + f.Path[:2] + escapePath(f.Path[2:])}
	case f.Scope == finding.ScopeRepo:
		return sarifArtifact{URI: escapePath(f.Path), URIBaseID: "%SRCROOT%"}
	default:
		return sarifArtifact{URI: escapePath(f.Path)}
	}
}

// hasWindowsDrive reports whether the path starts with a drive such as "C:/".
// File modes are known everywhere but on Windows; where they are known, "C:" is
// an ordinary directory name.
func hasWindowsDrive(f finding.Finding) bool {
	return !f.PermKnown && len(f.Path) > 2 && f.Path[1:3] == ":/"
}

// escapePath percent-encodes each segment. PathEscape keeps ":", which would
// turn a directory named "javascript:x" into a URI scheme.
func escapePath(path string) string {
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		segments[i] = strings.ReplaceAll(url.PathEscape(segment), ":", "%3A")
	}
	return strings.Join(segments, "/")
}
