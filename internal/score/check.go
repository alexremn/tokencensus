// SPDX-License-Identifier: Apache-2.0

package score

import (
	"strings"

	"github.com/alexremn/tokencensus/internal/finding"
)

// ParseFailOn reads a --fail-on value: critical, high or medium in any letter case.
func ParseFailOn(s string) (finding.Severity, bool) {
	for _, severity := range []finding.Severity{finding.Critical, finding.High, finding.Medium} {
		if strings.EqualFold(s, string(severity)) {
			return severity, true
		}
	}
	return "", false
}

// Evaluate applies the policy to a scored report. One finding can break several
// policies, and so does a path of a repository that was not inspected. Ages are
// measured at r.Generated.
func Evaluate(r finding.Report, p finding.Policy) finding.Verdict {
	v := finding.Verdict{Report: r, Policy: p}
	violate := func(policy string, f finding.Finding) {
		v.Violations = append(v.Violations, finding.Violation{Policy: policy, Finding: f})
	}
	// The findings are sorted, and the policies are checked in the order of
	// their names, so the violations need no sorting.
	for _, f := range r.Findings {
		if f.Severity.Rank() >= p.FailOn.Rank() {
			violate(finding.PolicyFailOn, f)
		}
		if f.Kind != finding.KindCredential {
			continue
		}
		days, ok := f.AgeDays(r.Generated)
		_, hasEnded := outlived(f, r.Generated)
		if p.MaxAgeDays > 0 && ok && days > p.MaxAgeDays && !f.Expired(r.Generated) && !hasEnded {
			violate(finding.PolicyMaxAge, f)
		}
		if p.FailWorldReadable && f.WorldReadable() {
			violate(finding.PolicyWorldReadable, f)
		}
	}
	for _, skip := range r.Skipped {
		if skip.Blocks() {
			v.Violations = append(v.Violations, finding.Violation{Policy: finding.PolicyNotInspected, Skip: skip})
		}
	}
	return v
}
