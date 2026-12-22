// SPDX-License-Identifier: Apache-2.0

// Package score turns findings into severities, rotation checklists and policy
// verdicts. It sees sanitised findings only, never a file or a value.
package score

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	"github.com/alexremn/tokencensus/internal/finding"
)

const (
	expiresSoon = 24 * time.Hour
	staleDays   = 90
	oldDays     = 180
	minPoints   = 1
	maxGuess    = 3 // MEDIUM

	// rulePossible is the rule of a credential that only its key name and the
	// look of its value speak for. Cache keys and identifiers look the same.
	rulePossible = "possible-secret"
)

// lifetimes are the longest lives, in hours, of credentials whose shape proves
// that they end. A workflow's GITHUB_TOKEN is an installation token too and can
// live for 24 hours on a self-hosted runner. GitHub's refresh tokens last six
// months.
var lifetimes = map[string]int{
	"github-app-installation-token":  24,
	"aws-temporary-access-key-id":    36,
	"github-refresh-token":           184 * 24,
	"aws-bedrock-api-key-short-term": 12,
}

// endsByItself lists rules of credentials that end at a time nobody can tell
// from the file. Age neither makes them worse nor proves that they ended: other
// services than AWS use the same key names and can have longer lifetimes.
var endsByItself = []string{"aws-session-token", "aws-temporary-secret-access-key", "gitlab-ci-job-token"}

// outlived reports whether the file of f was last written longer ago than such
// a credential can live, and says so.
func outlived(f finding.Finding, now time.Time) (reason string, ok bool) {
	hours, isFixed := lifetimes[f.Rule]
	if !isFixed || f.ModTime.IsZero() || now.Sub(f.ModTime) <= time.Duration(hours)*time.Hour {
		return "", false
	}
	limit := fmt.Sprintf("%d hours", hours)
	if hours > 48 {
		limit = fmt.Sprintf("%d days", hours/24)
	}
	return fmt.Sprintf("last written more than %s ago, longer than such a credential lives: expired; remove it", limit), true
}

// Apply returns a scored copy of fs, sorted by severity, path, line, key and
// rule. Reuse is counted over fs, so pass every finding of the scan and filter
// afterwards.
func Apply(fs []finding.Finding, now time.Time) []finding.Finding {
	// Per scope, so that a repository cannot test a guess against the home directory.
	type secret struct {
		scope       finding.Scope
		fingerprint string
	}
	files := map[secret]map[string]bool{} // the paths that hold it
	for _, f := range fs {
		if !hasFingerprint(f) {
			continue
		}
		s := secret{f.Scope, f.Fingerprint}
		if files[s] == nil {
			files[s] = map[string]bool{}
		}
		files[s][f.Path] = true
	}
	scored := slices.Clone(fs)
	for i := range scored {
		f := &scored[i]
		f.Reuse = 0
		if f.Kind == finding.KindCredential {
			f.Reuse = max(1, len(files[secret{f.Scope, f.Fingerprint}]))
		}
		f.Points, f.Reasons = points(*f, now)
		f.Severity = finding.SeverityOf(f.Points)
	}
	slices.SortStableFunc(scored, func(a, b finding.Finding) int {
		return cmp.Or(
			cmp.Compare(b.Severity.Rank(), a.Severity.Rank()),
			cmp.Compare(a.Path, b.Path),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.Key, b.Key),
			cmp.Compare(a.Rule, b.Rule),
		)
	})
	return scored
}

// hasFingerprint reports whether f can be recognised in another place. A
// credential may lack a fingerprint (a private key whose body was not read);
// two of those are not known to be the same credential.
func hasFingerprint(f finding.Finding) bool {
	return f.Kind == finding.KindCredential && f.Fingerprint != ""
}

// points applies the modifiers to the base of f and explains each of them.
func points(f finding.Finding, now time.Time) (total int, reasons []string) {
	total = f.Base
	reasons = []string{fmt.Sprintf("%s (base %d)", f.Why, f.Base)}
	if f.Kind != finding.KindCredential {
		return total, reasons
	}
	expiry := f.Expires.UTC().Format(time.DateOnly)
	if f.Expired(now) {
		return minPoints, append(reasons, "expired on "+expiry+": no longer usable; remove it")
	}
	if reason, ok := outlived(f, now); ok {
		return minPoints, append(reasons, reason)
	}

	modify := func(delta int, reason string) {
		total += delta
		reasons = append(reasons, fmt.Sprintf("%s (%+d)", reason, delta))
	}
	expiryKnown := !f.Expires.IsZero()
	isExpiringSoon := expiryKnown && f.Expires.Sub(now) <= expiresSoon
	if isExpiringSoon {
		modify(-1, "expires within 24h")
	}
	if f.Scope == finding.ScopeHome && (f.GroupReadable() || f.WorldReadable()) {
		modify(1, fmt.Sprintf("file mode %04o is group/world-readable", f.Perm))
	}
	if days, ok := f.AgeDays(now); ok && !expiryKnown && lifetimes[f.Rule] == 0 && !slices.Contains(endsByItself, f.Rule) {
		age := fmt.Sprintf("not modified for %d days", days)
		if !f.Issued.IsZero() {
			age = fmt.Sprintf("issued %d days ago", days)
		}
		switch {
		case days >= oldDays:
			modify(2, fmt.Sprintf("%s (>= %d) and no known expiry", age, oldDays))
		case days >= staleDays:
			modify(1, fmt.Sprintf("%s (>= %d) and no known expiry", age, staleDays))
		}
	}
	if f.Git == finding.GitTracked {
		modify(2, "file is tracked by git (committed or staged)")
	}
	if f.Reuse >= 2 {
		modify(1, fmt.Sprintf("same credential found in %d files", f.Reuse))
	}
	if f.Rule == rulePossible && total > maxGuess {
		modify(maxGuess-total, "only a key name and a random-looking value speak for a secret: no more than MEDIUM")
	}
	if expiryKnown && !isExpiringSoon {
		reasons = append(reasons, "expires on "+expiry)
	}
	return max(minPoints, total), reasons
}

// FilterProviders returns the findings of the given providers; an empty list
// keeps all of them.
func FilterProviders(fs []finding.Finding, providers []string) []finding.Finding {
	if len(providers) == 0 {
		return fs
	}
	return filter(fs, func(f finding.Finding) bool { return slices.Contains(providers, f.Provider) })
}

// SplitIgnored returns the findings that no ignore file accepts, and the others.
func SplitIgnored(fs []finding.Finding) (open, ignored []finding.Finding) {
	return filter(fs, func(f finding.Finding) bool { return f.Ignored == "" }),
		filter(fs, func(f finding.Finding) bool { return f.Ignored != "" })
}

func filter(fs []finding.Finding, keep func(finding.Finding) bool) []finding.Finding {
	var kept []finding.Finding
	for _, f := range fs {
		if keep(f) {
			kept = append(kept, f)
		}
	}
	return kept
}
