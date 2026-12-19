// SPDX-License-Identifier: Apache-2.0

package score_test

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/alexremn/tokencensus/internal/finding"
	"github.com/alexremn/tokencensus/internal/score"
)

// violations returns "policy path" for each violation, in order.
func violations(p finding.Policy, fs ...finding.Finding) []string {
	var vs []string
	for _, v := range score.Evaluate(report(fs...), p).Violations {
		vs = append(vs, v.Policy+" "+v.Finding.Path)
	}
	return vs
}

func TestFailOnAcceptsThreeSeveritiesInAnyLetterCase(t *testing.T) {
	for in, want := range map[string]finding.Severity{
		"critical": finding.Critical, "HIGH": finding.High, "Medium": finding.Medium,
	} {
		if got, ok := score.ParseFailOn(in); !ok || got != want {
			t.Errorf("ParseFailOn(%q) = %q, %v; want %q, true", in, got, ok, want)
		}
	}
	for _, in := range []string{"low", "none", "", " high", "high,medium"} {
		if got, ok := score.ParseFailOn(in); ok {
			t.Errorf("ParseFailOn(%q) is accepted as %q", in, got)
		}
	}
}

func TestFailOnFiresAtAndAboveItsSeverityForEveryKind(t *testing.T) {
	fs := []finding.Finding{
		credential(base(5), path("critical"), fingerprint("a")),
		credential(base(4), path("high"), notCredential(finding.KindPosture)),
		credential(base(3), path("medium"), notCredential(finding.KindLogin)),
		credential(base(1), path("low"), fingerprint("b")),
	}
	for failOn, want := range map[finding.Severity][]string{
		finding.Critical: {"fail-on critical"},
		finding.High:     {"fail-on critical", "fail-on high"},
		finding.Medium:   {"fail-on critical", "fail-on high", "fail-on medium"},
	} {
		if got := violations(finding.Policy{FailOn: failOn}, fs...); !slices.Equal(got, want) {
			t.Errorf("fail-on %s: %q, want %q", failOn, got, want)
		}
	}
}

func TestMaxAgeFiresOnlyForUsableCredentialsOlderThanTheLimit(t *testing.T) {
	fs := []finding.Finding{
		credential(base(1), path("at the limit"), fingerprint("a"), modifiedAgo(31*day-time.Second)),
		credential(base(1), path("over by mtime"), fingerprint("b"), modifiedAgo(31*day)),
		credential(base(1), path("over by issue date"), fingerprint("c"), issuedAgo(31*day)),
		credential(base(1), path("expired"), fingerprint("d"), modifiedAgo(400*day), expiresIn(-day)),
		credential(base(1), path("past its lifetime"), fingerprint("f"), modifiedAgo(400*day), rule("aws-temporary-access-key-id")),
		credential(base(1), path("session token"), fingerprint("g"), modifiedAgo(400*day), rule("aws-session-token")),
		credential(base(1), path("login"), notCredential(finding.KindLogin), modifiedAgo(400*day)),
		credential(base(1), path("posture"), notCredential(finding.KindPosture), modifiedAgo(400*day)),
		credential(base(1), path("unknown age"), fingerprint("e"), func(f *finding.Finding) { f.ModTime = time.Time{} }),
	}

	got := violations(finding.Policy{FailOn: finding.Critical, MaxAgeDays: 30}, fs...)

	if want := []string{"max-age over by issue date", "max-age over by mtime", "max-age session token"}; !slices.Equal(got, want) {
		t.Errorf("violations %q, want %q", got, want)
	}
	if got := violations(finding.Policy{FailOn: finding.Critical}, fs...); len(got) != 0 {
		t.Errorf("max-age is off and still reports %q", got)
	}
}

func TestWorldReadableUsesTheWorldBitInAnyScope(t *testing.T) {
	fs := []finding.Finding{
		credential(base(1), path("home 0604"), fingerprint("a"), mode(0o604)),
		credential(base(1), path("repo 0644"), fingerprint("b"), mode(0o644), inRepo),
		credential(base(1), path("group 0640"), fingerprint("c"), mode(0o640)),
		credential(base(1), path("unknown mode"), fingerprint("d"), mode(0o644), func(f *finding.Finding) { f.PermKnown = false }),
		credential(base(1), path("posture 0644"), mode(0o644), notCredential(finding.KindPosture)),
	}

	got := violations(finding.Policy{FailOn: finding.Critical, FailWorldReadable: true}, fs...)

	if want := []string{"world-readable home 0604", "world-readable repo 0644"}; !slices.Equal(got, want) {
		t.Errorf("violations %q, want %q", got, want)
	}
	if got := violations(finding.Policy{FailOn: finding.Critical}, fs...); len(got) != 0 {
		t.Errorf("world-readable is off and still reports %q", got)
	}
}

func TestViolationsAreSortedLikeTheFindingsThenByPolicy(t *testing.T) {
	all := finding.Policy{FailOn: finding.High, MaxAgeDays: 90, FailWorldReadable: true}

	got := violations(all,
		credential(base(1), path("a"), fingerprint("a"), mode(0o644)),
		credential(base(4), path("c"), fingerprint("c"), mode(0o644), modifiedAgo(100*day)),
		credential(base(4), path("b"), fingerprint("b"), mode(0o644), modifiedAgo(100*day)),
	)

	want := []string{
		"fail-on b", "max-age b", "world-readable b",
		"fail-on c", "max-age c", "world-readable c",
		"world-readable a",
	}
	if !slices.Equal(got, want) {
		t.Errorf("violations %q, want %q", got, want)
	}
}

func TestVerdictCarriesTheReportAndThePolicy(t *testing.T) {
	r, p := report(credential()), finding.Policy{FailOn: finding.High, MaxAgeDays: 7}

	got := score.Evaluate(r, p)

	if got.Policy != p || len(got.Report.Findings) != 1 || len(got.Violations) != 0 {
		t.Errorf("verdict = %+v; want the given policy, one finding, no violation", got)
	}
}

func TestAnUninspectedPathOfARepositoryIsAViolation(t *testing.T) {
	r := report(credential(base(5)))
	blocking := finding.Skip{Path: "repo/.mcp.json", Reason: finding.SkipParse, Scope: finding.ScopeRepo}
	r.Skipped = []finding.Skip{
		blocking,
		{Path: "repo/.env", Reason: finding.SkipSymlink, Scope: finding.ScopeRepo},
		{Path: "~/.npmrc", Reason: finding.SkipPermission, Scope: finding.ScopeHome},
	}
	withFinding := score.Evaluate(r, finding.Policy{FailOn: finding.High}).Violations
	r.Findings = nil
	alone := score.Evaluate(r, finding.Policy{FailOn: finding.High}).Violations

	want := finding.Violation{Policy: finding.PolicyNotInspected, Skip: blocking}
	if len(alone) != 1 || !reflect.DeepEqual(alone[0], want) {
		t.Errorf("violations without findings = %+v, want only the unreadable repository file", alone)
	}
	if len(withFinding) != 2 || withFinding[0].Policy != finding.PolicyFailOn || !reflect.DeepEqual(withFinding[1], want) {
		t.Errorf("violations = %+v, want fail-on before not-inspected", withFinding)
	}
}
