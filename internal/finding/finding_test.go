// SPDX-License-Identifier: Apache-2.0

package finding_test

import (
	"testing"
	"time"

	"github.com/alexremn/tokencensus/internal/finding"
)

var now = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func TestPointsMapToSeveritiesAtEveryBoundary(t *testing.T) {
	for points, want := range map[int]finding.Severity{
		-1: finding.Low,
		0:  finding.Low,
		1:  finding.Low,
		2:  finding.Medium,
		3:  finding.Medium,
		4:  finding.High,
		5:  finding.Critical,
		9:  finding.Critical,
	} {
		if got := finding.SeverityOf(points); got != want {
			t.Errorf("SeverityOf(%d) = %s, want %s", points, got, want)
		}
	}
}

func TestRankOrdersSeveritiesAndPutsUnknownLast(t *testing.T) {
	order := []finding.Severity{finding.Critical, finding.High, finding.Medium, finding.Low, "other"}
	for i, want := range []int{4, 3, 2, 1, 0} {
		if got := order[i].Rank(); got != want {
			t.Errorf("%q.Rank() = %d, want %d", order[i], got, want)
		}
	}
}

func TestAgeUsesIssuedWhenKnownElseModTime(t *testing.T) {
	issued, modified := now.Add(-50*time.Hour), now.Add(-10*time.Hour)

	fromIssued, ok1 := finding.Finding{Issued: issued, ModTime: modified}.Age(now)
	fromModTime, ok2 := finding.Finding{ModTime: modified}.Age(now)

	if !ok1 || fromIssued != 50*time.Hour {
		t.Errorf("age with both times = %v, %v; want 50h, true", fromIssued, ok1)
	}
	if !ok2 || fromModTime != 10*time.Hour {
		t.Errorf("age with a mtime only = %v, %v; want 10h, true", fromModTime, ok2)
	}
}

func TestATimeInTheFutureIsAgeZero(t *testing.T) {
	later := now.Add(50 * time.Hour)
	for name, f := range map[string]finding.Finding{"issued": {Issued: later}, "modified": {ModTime: later}} {
		age, known := f.Age(now)
		days, daysKnown := f.AgeDays(now)
		if age != 0 || days != 0 || !known || !daysKnown {
			t.Errorf("%s in the future: age %v (%v), %d days (%v); want 0 and known", name, age, known, days, daysKnown)
		}
	}
}

func TestAgeIsUnknownWhenBothTimesAreZero(t *testing.T) {
	if _, ok := (finding.Finding{}).Age(now); ok {
		t.Error("Age reports a known age without any time")
	}
	if _, ok := (finding.Finding{}).AgeDays(now); ok {
		t.Error("AgeDays reports a known age without any time")
	}
}

func TestAgeDaysAreRoundedDown(t *testing.T) {
	for age, want := range map[time.Duration]int{
		0:                             0,
		24*time.Hour - time.Second:    0,
		24 * time.Hour:                1,
		90*24*time.Hour - time.Second: 89,
		90 * 24 * time.Hour:           90,
	} {
		got, ok := finding.Finding{ModTime: now.Add(-age)}.AgeDays(now)
		if !ok || got != want {
			t.Errorf("AgeDays for %v = %d, %v; want %d, true", age, got, ok, want)
		}
	}
}

func TestReadableByOthersNeedsAKnownMode(t *testing.T) {
	for _, tc := range []struct {
		perm         uint32
		known        bool
		group, world bool
	}{
		{0o644, true, true, true},
		{0o640, true, true, false},
		{0o604, true, false, true},
		{0o600, true, false, false},
		{0o733, true, false, false},
		{0o644, false, false, false},
	} {
		f := finding.Finding{Perm: tc.perm, PermKnown: tc.known}
		if f.GroupReadable() != tc.group || f.WorldReadable() != tc.world {
			t.Errorf("mode %04o known=%v: group=%v world=%v, want %v %v",
				tc.perm, tc.known, f.GroupReadable(), f.WorldReadable(), tc.group, tc.world)
		}
	}
}

func TestExpiryIsInclusiveAndZeroNeverExpires(t *testing.T) {
	for name, tc := range map[string]struct {
		expires time.Time
		want    bool
	}{
		"one second ago":  {now.Add(-time.Second), true},
		"exactly now":     {now, true},
		"in one second":   {now.Add(time.Second), false},
		"no known expiry": {time.Time{}, false},
	} {
		if got := (finding.Finding{Expires: tc.expires}).Expired(now); got != tc.want {
			t.Errorf("%s: Expired = %v, want %v", name, got, tc.want)
		}
	}
}

func TestCountsCountsPerSeverity(t *testing.T) {
	var fs []finding.Finding
	for severity, n := range map[finding.Severity]int{
		finding.Critical: 1, finding.High: 2, finding.Medium: 3, finding.Low: 4,
	} {
		for range n {
			fs = append(fs, finding.Finding{Severity: severity})
		}
	}

	critical, high, medium, low := finding.Counts(fs)

	if critical != 1 || high != 2 || medium != 3 || low != 4 {
		t.Errorf("Counts = %d, %d, %d, %d; want 1, 2, 3, 4", critical, high, medium, low)
	}
}

func TestOnlyUninspectedRepositoryContentBlocks(t *testing.T) {
	tests := []struct {
		skip finding.Skip
		want bool
	}{
		{finding.Skip{Scope: finding.ScopeRepo, Reason: finding.SkipParse}, true},
		{finding.Skip{Scope: finding.ScopeRepo, Reason: finding.SkipWalkLimit}, true},
		{finding.Skip{Scope: finding.ScopeRepo, Reason: finding.SkipFindingLimit}, true},
		{finding.Skip{Scope: finding.ScopeRepo, Reason: finding.SkipSymlink}, false},
		{finding.Skip{Scope: finding.ScopeHome, Reason: finding.SkipPermission}, false},
	}
	for _, tt := range tests {
		if got := tt.skip.Blocks(); got != tt.want {
			t.Errorf("%s in %s: Blocks() = %v, want %v", tt.skip.Reason, tt.skip.Scope, got, tt.want)
		}
	}
}
