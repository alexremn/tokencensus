// SPDX-License-Identifier: Apache-2.0

package render_test

import (
	"encoding/json"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexremn/tokencensus/internal/finding"
	"github.com/alexremn/tokencensus/internal/render"
)

func decode(t *testing.T, renderTo func(io.Writer) error) map[string]any {
	t.Helper()
	return object(t, output(t, renderTo))
}

func object(t *testing.T, text string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatalf("not a JSON object: %v", err)
	}
	return doc
}

func scanJSON(t *testing.T, r finding.Report) map[string]any {
	t.Helper()
	return decode(t, func(w io.Writer) error { return render.JSON(w, r) })
}

// findingAt returns finding i of the JSON scan of r.
func findingAt(t *testing.T, r finding.Report, i int) map[string]any {
	t.Helper()
	return scanJSON(t, r)["findings"].([]any)[i].(map[string]any)
}

func mustEqual(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %#v\nwant %#v", what, got, want)
	}
}

func TestJSONDescribesTheScan(t *testing.T) {
	got := scanJSON(t, fullReport())

	findings := got["findings"].([]any)
	delete(got, "findings")
	mustEqual(t, "envelope", got, object(t, `{
		"schema": "tokencensus.scan/v1", "version": "dev", "generated_at": "2026-12-01T00:00:00Z",
		"roots": [{"scope": "home", "path": "~"}, {"scope": "repo", "path": "repo"}],
		"summary": {"critical": 1, "high": 1, "medium": 1, "low": 1, "total": 4, "ignored": 0},
		"skipped": [{"path": "~/.kube/config", "reason": "permission_denied", "scope": "home"}],
		"ignored": [], "unmatched_ignores": []
	}`))
	if len(findings) != 4 {
		t.Fatalf("%d findings, want 4", len(findings))
	}
	mustEqual(t, "credential", findings[1], object(t, `{
		"id": "bbbbbbbbbbbbbbbb", "kind": "credential", "rule": "github-pat-classic",
		"title": "GitHub personal access token (classic)", "severity": "HIGH", "points": 4,
		"reasons": ["classic token with account-wide scopes (base 4)"], "group": "local", "tool": "dotenv",
		"provider": "github", "class": "pat", "prefix": "ghp_", "fingerprint": "0123456789abcdef", "reuse": 1,
		"path": "repo/.env", "line": 7, "key": "GITHUB_TOKEN", "scope": "repo", "mode": "0600",
		"group_readable": false, "world_readable": false, "modified_at": "2026-11-21T00:00:00Z", "age_days": 20,
		"git": "tracked", "expires_at": "2027-01-01T00:00:00Z", "issued_at": "2026-11-11T00:00:00Z",
		"scopes": ["repo", "gist"]
	}`))
}

func TestJSONTimesAreUTC(t *testing.T) {
	r := report(awsKey())
	zone := time.FixedZone("east", 2*60*60)
	r.Generated, r.Findings[0].ModTime = r.Generated.In(zone), r.Findings[0].ModTime.In(zone)

	mustEqual(t, "generated_at", scanJSON(t, r)["generated_at"], "2026-12-01T00:00:00Z")
	mustEqual(t, "modified_at", findingAt(t, r, 0)["modified_at"], "2025-10-15T00:00:00Z")
}

func TestJSONLeavesOutWhatIsUnknown(t *testing.T) {
	always := []string{
		"git", "group", "id", "kind", "path", "points", "provider", "reasons", "rule", "scope", "severity", "title", "tool",
	}
	for name, tc := range map[string]struct {
		finding finding.Finding
		extra   []string
	}{
		"login":   {keychainLogin(), []string{"class"}},
		"posture": {writeAll(), []string{"age_days", "group_readable", "key", "line", "mode", "modified_at", "world_readable"}},
		"credential without a fingerprint": {headerOnlyKey(), []string{
			"age_days", "class", "expires_at", "group_readable", "issued_at", "key", "line", "mode", "modified_at",
			"prefix", "reuse", "scopes", "world_readable",
		}},
	} {
		got := findingAt(t, report(tc.finding), 0)

		mustEqual(t, name+" fields", slices.Sorted(maps.Keys(got)), slices.Sorted(slices.Values(append(tc.extra, always...))))
	}
}

func TestJSONKeepsAnAgeOfZeroAndFalseModeBits(t *testing.T) {
	f := writeAll()
	f.Perm = 0

	got := findingAt(t, report(f), 0)

	mustEqual(t, "age_days", got["age_days"], 0.0)
	mustEqual(t, "mode", got["mode"], "0000")
	mustEqual(t, "world_readable", got["world_readable"], false)
}

func TestJSONWritesEmptyListsNeverNull(t *testing.T) {
	empty := scanJSON(t, finding.Report{Generated: generated})
	for _, list := range []string{"roots", "findings", "skipped"} {
		mustEqual(t, list, empty[list], []any{})
	}

	f := awsKey()
	f.Reasons = nil
	mustEqual(t, "reasons", findingAt(t, report(f), 0)["reasons"], []any{})
}

func TestJSONPreservesHostileTextExactly(t *testing.T) {
	for i, text := range hostile {
		if strings.Contains(text, "\xff") {
			continue // JSON cannot carry invalid UTF-8
		}
		mustEqual(t, "key", findingAt(t, hostileReport(), i)["key"], text)
	}
}

func TestTriageJSONDescribesTheChecklist(t *testing.T) {
	got := decode(t, func(w io.Writer) error { return render.TriageJSON(w, fullTriage()) })

	steps := got["steps"].([]any)
	delete(got, "steps")
	mustEqual(t, "envelope", got, object(t, `{
		"schema": "tokencensus.triage/v1", "version": "dev", "generated_at": "2026-12-01T00:00:00Z",
		"incident": "ai-cli", "since": "72h0m0s", "incident_start": "2026-11-28T00:00:00Z",
		"roots": [{"scope": "home", "path": "~"}, {"scope": "repo", "path": "repo"}],
		"summary": {"critical": 1, "high": 1, "medium": 1, "low": 1, "total": 4},
		"skipped": [{"path": "~/.kube/config", "reason": "permission_denied", "scope": "home"}]
	}`))
	first, posture := steps[0].(map[string]any), steps[2].(map[string]any)
	mustEqual(t, "finding", first["findings"].([]any)[0], findingAt(t, fullReport(), 0))
	delete(first, "findings")
	mustEqual(t, "step", first, object(t, `{
		"severity": "CRITICAL", "title": "AWS secret access key", "action": "Rotate this credential.", "since": "unchanged"
	}`))
	if _, ok := posture["since"]; ok {
		t.Error("a posture step has a since state")
	}
}

func TestTriageJSONWithoutAWindowHasNoWindowFields(t *testing.T) {
	got := decode(t, func(w io.Writer) error {
		return render.TriageJSON(w, finding.Triage{Report: report(), Incident: "all"})
	})

	mustEqual(t, "steps", got["steps"], []any{})
	for _, field := range []string{"since", "incident_start"} {
		if _, ok := got[field]; ok {
			t.Errorf("%s is present without a window", field)
		}
	}
}
