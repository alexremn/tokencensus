// SPDX-License-Identifier: Apache-2.0

package score_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexremn/tokencensus/internal/finding"
	"github.com/alexremn/tokencensus/internal/score"
)

// report scores fs the way the commands do.
func report(fs ...finding.Finding) finding.Report {
	return finding.Report{Version: "test", Generated: now, Findings: score.Apply(fs, now)}
}

func triage(t *testing.T, incident string, since time.Duration, fs ...finding.Finding) finding.Triage {
	t.Helper()
	got, ok := score.Triage(report(fs...), incident, since)
	if !ok {
		t.Fatalf("preset %s is unknown", incident)
	}
	return got
}

func paths(fs []finding.Finding) []string {
	var ps []string
	for _, f := range fs {
		ps = append(ps, f.Path)
	}
	return ps
}

func title(s string) func(*finding.Finding) { return func(f *finding.Finding) { f.Title = s } }

func TestPresetsAreListedInTheOrderOfTheSpec(t *testing.T) {
	want := []string{"ai-cli", "mcp", "github-ci", "anthropic", "openai", "aws", "all"}
	if got := score.Presets(); !slices.Equal(got, want) {
		t.Errorf("Presets() = %q, want %q", got, want)
	}
}

func TestOnlyGitHubCIAndAllNeedTheCIScanners(t *testing.T) {
	for _, preset := range append(score.Presets(), "unknown") {
		if got, want := score.PresetNeedsCI(preset), preset == "github-ci" || preset == "all"; got != want {
			t.Errorf("PresetNeedsCI(%q) = %v, want %v", preset, got, want)
		}
	}
}

func TestAnUnknownPresetIsReported(t *testing.T) {
	for _, preset := range []string{"", "AWS", "gitlab"} {
		if _, ok := score.Triage(report(credential()), preset, 0); ok {
			t.Errorf("preset %q is accepted", preset)
		}
	}
}

func TestEachPresetKeepsItsFindings(t *testing.T) {
	// Each finding is named after what makes it match.
	one := func(name string, group finding.Group, provider string, class finding.Class) finding.Finding {
		return credential(path(name), fingerprint(""), func(f *finding.Finding) {
			f.Group, f.Provider, f.Class = group, provider, class
		})
	}
	all := []finding.Finding{
		one("ai-cli group", finding.GroupAICLI, "unknown", finding.ClassAPIKey),
		one("anthropic key", finding.GroupLocal, "anthropic", finding.ClassAPIKey),
		one("aws key", finding.GroupLocal, "aws", finding.ClassCloudKey),
		one("ci group", finding.GroupCI, "unknown", ""),
		one("github token", finding.GroupLocal, "github", finding.ClassPAT),
		one("mcp group", finding.GroupMCP, "unknown", finding.ClassMCPEnv),
		one("openai key", finding.GroupLocal, "openai", finding.ClassAPIKey),
		one("runner token", finding.GroupLocal, "gitlab", finding.ClassRunnerToken),
	}
	for preset, want := range map[string][]string{
		// An MCP server runs inside an AI tool: a compromised tool exposes both.
		"ai-cli":    {"ai-cli group", "mcp group"},
		"mcp":       {"mcp group"},
		"github-ci": {"ci group", "github token", "runner token"},
		"anthropic": {"anthropic key"},
		"openai":    {"openai key"},
		"aws":       {"aws key"},
		"all":       paths(all),
	} {
		got := triage(t, preset, 0, all...)

		if !slices.Equal(paths(got.Report.Findings), want) {
			t.Errorf("%s keeps %q, want %q", preset, paths(got.Report.Findings), want)
		}
		if len(got.Steps) != len(want) {
			t.Errorf("%s has %d steps, want %d", preset, len(got.Steps), len(want))
		}
		if got.Incident != preset {
			t.Errorf("incident = %q, want %q", got.Incident, preset)
		}
	}
}

func TestTriageKeepsTheRestOfTheReportAndTheWindow(t *testing.T) {
	r := report(credential())
	r.Roots = []finding.Root{{Scope: finding.ScopeHome, Label: "~"}}
	r.Skipped = []finding.Skip{{Path: "~/.kube/config", Reason: finding.SkipPermission}}

	got, _ := score.Triage(r, "aws", 72*time.Hour)

	if got.Since != 72*time.Hour || got.Report.Version != "test" || !got.Report.Generated.Equal(now) ||
		!slices.Equal(got.Report.Roots, r.Roots) || !slices.Equal(got.Report.Skipped, r.Skipped) {
		t.Errorf("triage lost a part of the report: %+v", got)
	}
	if len(r.Findings) != 1 {
		t.Error("Triage changed the report it was given")
	}
}

func TestOneStepPerDistinctCredential(t *testing.T) {
	login, posture := notCredential(finding.KindLogin), notCredential(finding.KindPosture)
	got := triage(t, "all", 0,
		credential(path("a shared")), credential(path("b shared"), tracked, title("Second title")),
		credential(path("c other"), fingerprint("00000000000000bb")),
		credential(path("d header"), fingerprint("")), credential(path("e header"), fingerprint("")),
		credential(path("f login"), login), credential(path("g login"), login),
		credential(path("h posture"), posture), credential(path("i posture"), posture),
	)

	var steps []string
	for _, s := range got.Steps {
		steps = append(steps, strings.Join(paths(s.Findings), "+"))
	}
	want := []string{
		"b shared+a shared", // sorted like the report: the CRITICAL location first
		"c other", "d header", "e header", "f login", "g login", "h posture", "i posture",
	}
	if !slices.Equal(steps, want) {
		t.Errorf("steps = %q, want %q", steps, want)
	}
	if s := got.Steps[0]; s.Severity != finding.Critical || s.Title != "Second title" {
		t.Errorf("shared step is %s %q, want the highest severity and the title of its first finding", s.Severity, s.Title)
	}
}

func TestStepsAreSortedBySeverityThenSinceStateThenTitleThenPath(t *testing.T) {
	const window = 72 * time.Hour
	distinct := 0
	step := func(b int, ttl, p string, changes ...func(*finding.Finding)) finding.Finding {
		distinct++
		return credential(append([]func(*finding.Finding){
			base(b), title(ttl), path(p), fingerprint(strings.Repeat("f", distinct)),
		}, changes...)...)
	}
	old, login := modifiedAgo(10*day), func(f *finding.Finding) {
		f.Kind, f.Fingerprint, f.ModTime = finding.KindLogin, "", time.Time{}
	}

	got := triage(t, "all", window,
		step(3, "B", "8", notCredential(finding.KindPosture)),
		step(3, "A", "7"),
		step(3, "A", "6", login),
		step(3, "B", "3", old),
		step(3, "A", "5", old),
		step(3, "A", "4", old),
		step(1, "A", "0", old),
		step(4, "Z", "9"),
	)

	var order []string
	for _, s := range got.Steps {
		order = append(order, s.Findings[0].Path)
	}
	if want := []string{"9", "4", "5", "3", "6", "7", "8", "0"}; !slices.Equal(order, want) {
		t.Errorf("steps are in order %q, want %q", order, want)
	}
}

func TestSinceStateTellsWhetherEveryLocationWasRewritten(t *testing.T) {
	const window = 72 * time.Hour
	login := credential(notCredential(finding.KindLogin), func(f *finding.Finding) { f.ModTime = time.Time{} })
	for name, tc := range map[string]struct {
		since time.Duration
		fs    []finding.Finding
		want  finding.Since
	}{
		"older than the window":      {window, []finding.Finding{credential(modifiedAgo(window + time.Second))}, finding.SinceUnchanged},
		"at the start of the window": {window, []finding.Finding{credential(modifiedAgo(window))}, finding.SinceChanged},
		"all inside the window":      {window, []finding.Finding{credential(), credential(path("b"))}, finding.SinceChanged},
		"one of two is older":        {window, []finding.Finding{credential(), credential(path("b"), modifiedAgo(10*day))}, finding.SinceUnchanged},
		"keychain login":             {window, []finding.Finding{login}, finding.SinceUnknown},
		"posture":                    {window, []finding.Finding{credential(notCredential(finding.KindPosture))}, finding.SinceNotAsked},
		"no window, credential":      {0, []finding.Finding{credential(modifiedAgo(10 * day))}, finding.SinceNotAsked},
		"no window, login":           {0, []finding.Finding{login}, finding.SinceNotAsked},
	} {
		got := triage(t, "all", tc.since, tc.fs...)
		if len(got.Steps) != 1 || got.Steps[0].Since != tc.want {
			t.Errorf("%s: %d steps, since %q; want 1, %q", name, len(got.Steps), got.Steps[0].Since, tc.want)
		}
	}
}

func TestNoFindingsMakeNoSteps(t *testing.T) {
	if got := triage(t, "all", 0); len(got.Steps) != 0 {
		t.Errorf("%d steps for an empty report", len(got.Steps))
	}
}

func TestAPresetSelectsCredentialsWithEveryPlaceTheyWereFound(t *testing.T) {
	inMCP := func(f *finding.Finding) { f.Group = finding.GroupMCP }

	got := triage(t, "mcp", 72*time.Hour,
		credential(path("~/.cursor/mcp.json"), inMCP),
		credential(path("~/.env"), mode(0o644), modifiedAgo(100*day)), // the same key: rewritten here, not there
		credential(path("~/.env"), fingerprint("00000000000000bb"), tracked),
		credential(path("~/key-a.env"), fingerprint("")),
		credential(path("~/key-b.env"), fingerprint(""), inMCP),
	)

	if len(got.Steps) != 2 {
		t.Fatalf("%d steps, want the shared key and the MCP private key", len(got.Steps))
	}
	shared, header := got.Steps[0], got.Steps[1]
	if want := []string{"~/.env", "~/.cursor/mcp.json"}; !slices.Equal(paths(shared.Findings), want) {
		t.Errorf("shared key found at %q, want %q", paths(shared.Findings), want)
	}
	if shared.Severity != finding.Critical || shared.Since != finding.SinceUnchanged {
		t.Errorf("shared key is %s, %q; want the CRITICAL and unchanged of ~/.env", shared.Severity, shared.Since)
	}
	if want := []string{"~/key-b.env"}; !slices.Equal(paths(header.Findings), want) {
		t.Errorf("private key without a fingerprint found at %q, want %q", paths(header.Findings), want)
	}
	if want := []string{"~/.env", "~/.cursor/mcp.json", "~/key-b.env"}; !slices.Equal(paths(got.Report.Findings), want) {
		t.Errorf("report holds %q, want exactly the findings of the steps, %q", paths(got.Report.Findings), want)
	}
}
