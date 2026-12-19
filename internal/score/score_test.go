// SPDX-License-Identifier: Apache-2.0

package score_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexremn/tokencensus/internal/finding"
	"github.com/alexremn/tokencensus/internal/score"
)

const day = 24 * time.Hour

var now = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// credential is a finding to which no modifier applies: 3 points, MEDIUM.
func credential(changes ...func(*finding.Finding)) finding.Finding {
	f := finding.Finding{
		Kind: finding.KindCredential, Rule: "anthropic-api-key", Title: "Anthropic API key",
		Group: finding.GroupLocal, Tool: "dotenv", Provider: "anthropic", Class: finding.ClassAPIKey,
		Fingerprint: "00000000000000aa", Base: 3, Why: "static API key",
		Path: "~/.env", Line: 1, Key: "ANTHROPIC_API_KEY",
		Scope: finding.ScopeHome, Perm: 0o600, PermKnown: true,
		ModTime: now.Add(-day), Git: finding.GitNone,
	}
	for _, change := range changes {
		change(&f)
	}
	return f
}

func base(n int) func(*finding.Finding)       { return func(f *finding.Finding) { f.Base = n } }
func mode(perm uint32) func(*finding.Finding) { return func(f *finding.Finding) { f.Perm = perm } }
func path(p string) func(*finding.Finding)    { return func(f *finding.Finding) { f.Path = p } }
func modifiedAgo(d time.Duration) func(*finding.Finding) {
	return func(f *finding.Finding) { f.ModTime = now.Add(-d) }
}
func issuedAgo(d time.Duration) func(*finding.Finding) {
	return func(f *finding.Finding) { f.Issued = now.Add(-d) }
}
func expiresIn(d time.Duration) func(*finding.Finding) {
	return func(f *finding.Finding) { f.Expires = now.Add(d) }
}
func fingerprint(fp string) func(*finding.Finding) {
	return func(f *finding.Finding) { f.Fingerprint = fp }
}
func rule(id string) func(*finding.Finding) { return func(f *finding.Finding) { f.Rule = id } }
func inRepo(f *finding.Finding)             { f.Scope = finding.ScopeRepo }
func tracked(f *finding.Finding)            { f.Git = finding.GitTracked }

// notCredential makes a login or posture finding of f.
func notCredential(kind finding.Kind) func(*finding.Finding) {
	return func(f *finding.Finding) { f.Kind, f.Fingerprint = kind, "" }
}

func scoreOne(f finding.Finding) finding.Finding {
	return score.Apply([]finding.Finding{f}, now)[0]
}

func TestEachModifierAddsItsPointsAndItsReason(t *testing.T) {
	const why = "static API key (base 3)"
	for name, tc := range map[string]struct {
		in      finding.Finding
		points  int
		reasons []string
	}{
		"nothing applies": {credential(), 3, []string{why}},

		"M1 expired leaves one point and skips the rest": {
			credential(expiresIn(-29*day), mode(0o644), tracked), 1,
			[]string{why, "expired on 2026-11-02: no longer usable; remove it"},
		},
		"M1 expiring at this very moment is expired": {
			credential(expiresIn(0)), 1,
			[]string{why, "expired on 2026-12-01: no longer usable; remove it"},
		},
		"M2 expires in exactly 24 hours": {
			credential(expiresIn(day)), 2, []string{why, "expires within 24h (-1)"},
		},
		"a later expiry is shown and costs nothing": {
			credential(expiresIn(day + time.Second)), 3, []string{why, "expires on 2026-12-02"},
		},

		"M3 group-readable file": {
			credential(mode(0o640)), 4, []string{why, "file mode 0640 is group/world-readable (+1)"},
		},
		"M3 world-readable file": {
			credential(mode(0o604)), 4, []string{why, "file mode 0604 is group/world-readable (+1)"},
		},
		"M3 not for a file that others can only write or execute": {
			credential(mode(0o733)), 3, []string{why},
		},
		"M3 not for an unknown mode": {
			credential(mode(0o644), func(f *finding.Finding) { f.PermKnown = false }), 3, []string{why},
		},
		"M3 not in a repository": {
			credential(mode(0o644), inRepo), 3, []string{why},
		},

		"M4' not one second before 90 days": {
			credential(modifiedAgo(90*day - time.Second)), 3, []string{why},
		},
		"M4' at 90 days": {
			credential(modifiedAgo(90 * day)), 4,
			[]string{why, "not modified for 90 days (>= 90) and no known expiry (+1)"},
		},
		"M4' at 179 days": {
			credential(modifiedAgo(179 * day)), 4,
			[]string{why, "not modified for 179 days (>= 90) and no known expiry (+1)"},
		},
		"M4 at 180 days": {
			credential(modifiedAgo(180 * day)), 5,
			[]string{why, "not modified for 180 days (>= 180) and no known expiry (+2)"},
		},
		"M4 not when the expiry is known": {
			credential(modifiedAgo(412*day), expiresIn(30*day)), 3, []string{why, "expires on 2026-12-31"},
		},
		"M4' not when the expiry is known": {
			credential(modifiedAgo(100*day), expiresIn(30*day)), 3, []string{why, "expires on 2026-12-31"},
		},
		"M4 not when the age is unknown": {
			credential(func(f *finding.Finding) { f.ModTime = time.Time{} }), 3, []string{why},
		},

		"M4 counts from the issue date when it is known": {
			credential(issuedAgo(412 * day)), 5,
			[]string{why, "issued 412 days ago (>= 180) and no known expiry (+2)"},
		},
		"M4' counts from the issue date when it is known": {
			credential(issuedAgo(120*day), modifiedAgo(412*day)), 4,
			[]string{why, "issued 120 days ago (>= 90) and no known expiry (+1)"},
		},

		"M5 tracked by git": {
			credential(tracked), 5, []string{why, "file is tracked by git (committed or staged) (+2)"},
		},
		"a later expiry is the last reason": {
			credential(expiresIn(30*day), tracked), 5,
			[]string{why, "file is tracked by git (committed or staged) (+2)", "expires on 2026-12-31"},
		},
		"M5 not for an unreadable index": {
			credential(func(f *finding.Finding) { f.Git = finding.GitUnknown }), 3, []string{why},
		},
	} {
		got := scoreOne(tc.in)
		if got.Points != tc.points || got.Severity != finding.SeverityOf(tc.points) {
			t.Errorf("%s: %d points, %s; want %d, %s",
				name, got.Points, got.Severity, tc.points, finding.SeverityOf(tc.points))
		}
		if !slices.Equal(got.Reasons, tc.reasons) {
			t.Errorf("%s: reasons %q, want %q", name, got.Reasons, tc.reasons)
		}
	}
}

func TestModifiersAddUpAndTheirReasonsKeepTheOrderOfTheTable(t *testing.T) {
	f := credential(mode(0o644), modifiedAgo(412*day), tracked)

	other := f
	other.Path = "~/other.env"

	got := score.Apply([]finding.Finding{f, other}, now)[0]

	want := []string{
		"static API key (base 3)",
		"file mode 0644 is group/world-readable (+1)",
		"not modified for 412 days (>= 180) and no known expiry (+2)",
		"file is tracked by git (committed or staged) (+2)",
		"same credential found in 2 files (+1)",
	}
	if got.Points != 9 || !slices.Equal(got.Reasons, want) {
		t.Errorf("got %d points, reasons %q; want 9, %q", got.Points, got.Reasons, want)
	}
}

func TestAPossibleSecretIsNeverMoreThanMedium(t *testing.T) {
	guess := func(changes ...func(*finding.Finding)) finding.Finding {
		return credential(append([]func(*finding.Finding){rule("possible-secret"), base(1)}, changes...)...)
	}
	for name, tc := range map[string]struct {
		fs   []finding.Finding
		want int
	}{
		"alone":                          {[]finding.Finding{guess()}, 1},
		"tracked":                        {[]finding.Finding{guess(inRepo, tracked)}, 3},
		"tracked, in two files":          {[]finding.Finding{guess(inRepo, tracked), guess(inRepo, tracked, path("b/.env"))}, 3},
		"tracked and old":                {[]finding.Finding{guess(inRepo, tracked, modifiedAgo(412*day))}, 3},
		"readable and old, in two files": {[]finding.Finding{guess(mode(0o644), modifiedAgo(412*day)), guess(path("~/b/.env"))}, 3},
	} {
		got := score.Apply(tc.fs, now)[0]
		if got.Points != tc.want || got.Points > 1 && got.Severity != finding.Medium {
			t.Errorf("%s: %d points, %s; want %d", name, got.Points, got.Severity, tc.want)
		}
	}
	old := scoreOne(guess(inRepo, tracked, modifiedAgo(412*day)))
	if last := old.Reasons[len(old.Reasons)-1]; last != "only a key name and a random-looking value speak for a secret: no more than MEDIUM (-2)" {
		t.Errorf("the last reason is %q", last)
	}
}

func TestPointsNeverGoBelowOne(t *testing.T) {
	if got := scoreOne(credential(base(1), expiresIn(time.Hour))); got.Points != 1 || got.Severity != finding.Low {
		t.Errorf("base 1 expiring within the hour: %d points, %s; want 1, LOW", got.Points, got.Severity)
	}
}

func TestLoginAndPostureFindingsKeepExactlyTheirBase(t *testing.T) {
	for _, kind := range []finding.Kind{finding.KindLogin, finding.KindPosture} {
		for name, extra := range map[string]func(*finding.Finding){
			"aged":    modifiedAgo(412 * day),
			"expired": expiresIn(-day),
		} {
			f := credential(notCredential(kind), mode(0o644), tracked, extra)
			for _, got := range score.Apply([]finding.Finding{f, f}, now) {
				if got.Points != 3 || got.Severity != finding.Medium || got.Reuse != 0 {
					t.Errorf("%s %s: %d points, %s, reuse %d; want 3, MEDIUM, 0",
						name, kind, got.Points, got.Severity, got.Reuse)
				}
				if want := []string{"static API key (base 3)"}; !slices.Equal(got.Reasons, want) {
					t.Errorf("%s %s: reasons %q, want %q", name, kind, got.Reasons, want)
				}
			}
		}
	}
}

func TestReuseCountsCredentialsWithTheSameFingerprint(t *testing.T) {
	got := score.Apply([]finding.Finding{
		credential(path("a")), credential(path("b")), credential(path("c")),
		credential(path("d"), fingerprint("00000000000000bb")),
	}, now)

	for _, f := range got[:3] {
		if f.Reuse != 3 || f.Points != 4 || !slices.Contains(f.Reasons, "same credential found in 3 files (+1)") {
			t.Errorf("%s: reuse %d, %d points, reasons %q; want 3, 4 and the M6 reason", f.Path, f.Reuse, f.Points, f.Reasons)
		}
	}
	if f := got[3]; f.Path != "d" || f.Reuse != 1 || f.Points != 3 {
		t.Errorf("unique credential: %s, reuse %d, %d points; want d, 1, 3", f.Path, f.Reuse, f.Points)
	}
}

func TestReuseCountsFilesOfOneScope(t *testing.T) {
	key := func(k string) func(*finding.Finding) { return func(f *finding.Finding) { f.Key = k } }
	for name, tc := range map[string]struct {
		in    []finding.Finding
		reuse int
	}{
		"two keys of one file":     {[]finding.Finding{credential(key("a")), credential(key("b"))}, 1},
		"two keys here, one there": {[]finding.Finding{credential(key("a")), credential(key("b")), credential(path("c"))}, 2},
		"a home and a repo file":   {[]finding.Finding{credential(), credential(path("repo/.env"), inRepo)}, 1},
		"two repo files":           {[]finding.Finding{credential(path("a/.env"), inRepo), credential(path("b/.env"), inRepo)}, 2},
	} {
		for _, f := range score.Apply(tc.in, now) {
			hasReason := slices.ContainsFunc(f.Reasons, func(r string) bool { return strings.HasPrefix(r, "same credential") })
			if f.Reuse != tc.reuse || hasReason != (tc.reuse > 1) {
				t.Errorf("%s: %s has reuse %d, reasons %q; want %d", name, f.Path, f.Reuse, f.Reasons, tc.reuse)
			}
		}
	}
}

// Only a shape proves that a credential is one that ends. A key name does not:
// another S3-compatible service can keep an AWS_SESSION_TOKEN alive for longer.
func TestACredentialOlderThanTheLifetimeOfItsShapeIsExpired(t *testing.T) {
	const (
		why    = "static API key (base 2)"
		old36  = "last written more than 36 hours ago, longer than such a credential lives: expired; remove it"
		old24  = "last written more than 24 hours ago, longer than such a credential lives: expired; remove it"
		old184 = "last written more than 184 days ago, longer than such a credential lives: expired; remove it"
		git    = "file is tracked by git (committed or staged) (+2)"
	)
	for name, tc := range map[string]struct {
		rule    string
		age     time.Duration
		points  int
		reasons []string
	}{
		"temporary key ID of 12 days":            {"aws-temporary-access-key-id", 12 * day, 1, []string{why, old36}},
		"temporary key ID of exactly 36 hours":   {"aws-temporary-access-key-id", 36 * time.Hour, 4, []string{why, git}},
		"installation token of 25 hours":         {"github-app-installation-token", 25 * time.Hour, 1, []string{why, old24}},
		"installation token of exactly 24 hours": {"github-app-installation-token", 24 * time.Hour, 4, []string{why, git}},

		"refresh token of 185 days":         {"github-refresh-token", 185 * day, 1, []string{why, old184}},
		"refresh token of exactly 184 days": {"github-refresh-token", 184 * day, 4, []string{why, git}},

		// They lose the points for age, and nothing else.
		"session token of 400 days":        {"aws-session-token", 400 * day, 4, []string{why, git}},
		"temporary secret key of 400 days": {"aws-temporary-secret-access-key", 400 * day, 4, []string{why, git}},
		"job token of 400 days":            {"gitlab-ci-job-token", 400 * day, 4, []string{why, git}},
	} {
		got := scoreOne(credential(base(2), rule(tc.rule), modifiedAgo(tc.age), tracked))
		if got.Points != tc.points || !slices.Equal(got.Reasons, tc.reasons) {
			t.Errorf("%s: %d points, reasons %q; want %d, %q", name, got.Points, got.Reasons, tc.points, tc.reasons)
		}
	}
	unknown := credential(rule("aws-temporary-access-key-id"), func(f *finding.Finding) { f.ModTime = time.Time{} })
	if got := scoreOne(unknown); got.Points != 3 {
		t.Errorf("temporary key ID of unknown age: %d points, want its base 3", got.Points)
	}
}

func TestAModificationTimeInTheFutureCountsAsAgeZero(t *testing.T) {
	for _, ruleID := range []string{"anthropic-api-key", "github-refresh-token"} {
		f := credential(rule(ruleID), modifiedAgo(-400*day))
		if got := scoreOne(f); got.Points != 3 || len(got.Reasons) != 1 {
			t.Errorf("%s: %d points, reasons %q; want the base only", ruleID, got.Points, got.Reasons)
		}
		if got := violations(finding.Policy{FailOn: finding.Critical, MaxAgeDays: 1}, f); got != nil {
			t.Errorf("%s: violations %q", ruleID, got)
		}
	}
}

func TestCredentialsWithoutAFingerprintAreNeverCountedAsReuse(t *testing.T) {
	for _, f := range score.Apply([]finding.Finding{
		credential(path("a"), fingerprint("")), credential(path("b"), fingerprint("")),
	}, now) {
		if f.Reuse != 1 || f.Points != 3 || len(f.Reasons) != 1 {
			t.Errorf("%s: reuse %d, %d points, reasons %q; want 1, 3 and the base only", f.Path, f.Reuse, f.Points, f.Reasons)
		}
	}
}

// The numbers are those of the worked examples in section 8.2 of the design.
func TestWorkedExamplesOfTheDesign(t *testing.T) {
	// 7 is the one example with a second location.
	pat := credential(base(2), mode(0o644), modifiedAgo(100*day), path("~/.cursor/mcp.json"), fingerprint("00000000000000cc"))
	desktop := credential(base(2), path("~/claude_desktop_config.json"), fingerprint("00000000000000cc"))

	for _, tc := range []struct {
		example int
		in      []finding.Finding // the first one is the example
		points  int
		want    finding.Severity
	}{
		{1, []finding.Finding{credential(base(4), modifiedAgo(30*day))}, 4, finding.High},
		{2, []finding.Finding{credential(base(4), mode(0o644), modifiedAgo(412*day))}, 7, finding.Critical},
		{3, []finding.Finding{credential(base(2))}, 2, finding.Medium},
		{4, []finding.Finding{credential(base(4), modifiedAgo(200*day))}, 6, finding.Critical},
		{5, []finding.Finding{credential(inRepo, mode(0o644), modifiedAgo(10*day))}, 3, finding.Medium},
		{6, []finding.Finding{credential(inRepo, mode(0o644), modifiedAgo(10*day), tracked)}, 5, finding.Critical},
		{7, []finding.Finding{pat, desktop}, 5, finding.Critical},
		{8, []finding.Finding{credential(modifiedAgo(20 * day))}, 3, finding.Medium},
		{9, []finding.Finding{credential(expiresIn(3 * time.Hour))}, 2, finding.Medium},
		{10, []finding.Finding{credential(modifiedAgo(2 * day))}, 3, finding.Medium},
		{11, []finding.Finding{credential(base(4), expiresIn(-30*day))}, 1, finding.Low},
		{12, []finding.Finding{credential(base(4), modifiedAgo(300*day), expiresIn(65*day))}, 4, finding.High},
		{13, []finding.Finding{credential(base(1), inRepo, mode(0o644), tracked)}, 3, finding.Medium},
		{14, []finding.Finding{credential(base(2), mode(0o644), modifiedAgo(95*day))}, 4, finding.High},
		{15, []finding.Finding{credential(base(1), notCredential(finding.KindLogin))}, 1, finding.Low},
		{16, []finding.Finding{credential(base(5), notCredential(finding.KindPosture), inRepo, tracked)}, 5, finding.Critical},
		{17, []finding.Finding{credential(base(3), notCredential(finding.KindPosture), inRepo, tracked)}, 3, finding.Medium},
		{18, []finding.Finding{credential(base(3), notCredential(finding.KindPosture))}, 3, finding.Medium},
	} {
		scored := score.Apply(tc.in, now)
		i := slices.IndexFunc(scored, func(f finding.Finding) bool { return f.Path == tc.in[0].Path })
		if got := scored[i]; got.Points != tc.points || got.Severity != tc.want {
			t.Errorf("example %d: %d points, %s; want %d, %s", tc.example, got.Points, got.Severity, tc.points, tc.want)
		}
	}
}

func TestApplySortsBySeverityPathLineKeyAndRule(t *testing.T) {
	at := func(b int, p string, line int, key, rule string) finding.Finding {
		return credential(base(b), fingerprint(""), func(f *finding.Finding) {
			f.Path, f.Line, f.Key, f.Rule = p, line, key, rule
		})
	}
	want := []finding.Finding{
		at(5, "z", 9, "z", "z"),
		at(4, "y", 1, "a", "a"),
		at(3, "a", 1, "a", "a"), // 3 and 2 points are both MEDIUM: path decides
		at(2, "b", 2, "a", "a"),
		at(3, "b", 10, "a", "b"), // line 10 sorts after line 2
		at(2, "b", 10, "b", "a"),
		at(2, "b", 10, "b", "b"),
		at(1, "a", 1, "a", "a"),
	}
	shuffled := []finding.Finding{want[6], want[3], want[7], want[0], want[5], want[2], want[4], want[1]}

	got := score.Apply(shuffled, now)

	for i := range want {
		g, w := got[i], want[i]
		if g.Path != w.Path || g.Line != w.Line || g.Key != w.Key || g.Rule != w.Rule || g.Base != w.Base {
			t.Errorf("position %d: base %d %s:%d %s %s, want base %d %s:%d %s %s",
				i, g.Base, g.Path, g.Line, g.Key, g.Rule, w.Base, w.Path, w.Line, w.Key, w.Rule)
		}
	}
}

func TestApplyDoesNotChangeItsInput(t *testing.T) {
	build := func() []finding.Finding {
		return []finding.Finding{credential(path("b")), credential(path("a"), tracked)}
	}
	in := build()

	score.Apply(in, now)

	if !reflect.DeepEqual(in, build()) {
		t.Error("Apply changed the slice it was given")
	}
}

func TestFilterProvidersKeepsTheListedProvidersOrAll(t *testing.T) {
	var fs []finding.Finding
	for _, p := range []string{"aws", "github", "anthropic", "github"} {
		fs = append(fs, credential(func(f *finding.Finding) { f.Provider = p }))
	}
	for name, tc := range map[string]struct{ list, want []string }{
		"no list":       {nil, []string{"aws", "github", "anthropic", "github"}},
		"two providers": {[]string{"github", "aws"}, []string{"aws", "github", "github"}},
		"none present":  {[]string{"npm"}, nil},
	} {
		var got []string
		for _, f := range score.FilterProviders(fs, tc.list) {
			got = append(got, f.Provider)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: kept %q, want %q", name, got, tc.want)
		}
	}
}
