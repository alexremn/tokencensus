// SPDX-License-Identifier: Apache-2.0

package render_test

import (
	"io"
	"strings"
	"testing"
	"time"

	"github.com/alexremn/tokencensus/internal/finding"
	"github.com/alexremn/tokencensus/internal/render"
)

var generated = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// awsKey is an old, world-readable AWS secret key under the home root.
func awsKey() finding.Finding {
	return finding.Finding{
		ID: "aaaaaaaaaaaaaaaa", Kind: finding.KindCredential, Rule: "aws-secret-access-key",
		Title: "AWS secret access key", Group: finding.GroupLocal, Tool: "aws", Provider: "aws",
		Class: finding.ClassCloudKey, Fingerprint: "5f0c2a9b1c3d4e5f", Base: 4, Why: "static cloud key",
		Path: "~/.aws/credentials", Line: 3, Key: "[default].aws_secret_access_key",
		Scope: finding.ScopeHome, Perm: 0o644, PermKnown: true, ModTime: generated.AddDate(0, 0, -412),
		Git: finding.GitNone, Reuse: 1, Points: 7, Severity: finding.Critical,
		Reasons: []string{
			"static cloud key (base 4)",
			"file mode 0644 is group/world-readable (+1)",
			"not modified for 412 days (>= 180) and no known expiry (+2)",
		},
	}
}

// githubToken is an expiring GitHub token in a repository.
func githubToken() finding.Finding {
	return finding.Finding{
		ID: "bbbbbbbbbbbbbbbb", Kind: finding.KindCredential, Rule: "github-pat-classic",
		Title: "GitHub personal access token (classic)", Group: finding.GroupLocal, Tool: "dotenv",
		Provider: "github", Class: finding.ClassPAT, Prefix: "ghp_", Fingerprint: "0123456789abcdef",
		Base: 4, Why: "classic token with account-wide scopes", Path: "repo/.env", Line: 7, Key: "GITHUB_TOKEN",
		Scope: finding.ScopeRepo, Perm: 0o600, PermKnown: true, ModTime: generated.AddDate(0, 0, -10),
		Git: finding.GitTracked, Expires: generated.AddDate(0, 1, 0), Issued: generated.AddDate(0, 0, -20),
		Scopes: []string{"repo", "gist"}, Reuse: 1, Points: 4, Severity: finding.High,
		Reasons: []string{"classic token with account-wide scopes (base 4)"},
	}
}

// keychainLogin has no mode, no time, no line and no key.
func keychainLogin() finding.Finding {
	return finding.Finding{
		ID: "cccccccccccccccc", Kind: finding.KindLogin, Rule: "keychain-login", Title: "Login held in the OS keychain",
		Group: finding.GroupAICLI, Tool: "claude-code", Provider: "anthropic", Class: finding.ClassOAuthToken,
		Base: 1, Why: "token is held by the OS keychain", Path: "~/.claude.json", Scope: finding.ScopeHome,
		Git: finding.GitNone, Points: 1, Severity: finding.Low,
		Reasons: []string{"token is held by the OS keychain (base 1)"},
	}
}

// writeAll is a CI problem: a posture finding has no class and no fingerprint.
func writeAll() finding.Finding {
	return finding.Finding{
		ID: "dddddddddddddddd", Kind: finding.KindPosture, Rule: "gha-write-all", Title: "Workflow token can write everything",
		Group: finding.GroupCI, Tool: "github-actions", Provider: "github", Base: 3, Why: "permissions: write-all",
		Path: "repo/.github/workflows/ci.yml", Line: 5, Key: "permissions", Scope: finding.ScopeRepo,
		Perm: 0o644, PermKnown: true, ModTime: generated, Git: finding.GitTracked, Points: 3,
		Severity: finding.Medium, Reasons: []string{"permissions: write-all (base 3)"},
	}
}

// headerOnlyKey is a private key whose body was not read: no fingerprint.
func headerOnlyKey() finding.Finding {
	f := githubToken()
	f.ID, f.Rule, f.Title = "eeeeeeeeeeeeeeee", "private-key", "Private key"
	f.Prefix, f.Fingerprint, f.Path, f.Line, f.Key = "-----BEGIN", "", "repo/deploy.env", 1, "DEPLOY_KEY"
	return f
}

func report(fs ...finding.Finding) finding.Report {
	return finding.Report{
		Version: "dev", Generated: generated, Findings: fs,
		Roots: []finding.Root{{Scope: finding.ScopeHome, Label: "~"}, {Scope: finding.ScopeRepo, Label: "repo"}},
	}
}

func fullReport() finding.Report {
	r := report(awsKey(), githubToken(), writeAll(), keychainLogin())
	r.Skipped = []finding.Skip{{Path: "~/.kube/config", Reason: finding.SkipPermission, Scope: finding.ScopeHome}}
	return r
}

func step(since finding.Since, fs ...finding.Finding) finding.Step {
	return finding.Step{
		Severity: fs[0].Severity, Title: fs[0].Title, Action: "Rotate this credential.", Since: since, Findings: fs,
	}
}

func fullTriage() finding.Triage {
	return finding.Triage{
		Report: fullReport(), Incident: "ai-cli", Since: 72 * time.Hour,
		Steps: []finding.Step{
			step(finding.SinceUnchanged, awsKey()),
			step(finding.SinceChanged, githubToken()),
			step(finding.SinceNotAsked, writeAll()),
			step(finding.SinceUnknown, keychainLogin()),
		},
	}
}

func fullVerdict() finding.Verdict {
	return finding.Verdict{
		Report: fullReport(),
		Policy: finding.Policy{FailOn: finding.High, MaxAgeDays: 90, FailWorldReadable: true},
		Violations: []finding.Violation{
			{Policy: finding.PolicyFailOn, Finding: awsKey()},
			{Policy: finding.PolicyMaxAge, Finding: awsKey()},
			{Policy: finding.PolicyWorldReadable, Finding: awsKey()},
			{Policy: finding.PolicyFailOn, Finding: githubToken()},
		},
	}
}

// output runs one renderer and returns what it wrote.
func output(t *testing.T, renderTo func(io.Writer) error) string {
	t.Helper()
	var b strings.Builder
	if err := renderTo(&b); err != nil {
		t.Fatalf("render: %v", err)
	}
	return b.String()
}

// formats returns every renderer applied to one set of findings and skips.
func formats(r finding.Report) map[string]func(io.Writer) error {
	triage := finding.Triage{Report: r, Incident: "all", Since: time.Hour}
	verdict := finding.Verdict{Report: r, Policy: finding.Policy{FailOn: finding.High, MaxAgeDays: 1}}
	for _, f := range r.Findings {
		triage.Steps = append(triage.Steps, step(finding.SinceUnchanged, f))
		for _, policy := range []string{finding.PolicyFailOn, finding.PolicyMaxAge, finding.PolicyWorldReadable} {
			verdict.Violations = append(verdict.Violations, finding.Violation{Policy: policy, Finding: f})
		}
	}
	for _, skip := range r.Skipped {
		verdict.Violations = append(verdict.Violations, finding.Violation{Policy: finding.PolicyNotInspected, Skip: skip})
	}
	return map[string]func(io.Writer) error{
		"human":           func(w io.Writer) error { return render.Human(w, r, false) },
		"json":            func(w io.Writer) error { return render.JSON(w, r) },
		"markdown":        func(w io.Writer) error { return render.Markdown(w, r) },
		"sarif":           func(w io.Writer) error { return render.SARIF(w, r) },
		"keyspan":         func(w io.Writer) error { return render.Keyspan(w, r) },
		"triage human":    func(w io.Writer) error { return render.TriageHuman(w, triage, false) },
		"triage markdown": func(w io.Writer) error { return render.TriageMarkdown(w, triage) },
		"triage json":     func(w io.Writer) error { return render.TriageJSON(w, triage) },
		"check":           func(w io.Writer) error { return render.Check(w, verdict, false) },
	}
}

// withoutSpacing collapses runs of spaces, because column widths are not part
// of the contract.
func withoutSpacing(s string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		lines[i] = strings.Join(strings.Fields(line), " ")
	}
	return strings.Join(lines, "\n")
}

func mustContain(t *testing.T, got string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q; got:\n%s", want, got)
		}
	}
}
