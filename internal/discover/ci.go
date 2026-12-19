// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/alexremn/tokencensus/internal/classify"
	"github.com/alexremn/tokencensus/internal/finding"
)

func scanWorkflows(s *source) {
	dir := filepath.Join(".github", "workflows")
	for _, name := range s.list(dir) {
		if !hasAnySuffix(name, ".yml", ".yaml") {
			continue
		}
		if f := s.open(filepath.Join(dir, name), classify.Hint{PatternOnly: true}); f != nil {
			for _, doc := range f.yamlTree() {
				f.walk(doc, nil)
				f.checkWorkflow(doc)
			}
		}
	}
}

func scanGitLabCI(s *source) {
	if f := s.open(".gitlab-ci.yml", classify.Hint{PatternOnly: true}); f != nil {
		f.walkAll(f.yamlTree())
	}
}

// posture records a risky workflow setting.
func (f *file) posture(at *place, line int, rule, title string, base int, why string) {
	f.add(finding.KindPosture, at, line, classify.Token{Rule: rule, Title: title, Provider: "github", Base: base, Why: why})
}

// checkWorkflow looks for settings that hand a token or a runner to code from
// a pull request.
func (f *file) checkWorkflow(doc *node) {
	triggers := triggersOf(doc)
	target := slices.Contains(triggers, "pull_request_target")
	pullRequest := target || slices.Contains(triggers, "pull_request")
	secretInEnv := usesSecret(doc.get("env")) // which every job gets
	inJobs := (*place)(nil).child("jobs")

	inherits := false // a job without permissions of its own
	if jobs := doc.get("jobs"); jobs.is(nodeMap) {
		for i, job := range jobs.vals {
			at, line := inJobs.child(jobs.keys[i]), jobs.keyLines[i]
			inherits = inherits || job.get("permissions") == nil
			f.checkPermissions(job, at)
			if target {
				f.checkTargetJob(job, secretInEnv, at, line)
			}
			if pullRequest {
				f.checkRunner(job, at, target)
			}
		}
	}
	if inherits {
		f.checkPermissions(doc, nil)
	}
}

// checkPermissions reports "permissions: write-all" of a workflow or a job.
func (f *file) checkPermissions(n *node, at *place) {
	if line, permissions := n.entry("permissions"); permissions.text() == "write-all" {
		f.posture(at.child("permissions"), line, "gha-write-all", "Workflow grants write-all permissions", 3,
			"GITHUB_TOKEN has write access to every scope")
	}
}

// triggersOf returns the events of a workflow. A YAML 1.1 tool can have written
// the key "on" as true.
func triggersOf(doc *node) []string {
	on := doc.get("on")
	if on == nil {
		on = doc.get("true")
	}
	if on.is(nodeMap) {
		return on.keys
	}
	return stringsOf(on)
}

// stringsOf returns a string, or the strings of a list.
func stringsOf(n *node) []string {
	if n.is(nodeString) {
		return []string{n.str}
	}
	var list []string
	for _, item := range n.elements() {
		if item.kind == nodeString {
			list = append(list, item.str)
		}
	}
	return list
}

// checkTargetJob reports a job that runs on pull_request_target, with the base
// repository's rights, and has secrets or code of the pull request.
func (f *file) checkTargetJob(job *node, secretInEnv bool, at *place, line int) {
	const rule, title = "gha-prt-secrets", "pull_request_target job with secret access"
	switch {
	case checksOutHead(job):
		f.posture(at, line, rule, title, 5,
			"pull_request_target job checks out and can run the pull request's code with the base repository's token and secrets")
	case secretInEnv, usesSecret(job), job.get("environment") != nil, job.get("uses") != nil && job.get("secrets") != nil:
		f.posture(at, line, rule, title, 3,
			"pull_request_target job has access to secrets; safe only while it never runs code from the pull request")
	}
}

var (
	// fetchesHead matches a command that gets the code of a pull request.
	fetchesHead  = regexp.MustCompile(`gh pr checkout|\bgit\b[^\n;&|]*\b(fetch|checkout|pull)\b[^\n;&|]*\bpull/[^\n;&|]*/(head|merge)\b`)
	shellComment = regexp.MustCompile(`(?m)^[ \t]*#.*$`)
	headRef      = regexp.MustCompile(`github\.event\.pull_request\.head\.|github\.head_ref|merge_commit_sha|refs/pull/`)
)

func checksOutHead(job *node) bool {
	for _, step := range job.get("steps").elements() {
		run := shellComment.ReplaceAllString(step.get("run").text(), "")
		if fetchesHead.MatchString(strings.ReplaceAll(run, "\\\n", " ")) {
			return true
		}
		// GitHub compares both without regard to case.
		uses, ref := strings.ToLower(step.get("uses").text()), strings.ToLower(step.get("with").get("ref").text())
		if strings.HasPrefix(uses, "actions/checkout@") && headRef.MatchString(ref) {
			return true
		}
	}
	return false
}

var (
	expression = regexp.MustCompile(`(?s)\$\{\{.*?\}\}`)
	// secretAccess matches the use of one secret, with its name when that is
	// constant, or of all secrets.
	secretAccess = regexp.MustCompile(`(?i)[^\w.-](?:secrets\s*(?:\.\s*([a-z_][\w-]*)|\[\s*(?:'([^']*)'|"([^"]*)")\s*\]|\[)` +
		`|tojson\s*\(\s*secrets\s*\))`)
)

// usesSecret reports whether a value below n refers to a secret other than
// GITHUB_TOKEN, which every job has.
func usesSecret(n *node) bool {
	if n == nil {
		return false
	}
	for _, text := range expression.FindAllString(n.str, -1) {
		for _, m := range secretAccess.FindAllStringSubmatch(text, -1) {
			if !strings.EqualFold(m[1]+m[2]+m[3], "GITHUB_TOKEN") {
				return true
			}
		}
	}
	return slices.ContainsFunc(n.vals, usesSecret) || slices.ContainsFunc(n.items, usesSecret)
}

var hostedLabel = regexp.MustCompile(`(?i)^(ubuntu|windows|macos)-`)

// checkRunner reports a job for pull requests on a runner that is not, or may
// not be, a fresh machine of GitHub.
func (f *file) checkRunner(job *node, at *place, target bool) {
	line, runsOn := job.entry("runs-on")
	labels := stringsOf(runsOn)
	isGroup := false
	if runsOn.is(nodeMap) {
		labels = stringsOf(runsOn.get("labels"))
		isGroup = len(labels) == 0 && runsOn.get("group") != nil
	}
	selfHosted := slices.ContainsFunc(labels, func(label string) bool { return strings.EqualFold(label, "self-hosted") })
	custom := isGroup || len(labels) > 0 && !slices.ContainsFunc(labels, func(label string) bool {
		return strings.Contains(label, "${{") || hostedLabel.MatchString(label)
	})
	if !selfHosted && !custom {
		return
	}
	base, why := 1, "pull requests, including forks of a public repository, run their code on this runner; "+
		"fork pull requests receive no secrets unless the repository is private and configured to send them"
	if target {
		base, why = 3, "pull requests from forks run on this runner with the base repository's secrets"
	}
	if selfHosted {
		base = map[bool]int{false: 3, true: 4}[target]
	}
	f.posture(at.child("runs-on"), line, "gha-self-hosted-pr", "Self-hosted runner on pull request workflows", base, why)
}

// scanActionsRunner reads the files of a GitHub Actions runner, which is
// installed in ~/actions-runner or is itself the root.
func scanActionsRunner(s *source) {
	dir := "."
	if s.scope == finding.ScopeHome {
		dir = "actions-runner"
	}
	hint := classify.Hint{Provider: "github", Class: finding.ClassRunnerToken}
	for _, name := range []string{".runner", ".credentials"} {
		if f := s.open(filepath.Join(dir, name), hint); f != nil {
			f.walkAll(f.tree(parseJSON))
		}
	}
	if f := s.open(filepath.Join(dir, ".credentials_rsaparams"), classify.Hint{}); f != nil {
		// The file is the credential, whatever its format: a digest of it stands
		// for its value.
		content := sha256.Sum256(f.data)
		f.inspect(nil, hex.EncodeToString(content[:]), 1, 0, classify.Hint{
			Known: true, Class: finding.ClassRunnerToken, Provider: "github", Rule: "actions-runner-key",
			Title: "GitHub Actions runner private key", Base: 4, Why: "a runner credential receives every job's secrets",
		})
	}
}

var runnersTable = regexp.MustCompile(`(?m)^\s*\[\[runners\]\]`)

// scanGitLabRunner reads the config of a GitLab runner, whose root is installed
// in ~/.gitlab-runner or is itself the root.
func scanGitLabRunner(s *source) {
	rel := "config.toml"
	if s.scope == finding.ScopeHome {
		rel = filepath.Join(".gitlab-runner", rel)
	}
	f := s.open(rel, classify.Hint{})
	if f == nil {
		return
	}
	if !runnersTable.Match(f.data) { // the config of another program
		f.data = nil
		return
	}
	f.refine = func(at *place, h *classify.Hint) {
		if at.key == "token" && at.parent != nil && at.parent.key == "runners" {
			h.Known, h.Class, h.Provider = true, finding.ClassRunnerToken, "gitlab"
			h.Rule, h.Title = "gitlab-runner-token", "GitLab runner authentication token"
			h.Base, h.Why = 4, "a runner token receives every job's secrets"
		}
	}
	f.readTOML()
}
