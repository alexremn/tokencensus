// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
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
	// Events that can be about a pull request and on which actions/checkout refuses nothing.
	other := slices.ContainsFunc(triggers, func(event string) bool {
		return slices.Contains([]string{"issue_comment", "workflow_dispatch", "repository_dispatch", "workflow_call"}, event)
	})
	target := slices.Contains(triggers, "pull_request_target")
	pullRequest := target || slices.Contains(triggers, "pull_request")
	secretInEnv := usesSecret(doc.get("env")) // which every job gets
	inJobs := (*place)(nil).child("jobs")

	inherits := false // a job without permissions of its own
	if jobs := doc.get("jobs"); jobs.is(nodeMap) {
		for i, job := range jobs.vals {
			at, line := inJobs.child(jobs.keys[i]), jobs.keyLines[i]
			inherits = inherits || job.get("permissions") == nil
			f.checkPermissions(job, at, target)
			if target {
				f.checkTargetJob(job, secretInEnv, at, line, other)
			}
			if pullRequest {
				f.checkRunner(job, at, target)
			}
		}
	}
	if inherits {
		f.checkPermissions(doc, nil, target)
	}
}

// checkPermissions reports "permissions: write-all" of a workflow or a job.
func (f *file) checkPermissions(n *node, at *place, target bool) {
	line, permissions := n.entry("permissions")
	if permissions.text() != "write-all" {
		return
	}
	rule, title, why := "gha-write-all", "Workflow grants write-all permissions", "GITHUB_TOKEN has write access to every scope"
	if target { // a rule of its own, so that whoever accepts the first does not accept this
		rule, title, why = "gha-write-all-prt", "pull_request_target workflow grants write-all permissions", why+", also for pull requests from forks"
	}
	f.posture(at.child("permissions"), line, rule, title, 3, why)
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
func (f *file) checkTargetJob(job *node, secretInEnv bool, at *place, line int, otherEvent bool) {
	switch { // two rules, so that whoever accepts the second does not accept the first
	case checksOutHead(job, otherEvent):
		f.posture(at, line, "gha-prt-checkout", "pull_request_target job that checks out the pull request", 5,
			"pull_request_target job checks out and can run the pull request's code with the base repository's token and secrets")
	case secretInEnv, usesSecret(job), job.get("environment") != nil, job.get("uses") != nil && job.get("secrets") != nil:
		f.posture(at, line, "gha-prt-secrets", "pull_request_target job with secret access", 3,
			"pull_request_target job has access to secrets; safe only while it never runs code from the pull request")
	}
}

var (
	// fetchesHead matches a command that gets the code of a pull request.
	fetchesHead  = regexp.MustCompile(`gh pr checkout|\bgit\b[^\n;&|]*\b(fetch|checkout|pull)\b[^\n;&|]*\bpull/[^\n;&|]*/(head|merge)\b`)
	shellComment = regexp.MustCompile(`(?m)^[ \t]*#.*$`)
	headRef      = regexp.MustCompile(`github\.event\.pull_request\.head\.|github\.head_ref|merge_commit_sha|refs/pull/`)

	// actions/checkout refuses these refs, whatever the repository is.
	refusedRef = regexp.MustCompile(`^\$\{\{\s*github\.event\.pull_request\.(?:head\.sha|merge_commit_sha)\s*(?:\|\|\s*github\.(?:sha|ref)\s*)?\}\}$|^refs/pull/`)
	// With another ref it refuses only the fork by its full name, and not another
	// repository of the same author. These are the fork, or a repository that the
	// author cannot choose: none given, the base, or one of a fixed owner.
	safeRepository = regexp.MustCompile(`^(?:` +
		`|\$\{\{\s*github\.(?:repository|event\.repository\.full_name|event\.pull_request\.base\.repo\.full_name)\s*\}\}` +
		`|\$\{\{\s*github\.event\.pull_request\.head\.repo\.full_name\s*(?:\|\|\s*github\.repository\s*)?\}\}` +
		`|\$\{\{\s*github\.event\.pull_request\.head\.(?:repo\.owner|user)\.login\s*\}\}/\$\{\{\s*github\.event\.pull_request\.head\.repo\.name\s*\}\}` +
		`|(?:[a-z0-9_.-]+|\$\{\{\s*github\.repository_owner\s*\}\})/.+)$`)
	// pullNumber is a ref that is empty on an event that is not of a pull request.
	pullNumber = regexp.MustCompile(`^refs/pull/\$\{\{\s*github\.event\.(?:pull_request\.)?number\s*\}\}/(?:head|merge)$`)
)

// checksOutHead reports whether a job gets the code of a pull request.
// otherEvent says that the job also runs where actions/checkout never refuses it.
func checksOutHead(job *node, otherEvent bool) bool {
	for _, step := range job.get("steps").elements() {
		run := shellComment.ReplaceAllString(step.get("run").text(), "")
		if fetchesHead.MatchString(strings.ReplaceAll(run, "\\\n", " ")) {
			return true
		}
		// GitHub compares all of this without regard to case.
		uses := step.get("uses")
		version, ok := strings.CutPrefix(strings.ToLower(uses.text()), "actions/checkout@")
		if !ok {
			continue
		}
		with := step.get("with")
		ref, repository := strings.ToLower(strings.TrimSpace(input(with, "ref"))), strings.ToLower(strings.TrimSpace(input(with, "repository")))
		if !headRef.MatchString(ref) && !headRef.MatchString(repository) {
			continue
		}
		optOut := strings.ToLower(strings.TrimSpace(input(with, "allow-unsafe-pr-checkout"))) // can be an expression
		isOtherFork := !refusedRef.MatchString(ref) && !safeRepository.MatchString(repository)
		isUnguarded := otherEvent && strings.Contains(ref, "refs/pull/") && !pullNumber.MatchString(ref)
		isOptedOut := optOut != "" && optOut != "false"
		if isOptedOut || isUnguarded || isOtherFork || !refusesForks(version, uses.comment) {
			return true
		}
	}
	return false
}

// input returns an input of an action as text.
func input(with *node, name string) string {
	if with.is(nodeMap) {
		for i, key := range with.keys {
			if strings.EqualFold(key, name) {
				return with.vals[i].text()
			}
		}
	}
	return ""
}

// guardedMinor is the first minor version of each major version of
// actions/checkout that refuses to check out a fork on pull_request_target
// unless allow-unsafe-pr-checkout is set. v1 has none; v7 and later always do.
var guardedMinor = map[int]int{2: 8, 3: 7, 4: 4, 5: 1, 6: 1}

var (
	versionTag     = regexp.MustCompile(`^v([0-9]{1,4})(?:\.([0-9]{1,4})(?:\.[0-9]+)?)?$`)
	commitSHA      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	versionComment = regexp.MustCompile(`^#\s*(?:tag=|actions/checkout@)?(v[0-9]+(?:\.[0-9]+)*)(?:\s|$)`) // as Dependabot writes it: "@<sha> # v7.0.1"
)

// refusesForks reports whether a version of actions/checkout, in lower case, is
// known to refuse the code of a fork. A commit does not tell its version, but
// the comment behind it does.
func refusesForks(version, comment string) bool {
	isCommit := commitSHA.MatchString(version)
	if isCommit {
		version = ""
		if m := versionComment.FindStringSubmatch(comment); m != nil {
			version = m[1]
		}
	}
	if version == "main" {
		return true
	}
	m := versionTag.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	major, _ := strconv.Atoi(m[1])
	minor, err := strconv.Atoi(m[2])
	first, isOld := guardedMinor[major]
	switch {
	case !isOld:
		return major >= 7
	case err != nil: // "v4" moves with every release; a commit that was once "v4" does not
		return !isCommit
	}
	return minor >= first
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
	// Each risk has a rule of its own, so that whoever accepts one does not accept a larger one.
	rule, title := "gha-custom-runner", "Custom runner on pull request workflows"
	base, why := 1, "pull requests, including forks of a public repository, run their code on this runner; "+
		"fork pull requests receive no secrets unless the repository is private and configured to send them"
	if target {
		base, why = 3, "pull requests from forks run on this runner with the base repository's secrets"
	}
	if selfHosted {
		rule, title = "gha-self-hosted", "Self-hosted runner on pull request workflows"
		base = map[bool]int{false: 3, true: 4}[target]
	}
	rule += map[bool]string{false: "-pr", true: "-prt"}[target]
	f.posture(at.child("runs-on"), line, rule, title, base, why)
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
