// SPDX-License-Identifier: Apache-2.0

package discover_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/alexremn/tokencensus/internal/discover"
	"github.com/alexremn/tokencensus/internal/finding"
)

const (
	whyWriteAll       = "GITHUB_TOKEN has write access to every scope"
	whyWriteAllPRT    = "GITHUB_TOKEN has write access to every scope, also for pull requests from forks"
	whyPRTCheckout    = "pull_request_target job checks out and can run the pull request's code with the base repository's token and secrets"
	whyPRTSecrets     = "pull_request_target job has access to secrets; safe only while it never runs code from the pull request"
	whySelfHostedPRT  = "pull requests from forks run on this runner with the base repository's secrets"
	whySelfHostedPR   = "pull requests, including forks of a public repository, run their code on this runner; fork pull requests receive no secrets unless the repository is private and configured to send them"
	workflowPath      = ".github/workflows/ci.yml"
	workflowToolGroup = "github-actions ci"
)

// posture scans one workflow and returns its findings as "line key rule base".
func posture(t *testing.T, workflow string) []string {
	t.Helper()
	res := scanRepo(t, tree{workflowPath: workflow})
	assertSkipped(t, res)
	var got []string
	for _, f := range res.Findings {
		if f.Kind != finding.KindPosture || f.Class != "" || f.Provider != "github" || f.Fingerprint != "" ||
			string(f.Tool)+" "+string(f.Group) != workflowToolGroup {
			t.Errorf("%s %s", f.Kind, describe(f))
		}
		got = append(got, fmt.Sprintf("%d %s %s %d", f.Line, f.Key, f.Rule, f.Base))
	}
	return got
}

type workflowCase struct {
	workflow string
	want     string // findings joined with "; "
}

func checkWorkflows(t *testing.T, cases map[string]workflowCase) {
	t.Helper()
	for name, tc := range cases {
		if got := strings.Join(posture(t, tc.workflow), "; "); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestWriteAllPermissions(t *testing.T) {
	const jobs = "jobs:\n  a:\n    runs-on: ubuntu-latest\n"
	checkWorkflows(t, map[string]workflowCase{
		"top level":                  {"on: push\npermissions: write-all\n" + jobs, "2 permissions gha-write-all 3"},
		"job level":                  {"on: push\n" + jobs + "    permissions: write-all\n", "5 jobs.a.permissions gha-write-all 3"},
		"overridden by every job":    {"on: push\npermissions: write-all\n" + jobs + "    permissions: {contents: read}\n", ""},
		"overridden by one of two":   {"on: push\npermissions: write-all\n" + jobs + "    permissions: {}\n  b:\n    runs-on: ubuntu-latest\n", "2 permissions gha-write-all 3"},
		"both levels":                {"on: push\npermissions: write-all\n" + jobs + "    permissions: write-all\n", "6 jobs.a.permissions gha-write-all 3"},
		"no permissions key":         {"on: push\n" + jobs, ""},
		"a map that writes contents": {"on: push\npermissions:\n  contents: write\n" + jobs, ""},
		"read-all":                   {"on: push\npermissions: read-all\n" + jobs, ""},
		"on pull_request":            {"on: pull_request\npermissions: write-all\n" + jobs, "2 permissions gha-write-all 3"},
		"on pull_request_target":     {"on: pull_request_target\npermissions: write-all\n" + jobs, "2 permissions gha-write-all-prt 3"},
		"one of several triggers":    {"on: [push, pull_request_target]\npermissions: write-all\n" + jobs, "2 permissions gha-write-all-prt 3"},
		"a target job":               {"on: pull_request_target\n" + jobs + "    permissions: write-all\n", "5 jobs.a.permissions gha-write-all-prt 3"},
	})
	f := one(t, scanRepo(t, tree{workflowPath: "on: push\npermissions: write-all\n" + jobs}))
	if f.Why != whyWriteAll || f.Title != "Workflow grants write-all permissions" {
		t.Errorf("title %s, why %s", f.Title, f.Why)
	}
	f = one(t, scanRepo(t, tree{workflowPath: "on: pull_request_target\npermissions: write-all\n" + jobs}))
	if f.Why != whyWriteAllPRT || f.Title != "pull_request_target workflow grants write-all permissions" {
		t.Errorf("title %s, why %s", f.Title, f.Why)
	}
}

func TestPullRequestTargetJobsWithSecrets(t *testing.T) {
	head := func(on, job string) string {
		return on + "\njobs:\n  a:\n    runs-on: ubuntu-latest\n" + job
	}
	const target, secret = "on: pull_request_target", "    env: {X: \"${{ secrets.DEPLOY_KEY }}\"}\n"
	checkout := func(ref string) string {
		return "    steps:\n    - uses: actions/checkout@v4.1.0\n      with: {ref: \"" + ref + "\"}\n"
	}
	const exposed, critical = "3 jobs.a gha-prt-secrets 3", "3 jobs.a gha-prt-checkout 5"
	checkWorkflows(t, map[string]workflowCase{
		"on as a string":        {head(target, secret), exposed},
		"on as a list":          {head("on: [push, pull_request_target]", secret), exposed},
		"on as a map":           {head("on: {pull_request_target: {types: [opened]}}", secret), exposed},
		"on quoted":             {head("\"on\": pull_request_target", secret), exposed},
		"on written as true":    {head("true: pull_request_target", secret), exposed},
		"another trigger":       {head("on: [push, workflow_dispatch]", secret+checkout("${{ github.head_ref }}")), ""},
		"GITHUB_TOKEN only":     {head(target, "    env: {X: \"${{ secrets.GITHUB_TOKEN }}\"}\n"), ""},
		"github_token only":     {head(target, "    env: {X: \"${{ secrets.github_token }}\"}\n"), ""},
		"secret by index":       {head(target, "    env: {X: \"${{ secrets['DEPLOY_KEY'] }}\"}\n"), exposed},
		"spaces and case":       {head(target, "    env: {X: \"${{ Secrets [ 'DEPLOY_KEY' ] }}\"}\n"), exposed},
		"double quotes":         {head(target, "    env: {X: '${{ secrets[\"DEPLOY_KEY\"] }}'}\n"), exposed},
		"computed name":         {head(target, "    env: {X: \"${{ secrets[matrix.key] }}\"}\n"), exposed},
		"computed from a text":  {head(target, "    env: {X: \"${{ secrets[format('GITHUB_{0}', 'TOKEN')] }}\"}\n"), exposed},
		"all secrets":           {head(target, "    env: {X: \"${{ toJSON(secrets) }}\"}\n"), exposed},
		"all, spaces and case":  {head(target, "    env: {X: \"${{ fromjson( tojson ( SECRETS ) ).a }}\"}\n"), exposed},
		"GITHUB_TOKEN by index": {head(target, "    env: {X: \"${{ secrets['GITHUB_TOKEN'] }}${{ SECRETS[ \\\"github_token\\\" ] }}\"}\n"), ""},
		"not the secrets":       {head(target, "    steps: [{run: \"python -c 'secrets[0]'; cat secrets.json\"}]\n    env: {X: \"${{ steps.a.outputs.secrets.b }}\"}\n"), ""},
		"both secrets":          {head(target, "    env: {X: \"${{ secrets.GITHUB_TOKEN }}${{ secrets.Y }}\"}\n"), exposed},
		"secret in a step":      {head(target, "    steps:\n    - run: |\n        x\n        echo ${{ secrets.Y }}\n"), exposed},
		"environment":           {head(target, "    environment: production\n"), exposed},
		"base checkout":         {head(target, checkout("${{ github.base_ref }}")), ""},
		"head sha checkout":     {head(target, checkout("${{ github.event.pull_request.head.sha }}")), critical},
		"head ref checkout":     {head(target, checkout("${{ github.head_ref }}")), critical},
		"merge ref checkout":    {head(target, checkout("refs/pull/${{ github.event.number }}/merge")), critical},
		"merge commit checkout": {head(target, checkout("${{ github.event.pull_request.merge_commit_sha }}")), critical},
		"upper case":            {head(target, strings.Replace(checkout("${{ github.HEAD_REF }}"), "actions/checkout", "Actions/Checkout", 1)), critical},
		"git fetch":             {head(target, "    steps:\n    - run: |\n        set -e\n        git fetch origin pull/${{ github.event.number }}/head\n"), critical},
		"git fetch of a ref":    {head(target, "    steps:\n    - run: git -C x fetch --depth=1 origin \"+refs/pull/$N/merge:refs/heads/pr\"\n"), critical},
		"git pull, two lines":   {head(target, "    steps:\n    - run: |\n        git pull origin \\\n          refs/pull/1/head\n"), critical},
		"git checkout":          {head(target, "    steps:\n    - run: git checkout refs/pull/1/merge\n"), critical},
		"other git commands":    {head(target, "    steps:\n    - run: |\n        git fetch origin main\n        echo see pull/1/head\n        git checkout feature/pull-list\n"), ""},
		"commented out":         {head(target, "    steps:\n    - run: |\n        # gh pr checkout 1\n          # git fetch origin pull/1/head\n        make\n"), ""},
		"after a comment":       {head(target, "    steps:\n    - run: |\n        # x \\\n        gh pr checkout 1\n"), critical},
		"gh pr checkout":        {head(target, "    steps:\n    - run: gh pr checkout 1\n"), critical},
		"checkout and secret":   {head(target, secret+checkout("${{ github.head_ref }}")), critical},
		"workflow level env":    {"on: pull_request_target\nenv: {X: \"${{ secrets.Y }}\"}\njobs:\n  a:\n    runs-on: ubuntu-latest\n", "4 jobs.a gha-prt-secrets 3"},
		"inherited secrets":     {"on: pull_request_target\njobs:\n  a:\n    uses: ./.github/workflows/x.yml\n    secrets: inherit\n", exposed},
		"mapped secrets":        {"on: pull_request_target\njobs:\n  a:\n    uses: ./.github/workflows/x.yml\n    secrets: {x: y}\n", exposed},
		"reusable without any":  {"on: pull_request_target\njobs:\n  a:\n    uses: ./.github/workflows/x.yml\n", ""},
		"secret and checkout in two jobs": {
			head(target, secret) + "  b:\n    runs-on: ubuntu-latest\n" + checkout("${{ github.head_ref }}"),
			exposed + "; 6 jobs.b gha-prt-checkout 5",
		},
		"secret in one of two jobs": {head(target, secret) + "  b:\n    runs-on: ubuntu-latest\n    steps: [{run: make}]\n", exposed},
	})
	for job, want := range map[string]struct{ title, why string }{
		secret:                             {"pull_request_target job with secret access", whyPRTSecrets},
		checkout("${{ github.head_ref }}"): {"pull_request_target job that checks out the pull request", whyPRTCheckout},
	} {
		if f := one(t, scanRepo(t, tree{workflowPath: head(target, job)})); f.Why != want.why || f.Title != want.title {
			t.Errorf("title %s, why %s", f.Title, f.Why)
		}
	}
}

func TestSelfHostedRunnersOnPullRequests(t *testing.T) {
	job := func(on, runsOn string) string { return "on: " + on + "\njobs:\n  a:\n    runs-on: " + runsOn + "\n" }
	const at = "4 jobs.a.runs-on gha-"
	checkWorkflows(t, map[string]workflowCase{
		"self-hosted, target":       {job("pull_request_target", "self-hosted"), at + "self-hosted-prt 4"},
		"custom, target":            {job("pull_request_target", "big-runner"), at + "custom-runner-prt 3"},
		"self-hosted, pull request": {job("pull_request", "[Self-Hosted, linux]"), at + "self-hosted-pr 3"},
		"custom, pull request":      {job("pull_request", "big-runner"), at + "custom-runner-pr 1"},
		"both triggers":             {job("[pull_request, pull_request_target]", "self-hosted"), at + "self-hosted-prt 4"},
		"push":                      {job("push", "self-hosted"), ""},
		"hosted":                    {job("pull_request", "ubuntu-latest"), ""},
		"hosted list":               {job("pull_request", "[macos-15]"), ""},
		"expression":                {job("pull_request", "${{ matrix.os }}"), ""},
		"self-hosted + expression":  {job("pull_request", "[self-hosted, \"${{ matrix.os }}\"]"), at + "self-hosted-pr 3"},
		"label map":                 {job("pull_request", "{group: g, labels: [self-hosted]}"), at + "self-hosted-pr 3"},
		"label map with a string":   {job("pull_request", "{labels: ubuntu-24.04}"), ""},
		"group only":                {job("pull_request", "{group: g}"), at + "custom-runner-pr 1"},
		"reusable workflow":         {"on: pull_request\njobs:\n  a:\n    uses: ./x.yml\n", ""},
	})
	for on, why := range map[string]string{"pull_request": whySelfHostedPR, "pull_request_target": whySelfHostedPRT} {
		if f := one(t, scanRepo(t, tree{workflowPath: job(on, "self-hosted")})); f.Why != why || f.Title != "Self-hosted runner on pull request workflows" {
			t.Errorf("title %s, why %s", f.Title, f.Why)
		}
	}
}

func TestTokensInAWorkflowAreFoundAtTheirLine(t *testing.T) {
	a, b := githubPAT(), githubPAT()
	res := scanRepo(t, tree{
		workflowPath: `on: push
env:
  API_TOKEN: ` + shapeless() + `
  CACHE_KEY: build-v1-linux
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
    - uses: x/y@v1
      with:
        token: ` + githubPAT() + `
    - run: |
        set -e

        curl -H "Authorization: Bearer ` + a + `" https://h/
        export GITHUB_TOKEN=` + b + `
    - run: >-
        echo
        ` + githubPAT() + `
`,
		".github/workflows/b.yaml":       "on: push\nenv: {A: " + awsKeyID() + "}\n",
		".github/workflows/notes.md":     githubPAT(),
		".github/workflows/sub/c.yml":    "env: {A: " + githubPAT() + "}",
		"nested/.github/workflows/d.yml": "env: {A: " + githubPAT() + "}",
	})
	const tool = " | github-actions ci | "
	assertFindings(t, res,
		".github/workflows/b.yaml:2 env.A | aws-access-key-id"+tool+"cloud_key aws",
		workflowPath+":11 jobs.a.steps[0].with.token | github-pat-classic"+tool+"pat github",
		workflowPath+":15 jobs.a.steps[1].run | github-pat-classic"+tool+"pat github",
		workflowPath+":16 jobs.a.steps[1].run | github-pat-classic"+tool+"pat github",
		workflowPath+":17 jobs.a.steps[2].run | github-pat-classic"+tool+"pat github")
	if res.Findings[2].Fingerprint == res.Findings[3].Fingerprint {
		t.Error("two tokens share a fingerprint")
	}
}

func TestAMalformedWorkflowIsReadForTokensOnly(t *testing.T) {
	res := scanRepo(t, tree{workflowPath: "on: push\npermissions: write-all\nenv:\n  API_TOKEN: " + shapeless() + "\n  B: " + githubPAT() + "\n }"})
	assertFindings(t, res, workflowPath+":5 B | github-pat-classic | github-actions ci | pat github")
	assertSkipped(t, res, parseErrorAt(workflowPath))
}

func TestOddWorkflowsAreHarmless(t *testing.T) {
	for _, workflow := range []string{
		"", "a", "[]", "on:\njobs:\n", "on: pull_request_target\njobs: [a]", "on: pull_request_target\njobs: {a: b, c: }",
		"on: {1: 2}\npermissions: write-all\njobs: {}", "on: pull_request\njobs: {a: {runs-on: {}, steps: {a: b}}, b: {runs-on: []}}",
		"on: pull_request_target\njobs: {a: {steps: [x, {uses: 1}, {uses: actions/checkout@v4}, {uses: actions/checkout@v4, with: x}]}}",
	} {
		if got := posture(t, workflow); len(got) != 0 {
			t.Errorf("%q: %v", workflow, got)
		}
	}
}

func ciFiles() tree {
	return tree{
		workflowPath:             "on: push\npermissions: write-all\njobs: {a: {runs-on: x}}\nenv: {A: " + githubPAT() + "}\n",
		".gitlab-ci.yml":         "variables:\n  DEPLOY_TOKEN: " + shapeless() + "\nbuild:\n  before_script: [!reference [.a, b]]\n  script:\n    - 'curl -H \"PRIVATE-TOKEN: glpat-" + body(alnum, 20) + "\" https://h/'\n",
		".runner":                "\ufeff" + `{"agentId":1,"gitHubUrl":"https://github.com/o/r"}`,
		".credentials":           `{"scheme":"OAuth","data":{"clientId":"0f7a","token":"` + shapeless() + `"}}`,
		".credentials_rsaparams": `{"d":"` + body(base64Al, 100) + `"}`,
		"config.toml": "concurrent = 1\n[[runners]]\n  name = \"a\"\n  token = \"" + shapeless() + "\"\n[[runners]]\n  token = \"glrt-" + body(alnum, 20) +
			"\"\n  [runners.cache.s3]\n    SecretKey = \"" + shapeless() + "\"\n",
	}
}

func TestCIFilesAreNotReadWithoutCI(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, ciFiles())
	for name, content := range ciFiles() {
		write(t, dir, tree{"actions-runner/" + name: content, ".gitlab-runner/config.toml": ciFiles()["config.toml"]})
	}
	assertFindings(t, scan(t, discover.Options{Home: dir, Repos: []discover.Repo{{Dir: dir, Label: "."}}}))
}

func TestGitLabCIAndRunnerFilesInARepo(t *testing.T) {
	res := scanRepo(t, ciFiles())
	const runner = " | actions-runner ci | runner_token github"
	assertFindings(t, res,
		".credentials:1 data.token | generic-secret"+runner,
		".credentials_rsaparams:1  | actions-runner-key"+runner,
		workflowPath+":2 permissions | gha-write-all | github-actions ci | - github",
		workflowPath+":4 env.A | github-pat-classic | github-actions ci | pat github",
		".gitlab-ci.yml:6 build.script[0] | gitlab-pat | gitlab-ci ci | pat gitlab",
		"config.toml:4 runners[0].token | gitlab-runner-token | gitlab-runner ci | runner_token gitlab",
		"config.toml:6 runners[1].token | gitlab-runner-token | gitlab-runner ci | runner_token gitlab",
		"config.toml:8 runners[1].cache.s3.SecretKey | generic-secret | gitlab-runner ci | api_key unknown")
	if key := res.Findings[1]; key.Base != 4 || key.Title != "GitHub Actions runner private key" || key.Fingerprint == "" ||
		key.Why != "a runner credential receives every job's secrets" {
		t.Errorf("base %d, title %s, why %s", key.Base, key.Title, key.Why)
	}
	if token := res.Findings[5]; token.Base != 4 || token.Title != "GitLab runner authentication token" || token.Prefix != "" ||
		token.Why != "a runner token receives every job's secrets" {
		t.Errorf("base %d, title %s, why %s", token.Base, token.Title, token.Why)
	}
	assertSkipped(t, res)
}

func TestRunnerFilesInHome(t *testing.T) {
	home := t.TempDir()
	write(t, home, tree{
		"actions-runner/.credentials_rsaparams": "opaque", "actions-runner/.runner": "{}",
		".gitlab-runner/config.toml": ciFiles()["config.toml"],
		".gitlab-ci.yml":             ciFiles()[".gitlab-ci.yml"], workflowPath: ciFiles()[workflowPath], "config.toml": ciFiles()["config.toml"],
	})
	assertFindings(t, scan(t, discover.Options{Home: home, CI: true}),
		"~/.gitlab-runner/config.toml:4 runners[0].token | gitlab-runner-token | gitlab-runner ci | runner_token gitlab",
		"~/.gitlab-runner/config.toml:6 runners[1].token | gitlab-runner-token | gitlab-runner ci | runner_token gitlab",
		"~/.gitlab-runner/config.toml:8 runners[1].cache.s3.SecretKey | generic-secret | gitlab-runner ci | api_key unknown",
		"~/actions-runner/.credentials_rsaparams:1  | actions-runner-key | actions-runner ci | runner_token github")
}

func TestAnUnrelatedConfigTomlInARepoIsIgnored(t *testing.T) {
	assertFindings(t, scanRepo(t, tree{"config.toml": "api_key = \"" + shapeless() + "\"\n", ".credentials_rsaparams": ""}))
}

// The scan of a workflow is about CI, whatever its jobs are called.
func TestACIFileStaysInItsGroupBelowAKeyNamedMCP(t *testing.T) {
	res := scanRepo(t, tree{
		workflowPath:     "on: push\npermissions: {}\njobs:\n  mcp:\n    runs-on: x\n    permissions: write-all\n    env: {A: " + githubPAT() + "}\n",
		".gitlab-ci.yml": "mcp:\n  script: [\"" + pemHeader + "\"]\n",
	})
	assertFindings(t, res,
		workflowPath+":6 jobs.mcp.permissions | gha-write-all | github-actions ci | - github",
		workflowPath+":7 jobs.mcp.env.A | github-pat-classic | github-actions ci | pat github",
		".gitlab-ci.yml:2 mcp.script[0] | private-key | gitlab-ci ci | api_key unknown")
}
