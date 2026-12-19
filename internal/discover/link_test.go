// SPDX-License-Identifier: Apache-2.0

package discover_test

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alexremn/tokencensus/internal/discover"
	"github.com/alexremn/tokencensus/internal/finding"
)

// link creates links in dir: name -> target. Both are slash-separated, and a
// target is relative to the directory of its link.
func link(t *testing.T, dir string, links map[string]string) {
	t.Helper()
	for name, target := range links {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.FromSlash(target), path); err != nil {
			t.Fatal(err)
		}
	}
}

func linked(path string) finding.Skip { return finding.Skip{Path: path, Reason: finding.SkipSymlink} }

func TestALinkInARepositoryIsReadWhenItStaysInside(t *testing.T) {
	env := func() string { return "GITHUB_TOKEN=" + githubPAT() }
	const token = ":1 GITHUB_TOKEN | github-pat-classic | dotenv local | pat github"
	for name, tc := range map[string]struct {
		files tree // of the repository
		links map[string]string
		found []string
	}{
		"a file without a name of its own": {
			tree{"config/prod-env": env()}, map[string]string{".env": "config/prod-env"}, []string{".env" + token},
		},
		"a target above the link": {
			tree{"shared/env": env(), "a/b/x": ""}, map[string]string{"a/b/.env": "../../shared/env"}, []string{"a/b/.env" + token},
		},
		"a chain of links": {
			tree{"config/prod-env": env()}, map[string]string{".env": "one", "one": "two/three", "two": "config", "config/three": "prod-env"},
			[]string{".env" + token},
		},
		"a target in a directory that is not walked": {
			tree{"node_modules/x": env()}, map[string]string{".env": "node_modules/x"}, []string{".env" + token},
		},
		"the workflows directory": {
			tree{"ci/workflows/a.yml": "on: push\npermissions: write-all\njobs: {a: {}}"}, map[string]string{".github/workflows": "../ci/workflows"},
			[]string{".github/workflows/a.yml:2 permissions | gha-write-all | github-actions ci | - github"},
		},
		"the directory above the workflows": {
			tree{"ci/workflows/a.yml": "on: push\npermissions: write-all\njobs: {a: {}}"}, map[string]string{".github": "ci"},
			[]string{".github/workflows/a.yml:2 permissions | gha-write-all | github-actions ci | - github"},
		},
		"one workflow": {
			tree{"ci/a.yml": "on: push\npermissions: write-all\njobs: {a: {}}"}, map[string]string{".github/workflows/a.yml": "../../ci/a.yml"},
			[]string{".github/workflows/a.yml:2 permissions | gha-write-all | github-actions ci | - github"},
		},
		"the directory of an MCP file": {
			tree{"shared/mcp.json": `{"mcpServers":{"a":{"env":{"A_TOKEN":"` + shapeless() + `"}}}}`, "a/x": ""},
			map[string]string{"a/.cursor": "../shared"},
			[]string{"a/.cursor/mcp.json:1 mcpServers.a.env.A_TOKEN | generic-secret | cursor mcp | mcp_env unknown"},
		},
		// A file that has a reader of its own is read by it, whatever link sorts first.
		"a target that is read under its own name": {
			tree{"config/.env": env()}, map[string]string{".env": "config/.env", "z/.env": "../config/.env"}, []string{"config/.env" + token},
		},
		"a link for another reader": {
			tree{".env": env()}, map[string]string{".mcp.json": ".env", ".gitlab-ci.yml": ".env", "a/.npmrc": "../.env"}, []string{".env" + token},
		},
		"a link with the name of an example": {
			tree{"b/env": env()}, map[string]string{".env.example": "b/env", "c/.env": "../b/env"}, []string{"c/.env" + token},
		},
		"a workflow that a link reaches first": {
			tree{".github/workflows/a.yml": "on: push\npermissions: write-all\njobs: {a: {}}"}, map[string]string{".env": ".github/workflows/a.yml"},
			[]string{".github/workflows/a.yml:2 permissions | gha-write-all | github-actions ci | - github"},
		},
		"a directory": {
			tree{"a/.env": env()}, map[string]string{"b": "a", "a/up": "..", ".env": "a", "c/.npmrc": "../a"}, []string{"a/.env" + token},
		},
		"no target": {
			tree{"x": ""}, map[string]string{".env": "missing", ".github/workflows": "../missing", ".cursor": "missing", ".npmrc": "x/y", "a/.env": "../one", "one": "two"}, nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, tc.files)
			link(t, dir, tc.links)
			res := scan(t, repoOptions(dir))
			assertFindings(t, res, tc.found...)
			assertSkipped(t, res)
		})
	}
}

// Every case runs with targets that exist and with targets that do not. The
// result must be the same: what is outside is not looked at.
func TestALinkOutOfARepositoryIsListedAndNotRead(t *testing.T) {
	for name, tc := range map[string]struct {
		links   map[string]string // OUT stands for the absolute path of the directory outside
		skipped []string
	}{
		"a file":                       {map[string]string{".env": "../out/env"}, []string{".env"}},
		"an absolute target":           {map[string]string{".env": "OUT/env", "a/.npmrc": "OUT/env"}, []string{".env", "a/.npmrc"}},
		"a directory":                  {map[string]string{".env": "../out"}, []string{".env"}},
		"a chain":                      {map[string]string{".env": "a/one", "a/one": "two", "a/two": "../../out/env"}, []string{".env"}},
		"a chain with absolute end":    {map[string]string{".env": "one", "one": "OUT/env"}, []string{".env"}},
		"a link in the middle":         {map[string]string{".env": "conf/env", "conf": "../out"}, []string{".env"}},
		"out and in again":             {map[string]string{".env": "../repo/own"}, []string{".env"}},
		"the workflows directory":      {map[string]string{".github/workflows": "../../out"}, []string{".github/workflows"}},
		"the directory above":          {map[string]string{".github": "../out"}, []string{".github/workflows"}},
		"one workflow":                 {map[string]string{".github/workflows/a.yml": "OUT/a.yml"}, []string{".github/workflows/a.yml"}},
		"the directory of an MCP file": {map[string]string{"a/.cursor": "../../out"}, []string{"a/.cursor/mcp.json"}},
		"fixed names": {
			map[string]string{".gitlab-ci.yml": "../out/a.yml", ".runner": "../out/env", ".credentials_rsaparams": "OUT/env", "config.toml": "../out/env"},
			[]string{".credentials_rsaparams", ".gitlab-ci.yml", ".runner", "config.toml"},
		},
	} {
		for _, exists := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, exists %t", name, exists), func(t *testing.T) {
				parent := t.TempDir()
				out := filepath.Join(parent, "out")
				write(t, parent, tree{"repo/own": ""})
				if exists {
					secret := "GITHUB_TOKEN=" + githubPAT()
					write(t, out, tree{"env": secret, "mcp.json": secret, "a.yml": "on: push\npermissions: write-all\njobs: {a: {}}", "workflows/a.yml": "on: push\npermissions: write-all\njobs: {a: {}}"})
				}
				links := map[string]string{}
				for from, to := range tc.links {
					links[from] = strings.Replace(to, "OUT", out, 1)
				}
				link(t, filepath.Join(parent, "repo"), links)
				res := scan(t, repoOptions(filepath.Join(parent, "repo")))
				assertFindings(t, res)
				var want []finding.Skip
				for _, path := range tc.skipped {
					want = append(want, linked(path))
				}
				assertSkipped(t, res, want...)
			})
		}
	}
}

// A chain that is too long to follow can lead to a file, so it is not silent.
func TestALoopOfLinksIsListedAsNotRead(t *testing.T) {
	dir := t.TempDir()
	link(t, dir, map[string]string{
		".env": ".env", "a/.env": "one", "a/one": "two", "a/two": "one", "b/.cursor": ".cursor", ".github/workflows": "workflows",
	})
	res := scan(t, repoOptions(dir))
	assertFindings(t, res)
	var want []finding.Skip
	for _, path := range []string{".env", ".github/workflows", "a/.env", "b/.cursor/mcp.json"} {
		want = append(want, finding.Skip{Path: path, Reason: finding.SkipRead})
	}
	assertSkipped(t, res, want...)
}

func TestAFileBehindALinkHasItsOwnGitState(t *testing.T) {
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	write(t, dir, tree{"config/tracked": "GITHUB_TOKEN=" + githubPAT(), "config/untracked": "GITHUB_TOKEN=" + githubPAT()})
	link(t, dir, map[string]string{"a/.env": "../config/tracked", "b/.env": "../config/untracked"})
	git(t, dir, "add", "config/tracked", "b/.env")
	var got []finding.Git
	for _, f := range scan(t, repoOptions(dir)).Findings {
		got = append(got, f.Git)
	}
	if want := []finding.Git{finding.GitTracked, finding.GitUntracked}; !slices.Equal(got, want) {
		t.Errorf("states %v, want %v", got, want)
	}
}

// check fails only on what a repository hides, so a file that is also reached
// from the home directory must not be listed there alone.
func TestAFileThatCannotBeInspectedIsListedForTheRepositoryToo(t *testing.T) {
	for name, tc := range map[string]struct {
		content string
		home    string // name of the link in the home directory
		repo    string
		reason  finding.SkipReason
	}{
		"malformed":         {"{", ".cursor/mcp.json", ".mcp.json", finding.SkipParse},
		"too large":         {strings.Repeat("#", 8<<20+1), ".env", ".env", finding.SkipTooLarge},
		"too many findings": {tokenLines(1001), ".env", ".env", finding.SkipFindingLimit},
	} {
		t.Run(name, func(t *testing.T) {
			home, repo := t.TempDir(), t.TempDir()
			write(t, repo, tree{tc.repo: tc.content})
			link(t, home, map[string]string{tc.home: filepath.Join(repo, tc.repo)})
			link(t, repo, map[string]string{"z/" + tc.repo: "../" + tc.repo}) // is no third
			o := repoOptions(repo)
			o.Home = home
			assertSkipped(t, scan(t, o), finding.Skip{Path: tc.repo, Reason: tc.reason}, finding.Skip{Path: "~/" + tc.home, Reason: tc.reason})
		})
	}
}

// The findings that the home directory had no room for belong to the repository too.
func TestAFullHomeDirectoryDoesNotHideARepositorysFile(t *testing.T) {
	home, repo := t.TempDir(), t.TempDir()
	for i := range 10 {
		write(t, home, tree{fmt.Sprintf(".cursor/%d.env", i): tokenLines(1000)})
	}
	write(t, repo, tree{"x/.env": tokenLines(1)})
	link(t, home, map[string]string{".env": filepath.Join(repo, "x", ".env")})
	o := repoOptions(repo)
	o.Home = home
	assertSkipped(t, scan(t, o),
		finding.Skip{Path: "x/.env", Reason: finding.SkipFindingLimit}, finding.Skip{Path: "~", Reason: finding.SkipFindingLimit})
}

func TestARootListsAtMost10000Skips(t *testing.T) {
	parent := t.TempDir()
	write(t, parent, tree{"next/.mcp.json": "{"})
	for i := range 10_002 {
		write(t, parent, tree{fmt.Sprintf("full/%05d/.mcp.json", i): "{"})
	}
	res := scan(t, discover.Options{Repos: []discover.Repo{{Dir: filepath.Join(parent, "full"), Label: "full"}, {Dir: filepath.Join(parent, "next"), Label: "next"}}})
	count := map[finding.Skip]int{}
	for _, skip := range res.Skipped {
		skip.Path, _, _ = strings.Cut(skip.Path, "/")
		count[skip]++
	}
	want := map[finding.Skip]int{
		{Path: "full", Reason: finding.SkipParse, Scope: finding.ScopeRepo}:        10_000,
		{Path: "full", Reason: finding.SkipFindingLimit, Scope: finding.ScopeRepo}: 1,
		{Path: "next", Reason: finding.SkipParse, Scope: finding.ScopeRepo}:        1,
	}
	if !maps.Equal(count, want) {
		t.Errorf("skips %v, want %v", count, want)
	}
}

// Following one link can take milliseconds.
func TestARepositoryIsReadThroughAtMost10000Links(t *testing.T) {
	for n, want := range map[int][]finding.Skip{10_000: nil, 10_001: {{Path: ".", Reason: finding.SkipFindingLimit}}} {
		dir := t.TempDir()
		links := map[string]string{}
		for i := range n {
			links[fmt.Sprintf(".env.%05d", i)] = "missing"
		}
		link(t, dir, links)
		write(t, dir, tree{"z/.env": "GITHUB_TOKEN=" + githubPAT()})
		res := scan(t, repoOptions(dir))
		one(t, res)
		assertSkipped(t, res, want...)
	}
}

// A link in a repository must not use up the file for the home directory.
func TestALinkInARepositoryHidesNothingElsewhere(t *testing.T) {
	parent := t.TempDir()
	write(t, parent, tree{"one/x": "", "two/.env": "GITHUB_TOKEN=" + githubPAT()})
	link(t, parent, map[string]string{"one/.env": "../two/.env"})
	res := scan(t, discover.Options{Repos: []discover.Repo{{Dir: filepath.Join(parent, "one"), Label: "one"}, {Dir: filepath.Join(parent, "two"), Label: "two"}}})
	assertFindings(t, res, "two/.env:1 GITHUB_TOKEN | github-pat-classic | dotenv local | pat github")
	assertSkipped(t, res, linked("one/.env"))
}

func TestTheHomeDirectoryIsReadThroughLinks(t *testing.T) {
	home := t.TempDir()
	write(t, home, tree{
		"dotfiles/npmrc":         "//h/:_authToken=npm_" + body(alnum, 36),
		"dotfiles/claude/s.json": `{"env":{"GITHUB_TOKEN":"` + githubPAT() + `"}}`,
	})
	link(t, home, map[string]string{".npmrc": "dotfiles/npmrc", ".claude": "dotfiles/claude"})
	res := scan(t, discover.Options{Home: home})
	assertFindings(t, res,
		"~/.claude/s.json:1 env.GITHUB_TOKEN | github-pat-classic | claude-code ai-cli | pat github",
		"~/.npmrc:1 //h/:_authToken | npm-token | npm local | pat npm")
	assertSkipped(t, res)
}

// git follows a ".git" that is a link, as the "repo" tool makes them.
func TestALinkedGitDirectoryTellsWhatIsTracked(t *testing.T) {
	dir := repository(t)
	store := filepath.Join(t.TempDir(), "store")
	if err := os.Rename(filepath.Join(dir, ".git"), store); err != nil {
		t.Fatal(err)
	}
	link(t, dir, map[string]string{".git": store})
	assertStates(t, dir, wantStates(finding.GitTracked, finding.GitUntracked))
}
