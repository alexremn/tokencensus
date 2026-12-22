// SPDX-License-Identifier: Apache-2.0

package discover_test

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexremn/tokencensus/internal/discover"
	"github.com/alexremn/tokencensus/internal/finding"
)

func TestAHomeWithoutAnyKnownPathGivesNothing(t *testing.T) {
	for name, files := range map[string]tree{
		"empty":                    {},
		"a file instead of a tool": {".aws": "x", ".claude": "x", ".config": "x", "actions-runner": "x"},
		"empty files":              {".claude.json": "", ".claude/settings.json": "\n", ".codex/config.toml": "", ".env": "", ".kube/config": "", ".netrc": ""},
	} {
		home := t.TempDir()
		write(t, home, files)
		res := scan(t, discover.Options{Home: home, CI: true})
		if len(res.Findings) != 0 || len(res.Skipped) != 0 {
			t.Errorf("%s: %d findings, skipped %v", name, len(res.Findings), res.Skipped)
		}
	}
}

func TestRootsAreListedHomeFirstThenReposInOrder(t *testing.T) {
	res := scan(t, discover.Options{Home: t.TempDir(), Repos: []discover.Repo{
		{Dir: t.TempDir(), Label: "z"}, {Dir: t.TempDir(), Label: "a/\u202eb"},
	}})
	want := []finding.Root{{Scope: finding.ScopeHome, Label: "~"}, {Scope: finding.ScopeRepo, Label: "z"}, {Scope: finding.ScopeRepo, Label: "a/?b"}}
	if !slices.Equal(res.Roots, want) {
		t.Errorf("roots %v, want %v", res.Roots, want)
	}
}

func TestAFileOver8MiBIsSkippedAsTooLarge(t *testing.T) {
	const limit = 8 << 20
	pad := func(n int) string { return strings.Repeat("#", n-1) + "\n" }
	token := "GITHUB_TOKEN=" + githubPAT()

	res := scanHome(t, tree{".env": pad(limit-len(token)+1) + token})
	assertSkipped(t, res, finding.Skip{Path: "~/.env", Reason: finding.SkipTooLarge})
	assertFindings(t, res)

	res = scanHome(t, tree{".env": pad(limit-len(token)) + token})
	assertSkipped(t, res)
	one(t, res)
}

func TestADirectoryNamedLikeAFileIsWalkedInARepository(t *testing.T) {
	env := func() string { return "GITHUB_TOKEN=" + githubPAT() }
	files := tree{".env/bin/activate": "x", ".env/.env": env(), ".env.d/.env.local": env(), ".npmrc/x": "x", "a/.mcp.json/x": "x"}
	res := scanRepo(t, files)
	assertFindings(t, res,
		".env.d/.env.local:1 GITHUB_TOKEN | github-pat-classic | dotenv local | pat github",
		".env/.env:1 GITHUB_TOKEN | github-pat-classic | dotenv local | pat github")
	assertSkipped(t, res)

	// The home directory is not walked, so what is in there was not inspected.
	res = scanHome(t, files)
	assertFindings(t, res)
	assertSkipped(t, res,
		finding.Skip{Path: "~/.env", Reason: finding.SkipNotRegular}, finding.Skip{Path: "~/.env.d", Reason: finding.SkipNotRegular},
		finding.Skip{Path: "~/.npmrc", Reason: finding.SkipNotRegular})
}

func TestASkipHasTheScopeOfItsRoot(t *testing.T) {
	home, repo := t.TempDir(), t.TempDir()
	tooLarge := strings.Repeat("#", 8<<20+1)
	write(t, home, tree{".env": tooLarge, ".cursor/a.json": "{"})
	write(t, repo, tree{".env": tooLarge, ".mcp.json": "{"})
	o := repoOptions(repo)
	o.Home = home
	want := []finding.Skip{
		{Path: ".env", Reason: finding.SkipTooLarge, Scope: finding.ScopeRepo}, {Path: ".mcp.json", Reason: finding.SkipParse, Scope: finding.ScopeRepo},
		{Path: "~/.cursor/a.json", Reason: finding.SkipParse, Scope: finding.ScopeHome}, {Path: "~/.env", Reason: finding.SkipTooLarge, Scope: finding.ScopeHome},
	}
	if res := scan(t, o); !slices.Equal(res.Skipped, want) {
		t.Errorf("skipped %v, want %v", res.Skipped, want)
	}
}

func TestATokenOnA200KiBLineIsFound(t *testing.T) {
	pad := strings.Repeat("a", 200<<10)
	res := scanHome(t, tree{
		".env":                  "X=1\nPADDED=" + pad + " " + githubPAT(),
		".claude/settings.json": `{"pad":"` + pad + `","env":{"GITHUB_TOKEN":"` + githubPAT() + `"}}`,
	})
	assertFindings(t, res,
		"~/.claude/settings.json:1 env.GITHUB_TOKEN | github-pat-classic | claude-code ai-cli | pat github",
		"~/.env:2 PADDED | github-pat-classic | dotenv local | pat github")
}

func TestASymlinkedFileIsReportedUnderTheLinkWithTheTargetsMetadata(t *testing.T) {
	home, dotfiles := t.TempDir(), t.TempDir()
	write(t, dotfiles, tree{"npmrc": "//registry.npmjs.org/:_authToken=npm_" + body(alnum, 36)})
	target := filepath.Join(dotfiles, "npmrc")
	written := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	if err := os.Chmod(target, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(target, written, written); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(home, ".npmrc")); err != nil {
		t.Fatal(err)
	}

	f := one(t, scan(t, discover.Options{Home: home}))
	if f.Path != "~/.npmrc" || f.Perm != 0o640 || !f.PermKnown || !f.ModTime.Equal(written) {
		t.Errorf("path %s, mode %o (known %t), modified %s", f.Path, f.Perm, f.PermKnown, f.ModTime)
	}
}

func TestAFileReachedTwiceIsReportedOnce(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, tree{".env": "GITHUB_TOKEN=" + githubPAT()})
	link(t, dir, map[string]string{".env.link": ".env"})
	o := repoOptions(dir)
	o.Home = dir
	assertFindings(t, scan(t, o), "~/.env:1 GITHUB_TOKEN | github-pat-classic | dotenv local | pat github")
}

// An example file is read for known shapes only, so a link with such a name
// must not hide what the real name shows.
func TestAnExampleNamedLinkDoesNotHideTheRealFile(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, tree{".env.local": "DB_PASSWORD=" + shapeless()})
	if err := os.Symlink(".env.local", filepath.Join(dir, ".env.dist")); err != nil {
		t.Fatal(err)
	}
	assertFindings(t, scan(t, repoOptions(dir)), ".env.local:1 DB_PASSWORD | generic-secret | dotenv local | api_key unknown")
}

func TestSymlinkLoopsEndTheScan(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, tree{"sub/.env": "GITHUB_TOKEN=" + githubPAT()})
	for link, target := range map[string]string{".env": ".env", "sub/up": "..", ".claude": ".claude"} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	res := scan(t, repoOptions(dir))
	assertFindings(t, res, "sub/.env:1 GITHUB_TOKEN | github-pat-classic | dotenv local | pat github")
	assertSkipped(t, res, finding.Skip{Path: ".claude/settings.json", Reason: finding.SkipRead},
		finding.Skip{Path: ".claude/settings.local.json", Reason: finding.SkipRead}, finding.Skip{Path: ".env", Reason: finding.SkipRead})

	assertSkipped(t, scan(t, discover.Options{Home: dir}),
		finding.Skip{Path: "~/.claude", Reason: finding.SkipRead}, finding.Skip{Path: "~/.env", Reason: finding.SkipRead})
}

func TestTheRepoWalkSkipsDependencyDirectoriesAndDirectoryLinks(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	env := func() string { return "GITHUB_TOKEN=" + githubPAT() }
	write(t, outside, tree{".env": env()})
	for _, skipped := range []string{
		".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", ".tox", ".terraform",
		".terragrunt-cache", "target", "dist", "build", ".next", ".nuxt", ".cache", ".gradle",
	} {
		write(t, dir, tree{skipped + "/.env": env(), "services/" + skipped + "/.env": env()})
	}
	write(t, dir, tree{"services/api/.env.production": env()})
	if err := os.Symlink(outside, filepath.Join(dir, "linked")); err != nil {
		t.Fatal(err)
	}
	res := scan(t, repoOptions(dir))
	assertFindings(t, res, "services/api/.env.production:1 GITHUB_TOKEN | github-pat-classic | dotenv local | pat github")
	assertSkipped(t, res)
}

func TestARepoRootIsWalkedWhateverItsNameAndThroughALink(t *testing.T) {
	parent := t.TempDir()
	write(t, parent, tree{"build/.env": "GITHUB_TOKEN=" + githubPAT()})
	link := filepath.Join(parent, "link")
	if err := os.Symlink("build", link); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filepath.Join(parent, "build"), link} {
		one(t, scan(t, repoOptions(dir)))
	}
}

func TestTheRepoWalkHasNoDepthLimit(t *testing.T) {
	res := scanRepo(t, tree{
		"a/b/c/d/e/f/g/h/i/j/.env":                     "API_TOKEN=" + shapeless(),
		strings.Repeat("d/", 300) + ".cursor/mcp.json": `{"mcpServers":{"a":{"env":{"A_TOKEN":"` + shapeless() + `"}}}}`,
	})
	if len(res.Findings) != 2 || res.Findings[0].Path != "a/b/c/d/e/f/g/h/i/j/.env" {
		t.Errorf("%d findings, want 2", len(res.Findings))
	}
	assertSkipped(t, res)
}

func TestTheRepoWalkStopsAfter200000Entries(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, tree{".env": "GITHUB_TOKEN=" + githubPAT(), "z/.env": "GITHUB_TOKEN=" + githubPAT()})
	for i := range 200 {
		sub := filepath.Join(dir, fmt.Sprintf("d%03d", i))
		if err := os.Mkdir(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		for j := range 1000 {
			if err := os.Symlink("x", filepath.Join(sub, fmt.Sprint(j))); err != nil {
				t.Fatal(err)
			}
		}
	}
	res := scan(t, repoOptions(dir))
	assertFindings(t, res, ".env:1 GITHUB_TOKEN | github-pat-classic | dotenv local | pat github")
	assertSkipped(t, res, finding.Skip{Path: ".", Reason: finding.SkipWalkLimit})
}

func TestTranscriptsOfAIToolsAreNotRead(t *testing.T) {
	line := `{"text":"` + githubPAT() + `"}`
	assertFindings(t, scanHome(t, tree{
		".claude/projects/p/s.json":      line,
		".claude/history.jsonl":          line,
		".codex/sessions/2026/s.json":    line,
		".continue/sessions/s.json":      line,
		".aider.chat.history.md":         line,
		".aider.input.history":           line,
		".aider.tags.cache.v4/c.json":    line,
		".aider.tags.cache.v3.json":      line,
		".local/share/opencode/a/b.json": line,
	}))
}

func TestAToolDirectoryIsReadUpTo64ConfigFiles(t *testing.T) {
	files := tree{}
	for i := range 65 {
		files[fmt.Sprintf(".cursor/%02d.json", i)] = `{"k":"` + githubPAT() + `"}`
		files[fmt.Sprintf(".cursor/%02d.txt", i)] = "x"
	}
	res := scanHome(t, files)
	if len(res.Findings) != 64 || res.Findings[63].Path != "~/.cursor/63.json" {
		t.Errorf("%d findings", len(res.Findings))
	}
	assertSkipped(t, res, finding.Skip{Path: "~/.cursor", Reason: finding.SkipWalkLimit})
}

func TestDisplayPathsFollowTheLabel(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, tree{"a/.env": "GITHUB_TOKEN=" + githubPAT()})
	for label, want := range map[string]string{
		".": "a/.env", "services/api": "services/api/a/.env", "/srv/repo": "/srv/repo/a/.env", "..": "../a/.env",
	} {
		f := one(t, scan(t, discover.Options{Repos: []discover.Repo{{Dir: dir, Label: label}}}))
		if f.Path != want {
			t.Errorf("label %s: path %s, want %s", label, f.Path, want)
		}
	}
}

func TestATokenInAPathIsRedacted(t *testing.T) {
	inName, inDir := githubPAT(), githubPAT()
	res := scanRepo(t, tree{
		".env." + inName:            "DB_PASSWORD=" + shapeless(),
		"old_" + inDir + "/.env":    "DB_PASSWORD=" + shapeless(),
		"x/.npmrc/" + inDir + "/.a": "",
	})
	assertFindings(t, res,
		".env.ghp_[redacted]:1 DB_PASSWORD | generic-secret | dotenv local | api_key unknown",
		"old_ghp_[redacted]/.env:1 DB_PASSWORD | generic-secret | dotenv local | api_key unknown")
}

func TestResultsAreSorted(t *testing.T) {
	res := scanHome(t, tree{
		".npmrc":                "//b/:_authToken=" + shapeless() + "\n//a/:_authToken=" + shapeless(),
		".env":                  "B_TOKEN=" + shapeless() + "\nA_TOKEN=" + shapeless(),
		".claude/settings.json": `{"env":{"B_TOKEN":"` + shapeless() + `","A_TOKEN":"` + shapeless() + `"}}`,
		".codex/b.json":         "{", ".codex/a.json": "{",
	})
	assertFindings(t, res,
		"~/.claude/settings.json:1 env.A_TOKEN | generic-secret | claude-code ai-cli | api_key unknown",
		"~/.claude/settings.json:1 env.B_TOKEN | generic-secret | claude-code ai-cli | api_key unknown",
		"~/.env:1 B_TOKEN | generic-secret | dotenv local | api_key unknown",
		"~/.env:2 A_TOKEN | generic-secret | dotenv local | api_key unknown",
		"~/.npmrc:1 //b/:_authToken | generic-secret | npm local | api_key unknown",
		"~/.npmrc:2 //a/:_authToken | generic-secret | npm local | api_key unknown")
	assertSkipped(t, res, finding.Skip{Path: "~/.codex/a.json", Reason: finding.SkipParse}, finding.Skip{Path: "~/.codex/b.json", Reason: finding.SkipParse})
}

func TestAnIDIsStableBetweenRunsAndDistinguishesLocations(t *testing.T) {
	home := t.TempDir()
	write(t, home, tree{".env": "A_TOKEN=" + shapeless() + "\nB_TOKEN=" + shapeless()})
	first, second := scan(t, discover.Options{Home: home}), scan(t, discover.Options{Home: home})
	if len(first.Findings) != 2 || len(second.Findings) != 2 {
		t.Fatalf("%d and %d findings, want 2 each", len(first.Findings), len(second.Findings))
	}
	a, b := first.Findings[0], first.Findings[1]
	if len(a.ID) != 16 || a.ID == b.ID || a.ID != second.Findings[0].ID {
		t.Errorf("ids %q, %q, second run %q", a.ID, b.ID, second.Findings[0].ID)
	}
}

// C13 of the design: SARIF and keyspan need one id per finding.
func TestRepeatsOfOneRuleAndKeyHaveTheirOwnIDs(t *testing.T) {
	token := githubPAT()
	once := scanHome(t, tree{".cursor/a.yaml": "run: |\n  " + token})
	many := scanHome(t, tree{".cursor/a.yaml": "run: |\n  " + strings.Repeat(token+"\n  ", 1000)})
	ids := map[string]bool{}
	for _, f := range many.Findings {
		ids[f.ID] = true
	}
	if len(many.Findings) != 1000 || len(ids) != 1000 {
		t.Fatalf("%d findings with %d ids, want 1000 of each", len(many.Findings), len(ids))
	}
	if many.Findings[0].ID != one(t, once).ID {
		t.Error("the first repeat does not keep the plain id")
	}
	assertSkipped(t, many)
}

func tokenLines(n int) string {
	var b strings.Builder
	token := githubPAT()
	for i := range n {
		fmt.Fprintf(&b, "K%d=%s\n", i, token)
	}
	return b.String()
}

// countByPath returns the number of findings of each file.
func countByPath(res discover.Result) map[string]int {
	count := map[string]int{}
	for _, f := range res.Findings {
		count[f.Path]++
	}
	return count
}

func TestAFileGivesAtMost1000Findings(t *testing.T) {
	res := scanRepo(t, tree{".env": tokenLines(1500), ".env.local": tokenLines(1000)})
	if got := countByPath(res); got[".env"] != 1000 || got[".env.local"] != 1000 {
		t.Errorf("findings by file: %v", got)
	}
	if res.Findings[999].Key != "K999" {
		t.Errorf("the last finding that was kept is %s, want the first 1000", res.Findings[999].Key)
	}
	assertSkipped(t, res, finding.Skip{Path: ".env", Reason: finding.SkipFindingLimit})
}

func TestARootGivesAtMost10000FindingsAndStarvesNoOther(t *testing.T) {
	full, small, home := t.TempDir(), t.TempDir(), t.TempDir()
	lines := tokenLines(1000)
	for i := range 12 {
		write(t, full, tree{fmt.Sprintf("%02d/.env", i): lines})
	}
	write(t, small, tree{".env": tokenLines(3)})
	write(t, home, tree{".env": tokenLines(3)})
	res := scanUnchecked(discover.Options{Home: home, Repos: []discover.Repo{{Dir: full, Label: "full"}, {Dir: small, Label: "small"}}})
	count := countByPath(res)
	if len(res.Findings) != 10_006 || count["small/.env"] != 3 || count["~/.env"] != 3 {
		t.Errorf("%d findings, want 10006; by file: %v", len(res.Findings), count)
	}
	assertSkipped(t, res, finding.Skip{Path: "full", Reason: finding.SkipFindingLimit})
}
