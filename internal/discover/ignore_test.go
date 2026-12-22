// SPDX-License-Identifier: Apache-2.0

package discover_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/alexremn/tokencensus/internal/discover"
	"github.com/alexremn/tokencensus/internal/finding"
)

const ignoreFile = ".tokencensus-ignore.yml"

// entry is one entry of an ignore file. An empty key is left out.
func entry(rule, path, key, reason string) string {
	text := "- rule: " + rule + "\n  path: " + path + "\n"
	if key != "" {
		text += "  key: " + key + "\n"
	}
	return text + "  reason: " + reason + "\n"
}

// split returns the findings that an ignore file accepts, each with its
// reason, and the others, as "path:line key rule".
func split(res discover.Result) (ignored, open []string) {
	for _, f := range res.Findings {
		text := strings.Split(describe(f), " |")[0] + " " + f.Rule
		if f.Ignored != "" {
			ignored = append(ignored, text+": "+f.Ignored)
		} else {
			open = append(open, text)
		}
	}
	return ignored, open
}

func assertSplit(t *testing.T, name string, res discover.Result, ignored, open []string) {
	t.Helper()
	gotIgnored, gotOpen := split(res)
	if !slices.Equal(gotIgnored, ignored) || !slices.Equal(gotOpen, open) {
		t.Errorf("%s: ignored %q, open %q, want %q and %q", name, gotIgnored, gotOpen, ignored, open)
	}
}

func TestAnEntryAcceptsTheFindingAtItsPlaceOnly(t *testing.T) {
	const accepted = "JWT_SECRET=test-secret\n"
	exact := entry("generic-secret", ".env.test", "JWT_SECRET", "test value")
	for name, tc := range map[string]struct {
		files         tree
		entries       string
		ignored, open []string
	}{
		"the place": {
			tree{".env.test": accepted}, exact,
			[]string{".env.test:1 JWT_SECRET generic-secret: test value"}, nil,
		},
		"the line does not matter": {
			tree{".env.test": "\n\n" + accepted}, exact,
			[]string{".env.test:3 JWT_SECRET generic-secret: test value"}, nil,
		},
		"another file": {
			tree{"a/.env.test": accepted}, exact,
			nil, []string{"a/.env.test:1 JWT_SECRET generic-secret"},
		},
		"another key": {
			tree{".env.test": "DB_PASSWORD=test-secret\n"}, exact,
			nil, []string{".env.test:1 DB_PASSWORD generic-secret"},
		},
		"a real token in its place": {
			tree{".env.test": "JWT_SECRET=" + githubPAT() + "\n"}, exact,
			nil, []string{".env.test:1 JWT_SECRET github-pat-classic"},
		},
		"no wildcards": {
			tree{".env.test": accepted}, entry("'*'", "'*'", "'*'", "all") + entry("generic-secret", "'.env.*'", "JWT_SECRET", "all"),
			nil, []string{".env.test:1 JWT_SECRET generic-secret"},
		},
		"the key is not in the entry": {
			tree{".env.test": accepted}, entry("generic-secret", ".env.test", "", "no key"),
			nil, []string{".env.test:1 JWT_SECRET generic-secret"},
		},
		"another way to write the path": {
			tree{"a/.env": accepted}, entry("generic-secret", "./a//.env", "JWT_SECRET", "test value"),
			[]string{"a/.env:1 JWT_SECRET generic-secret: test value"}, nil,
		},
		"one entry accepts one finding": {
			tree{".env": "# " + githubPAT() + "\n# " + githubPAT() + "\n"}, entry("github-pat-classic", ".env", "(comment)", "revoked"),
			[]string{".env:1 (comment) github-pat-classic: revoked"}, []string{".env:2 (comment) github-pat-classic"},
		},
		"two entries accept two": {
			tree{".env": "# " + githubPAT() + "\n# " + githubPAT() + "\n"},
			entry("github-pat-classic", ".env", "(comment)", "first") + entry("github-pat-classic", ".env", "(comment)", "second"),
			[]string{".env:1 (comment) github-pat-classic: first", ".env:2 (comment) github-pat-classic: second"}, nil,
		},
		"a risky setting": {
			tree{".github/workflows/ci.yml": "on: push\npermissions: write-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n"},
			entry("gha-write-all", ".github/workflows/ci.yml", "permissions", "a bot"),
			[]string{".github/workflows/ci.yml:2 permissions gha-write-all: a bot"}, nil,
		},
	} {
		tc.files[ignoreFile] = tc.entries

		res := scanRepo(t, tc.files)

		assertSplit(t, name, res, tc.ignored, tc.open)
		assertSkipped(t, res)
	}
}

func TestAnIgnoreFileWithoutEntriesIsValid(t *testing.T) {
	for _, content := range []string{"", "\n", "# nothing yet\n", "[]\n", "---\n"} {
		res := scanRepo(t, tree{ignoreFile: content, ".env": "DB_PASSWORD=test-secret\n"})

		assertSplit(t, content, res, nil, []string{".env:1 DB_PASSWORD generic-secret"})
		assertSkipped(t, res)
	}
}

func TestABrokenIgnoreFileAcceptsNothingAndIsListed(t *testing.T) {
	valid := entry("generic-secret", ".env", "DB_PASSWORD", "test value")
	for name, tc := range map[string]struct {
		content string
		line    int
		reason  finding.SkipReason
	}{
		"no YAML":          {valid + "- [", 0, finding.SkipParse},
		"no list":          {"rule: generic-secret\n", 1, finding.SkipBadIgnore},
		"a text":           {valid + "- .env\n", 5, finding.SkipBadIgnore},
		"no rule":          {valid + "- path: .env\n  reason: x\n", 5, finding.SkipBadIgnore},
		"no path":          {valid + "- rule: x\n  reason: x\n", 5, finding.SkipBadIgnore},
		"no reason":        {valid + "- rule: x\n  path: .env\n", 5, finding.SkipBadIgnore},
		"a blank reason":   {valid + "- rule: x\n  path: .env\n  reason: ' '\n", 7, finding.SkipBadIgnore},
		"an empty key":     {valid + "- rule: x\n  path: .env\n  key:\n  reason: x\n", 7, finding.SkipBadIgnore},
		"an unknown field": {valid + "- rule: x\n  path: .env\n  kye: x\n  reason: x\n", 7, finding.SkipBadIgnore},
		"a field twice":    {valid + "- rule: x\n  path: .env\n  path: .envrc\n  reason: x\n", 7, finding.SkipBadIgnore},
		"a list of paths":  {valid + "- rule: x\n  path: [.env]\n  reason: x\n", 6, finding.SkipBadIgnore},
		"an alias":         {"- rule: &r generic-secret\n  path: .env\n  key: DB_PASSWORD\n  reason: *r\n", 4, finding.SkipBadIgnore},
		"two documents":    {valid + "---\n" + valid, 6, finding.SkipBadIgnore},
		"too many entries": {strings.Repeat(valid, 1001), 4001, finding.SkipBadIgnore},
	} {
		res := scanRepo(t, tree{ignoreFile: tc.content, ".env": "DB_PASSWORD=test-secret\n"})

		assertSplit(t, name, res, nil, []string{".env:1 DB_PASSWORD generic-secret"})
		if want := (finding.Skip{Path: ignoreFile, Line: tc.line, Reason: tc.reason, Scope: finding.ScopeRepo}); len(res.Skipped) != 1 || res.Skipped[0] != want {
			t.Errorf("%s: skipped %v, want %v", name, res.Skipped, want)
		}
		if len(res.Unmatched) > 0 {
			t.Errorf("%s: entries of a broken file are listed as unmatched", name)
		}
	}
}

func TestAnIgnoreFileThatIsALinkIsNotApplied(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, tree{"entries.yml": entry("generic-secret", ".env", "DB_PASSWORD", "x"), ".env": "DB_PASSWORD=test-secret\n"})
	if err := os.Symlink("entries.yml", filepath.Join(dir, ignoreFile)); err != nil {
		t.Skip(err)
	}

	res := scan(t, repoOptions(dir))

	assertSplit(t, "a link", res, nil, []string{".env:1 DB_PASSWORD generic-secret"})
	assertSkipped(t, res, finding.Skip{Path: ignoreFile, Reason: finding.SkipBadIgnore})
}

func TestAnIgnoreFileReachesOnlyItsOwnRepository(t *testing.T) {
	const secret = "DB_PASSWORD=test-secret\n"
	home, one, two := t.TempDir(), t.TempDir(), t.TempDir()
	entries := entry("generic-secret", ".env", "DB_PASSWORD", "x")
	write(t, home, tree{".env": secret, ignoreFile: entries})
	write(t, one, tree{".env": secret, ignoreFile: entries + entry("generic-secret", "../two/.env", "DB_PASSWORD", "x") + entry("generic-secret", "~/.env", "DB_PASSWORD", "x")})
	write(t, two, tree{".env": secret, "sub/.env": secret, "sub/" + ignoreFile: entries})

	res := scan(t, discover.Options{Home: home, Repos: []discover.Repo{{Dir: one, Label: "/work/one"}, {Dir: two, Label: "/work/two"}}})

	assertSplit(t, "three roots", res, []string{"/work/one/.env:1 DB_PASSWORD generic-secret: x"}, []string{
		"/work/two/.env:1 DB_PASSWORD generic-secret", "/work/two/sub/.env:1 DB_PASSWORD generic-secret", "~/.env:1 DB_PASSWORD generic-secret",
	})
}

// In a repository that is named ".", a path in an entry can look like one of the
// home directory or of a repository above it.
func TestAnEntryCannotNameAPlaceOutsideByTheWayItIsShown(t *testing.T) {
	const secret = "DB_PASSWORD=test-secret\n"
	home, other, dir := t.TempDir(), t.TempDir(), t.TempDir()
	write(t, home, tree{".env": secret})
	write(t, other, tree{".env": secret})
	write(t, dir, tree{ignoreFile: entry("generic-secret", "~/.env", "DB_PASSWORD", "x") + entry("generic-secret", "../other/.env", "DB_PASSWORD", "x")})
	o := repoOptions(dir)
	o.Home, o.Repos = home, append([]discover.Repo{{Dir: other, Label: "../other"}}, o.Repos...)

	res := scan(t, o)

	assertSplit(t, "outside", res, nil, []string{"../other/.env:1 DB_PASSWORD generic-secret", "~/.env:1 DB_PASSWORD generic-secret"})
}

func TestTheIgnoreFileCanBeTurnedOff(t *testing.T) {
	for name, content := range map[string]string{
		"valid": entry("generic-secret", ".env", "DB_PASSWORD", "x"), "broken": "- .env\n",
	} {
		dir := t.TempDir()
		write(t, dir, tree{ignoreFile: content, ".env": "DB_PASSWORD=test-secret\n"})
		o := repoOptions(dir)
		o.NoIgnore = true

		res := scan(t, o)

		assertSplit(t, name, res, nil, []string{".env:1 DB_PASSWORD generic-secret"})
		assertSkipped(t, res)
		if len(res.Unmatched) > 0 {
			t.Errorf("%s: entries are listed as unmatched", name)
		}
	}
}

func TestEntriesThatMatchNothingAreListedWhenWorkflowsAreRead(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, tree{
		ignoreFile: entry("generic-secret", ".env", "DB_PASSWORD", "x") + entry("generic-secret", ".env", "DB_PASSWORD", "again") + entry("x", "gone", "", "x"),
		".env":     "DB_PASSWORD=test-secret\n",
	})
	o := repoOptions(dir)

	if got, want := scan(t, o).Unmatched, []finding.Place{{Path: ignoreFile, Line: 5}, {Path: ignoreFile, Line: 9}}; !slices.Equal(got, want) {
		t.Errorf("unmatched %v, want %v", got, want)
	}
	o.CI = false
	if got := scan(t, o).Unmatched; len(got) > 0 {
		t.Errorf("without CI: unmatched %v", got)
	}
}

// Whoever pastes a token next to its entry has put it in the repository.
func TestATokenInTheIgnoreFileIsFoundAndNotShown(t *testing.T) {
	inReason, inComment := githubPAT(), githubPAT()

	res := scanRepo(t, tree{
		ignoreFile: "# was " + inComment + "\n" + entry("generic-secret", ".env", "DB_PASSWORD", "old "+inReason+" and "+shapeless()),
		".env":     "DB_PASSWORD=test-secret\n",
	})

	assertSplit(t, "tokens", res, []string{".env:1 DB_PASSWORD generic-secret: old ghp_[redacted] and [redacted]"}, []string{
		ignoreFile + ":1 (comment) github-pat-classic", ignoreFile + ":5 (other text) github-pat-classic",
	})
}
