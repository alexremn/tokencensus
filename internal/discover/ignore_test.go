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
		"more findings than entries at a place": {
			tree{".env": "# " + githubPAT() + "\n# " + githubPAT() + "\n"}, entry("github-pat-classic", ".env", "(comment)", "revoked"),
			nil, []string{".env:1 (comment) github-pat-classic", ".env:2 (comment) github-pat-classic"},
		},
		"a slash at the start of the path": {
			tree{".env.test": accepted}, entry("generic-secret", "/.env.test", "JWT_SECRET", "test value"),
			[]string{".env.test:1 JWT_SECRET generic-secret: test value"}, nil,
		},
		"a reason of several lines": {
			tree{".env.test": accepted}, "- rule: generic-secret\n  path: .env.test\n  key: JWT_SECRET\n  reason: >\n    a test\n    value\n",
			[]string{".env.test:1 JWT_SECRET generic-secret: a test value"}, nil,
		},
		"a number as the reason": {
			tree{".env.test": accepted}, entry("generic-secret", ".env.test", "JWT_SECRET", "4711"),
			[]string{".env.test:1 JWT_SECRET generic-secret: 4711"}, nil,
		},
		"Windows line ends and a byte order mark": {
			tree{".env.test": accepted}, "\ufeff" + strings.ReplaceAll(exact, "\n", "\r\n"),
			[]string{".env.test:1 JWT_SECRET generic-secret: test value"}, nil,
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
		"no YAML":                      {valid + "- [", 5, finding.SkipBadIgnore},
		"a tab":                        {valid + "- rule: x\n\tpath: .env\n", 5, finding.SkipBadIgnore}, // the parser names the line before
		"a colon in a text":            {valid + "- rule: x\n  path: .env\n  reason: test: value\n", 7, finding.SkipBadIgnore},
		"no list":                      {"rule: generic-secret\n", 1, finding.SkipBadIgnore},
		"a text":                       {valid + "- .env\n", 5, finding.SkipBadIgnore},
		"no rule":                      {valid + "- path: .env\n  reason: x\n", 5, finding.SkipBadIgnore},
		"no path":                      {valid + "- rule: x\n  reason: x\n", 5, finding.SkipBadIgnore},
		"no reason":                    {valid + "- rule: x\n  path: .env\n", 5, finding.SkipBadIgnore},
		"a blank reason":               {valid + "- rule: x\n  path: .env\n  reason: ' '\n", 7, finding.SkipBadIgnore},
		"an empty key":                 {valid + "- rule: x\n  path: .env\n  key:\n  reason: x\n", 7, finding.SkipBadIgnore},
		"an unknown field":             {valid + "- rule: x\n  path: .env\n  kye: x\n  reason: x\n", 7, finding.SkipBadIgnore},
		"a field twice":                {valid + "- rule: x\n  path: .env\n  path: .envrc\n  reason: x\n", 7, finding.SkipBadIgnore},
		"a list of paths":              {valid + "- rule: x\n  path: [.env]\n  reason: x\n", 6, finding.SkipBadIgnore},
		"an alias":                     {"- rule: &r generic-secret\n  path: .env\n  key: DB_PASSWORD\n  reason: *r\n", 4, finding.SkipBadIgnore},
		"two documents":                {valid + "---\n" + valid, 5, finding.SkipBadIgnore},
		"a repeated field by an alias": {"- rule: generic-secret\n  path: .env\n  reason: &key nothing\n  *key : DB_PASSWORD\n", 4, finding.SkipBadIgnore},
		"a tag":                        {"- rule: !!binary generic-secret\n  path: .env\n  key: DB_PASSWORD\n  reason: x\n", 1, finding.SkipBadIgnore},
		"a tag of the list":            {"!x\n" + valid, 1, finding.SkipBadIgnore},
		"a merge key":                  {valid + "- <<: {rule: x}\n  path: .env\n  reason: x\n", 5, finding.SkipBadIgnore},
		"no value":                     {valid + "- rule: x\n  path: .env\n  reason: null\n", 7, finding.SkipBadIgnore},
		"too large":                    {valid + strings.Repeat("# filler\n", 1<<17), 0, finding.SkipBadIgnore},
		// Whoever reviews the file would see an entry as part of the comment, or no text at all.
		"a carriage return":     {"# none yet\r" + valid, 1, finding.SkipBadIgnore},
		"a line separator":      {"# none yet\u2028" + valid, 1, finding.SkipBadIgnore},
		"a next line":           {"\n# none yet\u0085" + valid, 2, finding.SkipBadIgnore},
		"a zero byte":           {valid + "# \x00\n", 5, finding.SkipBadIgnore},
		"a filler":              {valid + "# \u3164\n", 5, finding.SkipBadIgnore},
		"a hidden selector":     {valid + "# \U000e0100\n", 5, finding.SkipBadIgnore},
		"a change of direction": {valid + "# \u202e\n", 5, finding.SkipBadIgnore},
		"UTF-16":                {"\xff\xfe" + strings.Join(strings.Split(valid, ""), "\x00") + "\x00", 1, finding.SkipBadIgnore},
		"too many entries":      {strings.Repeat(valid, 1001), 4001, finding.SkipBadIgnore},
	} {
		res := scanRepo(t, tree{ignoreFile: tc.content, ".env": "DB_PASSWORD=test-secret\n"})

		assertSplit(t, name, res, nil, []string{".env:1 DB_PASSWORD generic-secret"})
		if want := (finding.Skip{Path: ignoreFile, Line: tc.line, Reason: tc.reason, Scope: finding.ScopeRepo}); len(res.Skipped) != 1 || res.Skipped[0] != want {
			t.Errorf("%s: skipped %v, want %v", name, res.Skipped, want)
		}
		if len(res.Unused) > 0 {
			t.Errorf("%s: entries of a broken file are listed as unused", name)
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
		if len(res.Unused) > 0 {
			t.Errorf("%s: entries are listed as unused", name)
		}
	}
}

func TestEntriesWithoutEffectAreListed(t *testing.T) {
	res := scanRepo(t, tree{
		ignoreFile: entry("generic-secret", ".env", "DB_PASSWORD", "x") + entry("generic-secret", ".env", "DB_PASSWORD", "again") +
			entry("x", "gone", "", "x") + entry("generic-secret", "a/.env", "DB_PASSWORD", "too few"),
		".env":   "DB_PASSWORD=test-secret\n",
		"a/.env": "DB_PASSWORD=test-secret\nDB_PASSWORD=another-secret\n",
	})

	want := []finding.Place{{Path: ignoreFile, Line: 5}, {Path: ignoreFile, Line: 9}, {Path: ignoreFile, Line: 12}}
	if !slices.Equal(res.Unused, want) {
		t.Errorf("unused %v, want %v", res.Unused, want)
	}
}

// A report hides the names that look random and cuts the long ones, so that two
// of them can look the same. An entry has the name that is in the file.
func TestAnEntryIsComparedWithTheNameInTheFileAndNotAsItIsShown(t *testing.T) {
	const one, two, shown = "AWS_123456789012_GITHUB_TOKEN", "AWS_999988887777_GITHUB_TOKEN", "'[redacted]'"
	long := strings.Repeat("a-long-name-", 50)
	mcp := func(server string) string {
		return `{"mcpServers":{"` + server + `":{"command":"x","env":{"GITHUB_TOKEN":"` + githubPAT() + `"}}}}`
	}
	for name, tc := range map[string]struct {
		files      tree
		path, key  string
		isAccepted bool
	}{
		"the name in the file":         {tree{".env": one + "=" + githubPAT() + "\n"}, ".env", one, true},
		"another one that looks alike": {tree{".env": two + "=" + githubPAT() + "\n"}, ".env", one, false},
		"as it is shown":               {tree{".env": one + "=" + githubPAT() + "\n"}, ".env", shown, false},
		"a path as it is shown":        {tree{".env.a\x02": "T=" + githubPAT() + "\n"}, "'.env.a?'", "T", false},
		"longer than what is shown":    {tree{".mcp.json": mcp(long[:200])}, ".mcp.json", "mcpServers." + long[:200] + ".env.GITHUB_TOKEN", true},
		"longer, with another start":   {tree{".mcp.json": mcp("b" + long[1:200])}, ".mcp.json", "mcpServers." + long[:200] + ".env.GITHUB_TOKEN", false},
		"too long to be told apart":    {tree{".mcp.json": mcp(long)}, ".mcp.json", "….env.GITHUB_TOKEN", false},
	} {
		tc.files[ignoreFile] = entry("github-pat-classic", tc.path, tc.key, "x")

		res := scanRepo(t, tc.files)

		ignored, open := split(res)
		if tc.isAccepted != (len(ignored) == 1) || len(ignored)+len(open) != 1 {
			t.Errorf("%s: ignored %q, open %q", name, ignored, open)
		}
	}
}

// What was accepted while it was a small risk must not hide the large one that it
// becomes with another change of the workflow.
func TestAnEntryForARiskySettingDoesNotAcceptAWorseOne(t *testing.T) {
	job := func(on, runsOn, steps string) string {
		return "on: " + on + "\njobs:\n  a:\n    runs-on: " + runsOn + "\n    env: {T: \"${{ secrets.LABEL }}\"}\n    steps:\n" + steps
	}
	const echo = "      - run: echo\n"
	const checkout = "      - uses: actions/checkout@v4\n        with: {ref: \"${{ github.event.pull_request.head.sha }}\", allow-unsafe-pr-checkout: true}\n"
	for name, tc := range map[string]struct{ accepted, worse string }{
		"it checks out the pull request": {job("pull_request_target", "ubuntu-latest", echo), job("pull_request_target", "ubuntu-latest", checkout)},
		"it runs on the user's machine":  {job("pull_request", "big", echo), job("pull_request", "self-hosted", echo)},
		"it gets the secrets":            {job("pull_request", "self-hosted", echo), job("pull_request_target", "self-hosted", echo)},
		"both":                           {job("pull_request_target", "big", echo), job("pull_request_target", "self-hosted", checkout)},
	} {
		entries := ""
		before := scanRepo(t, tree{workflowPath: tc.accepted})
		for _, f := range before.Findings {
			entries += entry(f.Rule, f.Path, f.Key, "harmless")
		}

		if ignored, open := split(scanRepo(t, tree{workflowPath: tc.accepted, ignoreFile: entries})); len(ignored) == 0 || len(open) > 0 {
			t.Errorf("%s: before, ignored %q, open %q", name, ignored, open)
		}
		for _, f := range scanRepo(t, tree{workflowPath: tc.worse, ignoreFile: entries}).Findings {
			for _, was := range before.Findings {
				if f.Ignored != "" && was.Key == f.Key && f.Base > was.Base {
					t.Errorf("%s: %s with base %d is accepted, by an entry for base %d", name, f.Rule, f.Base, was.Base)
				}
			}
		}
	}
}

// On pull_request_target, whoever opens a pull request from a fork starts a job
// with this token, so what was accepted for another trigger is not accepted there.
func TestAnEntryForWriteAllDoesNotAcceptItOnPullRequestTarget(t *testing.T) {
	const topLevel = "on: %s\npermissions: write-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n"
	const jobLevel = "on: %s\njobs:\n  a:\n    runs-on: ubuntu-latest\n    permissions: write-all\n"
	for name, tc := range map[string]struct{ workflow, key, place string }{
		"top level": {topLevel, "permissions", ":2 permissions"},
		"job level": {jobLevel, "jobs.a.permissions", ":5 jobs.a.permissions"},
	} {
		on := func(trigger, rule string) discover.Result {
			return scanRepo(t, tree{
				workflowPath: strings.Replace(tc.workflow, "%s", trigger, 1),
				ignoreFile:   entry(rule, workflowPath, tc.key, "a bot"),
			})
		}
		place := workflowPath + tc.place

		assertSplit(t, name+", push", on("push", "gha-write-all"), []string{place + " gha-write-all: a bot"}, nil)
		assertSplit(t, name+", changed", on("[push, pull_request_target]", "gha-write-all"), nil, []string{place + " gha-write-all-prt"})
		assertSplit(t, name+", accepted there", on("pull_request_target", "gha-write-all-prt"), []string{place + " gha-write-all-prt: a bot"}, nil)
	}
}

func TestAnIgnoreFileWithTheOtherExtensionIsListed(t *testing.T) {
	const misnamed = ".tokencensus-ignore.yaml"

	res := scanRepo(t, tree{misnamed: entry("generic-secret", ".env", "DB_PASSWORD", "x"), ".env": "DB_PASSWORD=test-secret\n"})

	assertSplit(t, misnamed, res, nil, []string{".env:1 DB_PASSWORD generic-secret"})
	assertSkipped(t, res, finding.Skip{Path: misnamed, Reason: finding.SkipBadIgnore})
}

// The file is searched like any other, whether it is applied or not.
func TestTheIgnoreFileDoesNotChangeWhatIsFound(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, tree{ignoreFile: "# was " + githubPAT() + "\nDB_PASSWORD=test-secret\n"})
	if err := os.Symlink(ignoreFile, filepath.Join(dir, ".env")); err != nil {
		t.Skip(err)
	}
	for _, noIgnore := range []bool{false, true} {
		o := repoOptions(dir)
		o.NoIgnore = noIgnore

		assertSplit(t, "a link to the ignore file", scan(t, o), nil, []string{".env:1 (comment) github-pat-classic", ".env:2 DB_PASSWORD generic-secret"})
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
		ignoreFile + ":1 (other text) github-pat-classic", ignoreFile + ":5 (other text) github-pat-classic",
	})
}
