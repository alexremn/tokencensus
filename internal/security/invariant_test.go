// SPDX-License-Identifier: Apache-2.0

package security_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexremn/tokencensus/internal/classify"
	"github.com/alexremn/tokencensus/internal/discover"
	"github.com/alexremn/tokencensus/internal/finding"
	"github.com/alexremn/tokencensus/internal/render"
	"github.com/alexremn/tokencensus/internal/score"
)

const command = "github.com/alexremn/tokencensus/cmd/tokencensus"

var binary string // the built command

func TestMain(m *testing.M) { os.Exit(buildAndTest(m)) }

func buildAndTest(m *testing.M) int {
	dir, err := os.MkdirTemp("", "tokencensus")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = os.RemoveAll(dir) }()
	binary = filepath.Join(dir, "tokencensus")
	if out, err := exec.Command("go", "build", "-o", binary, command).CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "go build: %v\n%s", err, out)
		return 1
	}
	return m.Run()
}

// result is what one run of the binary gave to the outside.
type result struct {
	code                   int
	stdout, stderr, export string
}

// execute runs a prepared command of the binary.
func execute(t *testing.T, cmd *exec.Cmd) result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatalf("the binary does not start: %v", err)
	}
	return result{code: cmd.ProcessState.ExitCode(), stdout: stdout.String(), stderr: stderr.String()}
}

// leaks finds parts of canaries in a text.
type leaks map[string]string // every window of every secret, and the canary's name

func (f *fixture) leaks() leaks {
	windows := leaks{}
	for _, c := range f.canaries {
		for i := 0; i+window <= len(c.secret); i++ {
			windows[c.secret[i:i+window]] = c.name
		}
	}
	return windows
}

// in returns the names of the canaries of which text holds a part.
func (l leaks) in(text string) []string {
	names := map[string]bool{}
	for i := 0; i+window <= len(text); i++ {
		if name, ok := l[text[i:i+window]]; ok {
			names[name] = true
		}
	}
	return slices.Sorted(maps.Keys(names))
}

var (
	workflowCommand = regexp.MustCompile(`(?m)^\s*::`)
	controlByte     = regexp.MustCompile(`[\x00-\x09\x0b-\x1f\x7f]`)
)

// assertInert fails when an output holds a part of a canary, or text that a
// terminal or the GitHub Actions runner obeys. Its messages never quote the output.
func (f *fixture) assertInert(t *testing.T, what string, l leaks, r result) {
	t.Helper()
	for channel, text := range map[string]string{"stdout": r.stdout, "stderr": r.stderr, "the export": r.export} {
		if names := l.in(text); len(names) > 0 {
			t.Errorf("%s: %s LEAKS a part of: %s", what, channel, strings.Join(names, ", "))
		}
		if workflowCommand.MatchString(text) || strings.Contains(text, "##[") {
			t.Errorf("%s: %s holds a workflow command", what, channel)
		}
		if controlByte.MatchString(text) {
			t.Errorf("%s: %s holds a control character", what, channel)
		}
		if strings.Contains(text, f.dir) {
			t.Errorf("%s: %s holds the path of the home directory", what, channel)
		}
	}
}

// sources are the arguments that scan the whole fixture.
var sources = []string{"--home", "home", "--repo", "repo", "--ci"}

func TestNoOutputOfTheBinaryHoldsAPartOfASecret(t *testing.T) {
	withFixtures(t, testNoOutputOfTheBinaryHoldsAPartOfASecret)
}

func testNoOutputOfTheBinaryHoldsAPartOfASecret(t *testing.T, f *fixture) {
	l := f.leaks()
	before := snapshot(t, f.dir)
	temp, exports := t.TempDir(), t.TempDir()
	total := len(f.want)
	runs := 0
	run := func(args ...string) result {
		runs++
		export := filepath.Join(exports, fmt.Sprintf("%d.json", runs))
		if args[0] == "scan" {
			args = append(args, "--keyspan-export", export)
		}
		cmd := exec.Command(binary, args...)
		cmd.Dir = f.dir
		cmd.Env = []string{"HOME=" + filepath.Join(f.dir, "home"), "TMPDIR=" + temp}
		r := execute(t, cmd)
		if raw, err := os.ReadFile(export); err == nil {
			r.export = string(raw)
		} else if args[0] == "scan" {
			t.Errorf("scan writes no export: %v", err)
		}
		return r
	}
	// succeeds checks one run that must report something.
	succeeds := func(code int, args ...string) result {
		t.Helper()
		what := strings.Join(args, " ")
		r := run(args...)
		f.assertInert(t, what, l, r)
		if r.code != code || r.stderr != "" || r.stdout == "" {
			t.Errorf("%s: exit %d, want %d, %d bytes of stdout, %d of stderr", what, r.code, code, len(r.stdout), len(r.stderr))
		}
		return r
	}

	// Every place of the fixture is in every format of scan, with its prefix.
	places := map[string]func(result) int{
		"human": func(r result) int { return strings.Count(r.stdout, "          why: ") },
		"json":  func(r result) int { return len(decode[scanJSON](t, r.stdout).Findings) },
		"markdown": func(r result) int {
			return strings.Count(r.stdout, "d | 0") + strings.Count(r.stdout, "| - | - | the token is in")
		},
		"sarif": func(r result) int { return len(decode[sarif](t, r.stdout).Runs[0].Results) },
	}
	credentials := 0
	for _, w := range f.want {
		if w.secret != "" {
			credentials++
		}
	}
	for format, count := range places {
		r := succeeds(0, append([]string{"scan", "-o", format}, sources...)...)
		if n := count(r); n != total {
			t.Errorf("scan -o %s shows %d findings, want %d", format, n, total)
		}
		if n := len(decode[[]any](t, r.export)); n != credentials {
			t.Errorf("the export holds %d credentials, want %d", n, credentials)
		}
		for _, s := range shapes {
			if !strings.Contains(r.stdout, s.prefix) {
				t.Errorf("scan -o %s does not show the prefix of %s", format, s.rule)
			}
		}
	}

	// The binary reports exactly the places that the in-process test proves to
	// hold the canaries.
	report := decode[scanJSON](t, succeeds(0, append([]string{"scan", "-o", "json"}, sources...)...).stdout)
	var got, want []string
	for _, item := range report.Findings {
		got = append(got, item.Path+" | "+item.Key+" | "+item.Rule)
		if item.Rule == "jwt" && !slices.Equal(item.Scopes, []string{"repo:read"}) {
			t.Errorf("%s: the scopes are not the one harmless scope", item.Path)
		}
	}
	for _, w := range f.want {
		want = append(want, w.path+" | "+w.key+" | "+w.rule)
	}
	assertSame(t, "findings of the binary", got, want)
	var skips []string
	for _, skip := range report.Skipped {
		skips = append(skips, skip.Path+" "+skip.Reason)
	}
	assertSame(t, "paths not inspected", skips, f.skips)

	// Without --home, the home directory of the user is scanned.
	if r := succeeds(0, "scan"); !strings.Contains(r.stdout, "~/.aws/credentials") {
		t.Error("scan without arguments does not read the home directory")
	}
	succeeds(0, "scan", "--no-home", "--repo", filepath.Join("repo", "sub"), "--providers", "stripe,github")

	for _, preset := range score.Presets() {
		for _, format := range []string{"human", "markdown", "json"} {
			for _, since := range []string{"", "--since=72h"} {
				args := append([]string{"triage", "--incident", preset, "-o", format}, sources...)
				if since != "" {
					args = append(args, since)
				}
				r := succeeds(0, args...)
				if format != "json" {
					continue
				}
				n := 0
				for _, step := range decode[triageJSON](t, r.stdout).Steps {
					n += len(step.Findings)
				}
				if preset == "all" && n != total || n == 0 {
					t.Errorf("triage --incident %s shows %d of %d findings", preset, n, total)
				}
			}
		}
	}

	last := fmt.Sprintf(" · %d findings · 1 ignore entry without effect · %d not inspected\n", total, len(f.skips))
	for _, policy := range []string{
		"", "--fail-on=critical", "--fail-on=medium", "--max-age=90", "--fail-world-readable",
		"--fail-on=medium --max-age=90 --fail-world-readable",
	} {
		r := succeeds(2, slices.Concat([]string{"check"}, sources, strings.Fields(policy))...)
		if !strings.HasSuffix(r.stdout, last) {
			t.Errorf("check %s does not count every finding", policy)
		}
		if !strings.Contains(r.stdout, "\nFAIL not-inspected  repo/"+redactedPAT+"/.mcp.json  (parse_error)\n") {
			t.Errorf("check %s does not fail on the file that it could not parse", policy)
		}
		if strings.Contains(policy, "max-age") && strings.Contains(r.stdout, " 0 max-age") ||
			strings.Contains(policy, "readable") && strings.Contains(r.stdout, " 0 world-readable") {
			t.Errorf("check %s: the policy finds nothing", policy)
		}
	}
	succeeds(0, "version")
	succeeds(0, "--help")

	after := snapshot(t, f.dir)
	if !maps.Equal(before, after) {
		t.Error("a command changed, added or removed a file in a scanned directory")
	}
	if entries, err := os.ReadDir(temp); err != nil || len(entries) > 0 {
		t.Errorf("%d temporary files are left, %v", len(entries), err)
	}
}

// What a report shows of a finding can be copied into an entry of the ignore file,
// unless a part of it is hidden. The reason is the only text of that file that a report shows.
func TestEveryFindingOfARepositoryCanBeIgnoredAndNoReasonLeaks(t *testing.T) {
	const ignores = "repo/.tokencensus-ignore.yml"
	f := newFixture(t, 1)
	f.want = slices.DeleteFunc(f.want, func(w expected) bool { return w.path == ignores })
	var entries []map[string]string
	accepted, hidden := 0, 0
	for _, w := range slices.Clone(f.want) {
		path, ok := strings.CutPrefix(w.path, "repo/")
		if !ok {
			continue
		}
		// A name that is not shown can be that of another finding too.
		if strings.Contains(path+w.key, "[redacted]") {
			hidden++
		} else {
			accepted++
		}
		entry := map[string]string{
			"rule": w.rule, "path": path,
			"reason": "old " + f.stray(ignores, "github-pat-classic") + ", " + f.shapeless("reason", 30) + " ##[add-mask]x\n::error::y",
		}
		if w.key != "" {
			entry["key"] = w.key
		}
		entries = append(entries, entry)
	}
	text, err := json.Marshal(entries) // is YAML too
	if err != nil {
		t.Fatal(err)
	}
	f.files[ignores] = string(text)
	f.write(t)
	f.commit(t)
	l := f.leaks()

	for _, args := range []string{"scan -o json", "scan -o human", "scan -o markdown", "scan -o sarif", "triage", "check", "check --no-ignore"} {
		cmd := exec.Command(binary, append(strings.Fields(args), sources...)...)
		cmd.Dir = f.dir
		r := execute(t, cmd)

		f.assertInert(t, args, l, r)
		if r.stderr != "" || r.stdout == "" {
			t.Errorf("%s: exit %d, %d bytes of stdout, %d of stderr", args, r.code, len(r.stdout), len(r.stderr))
		}
		if args != "scan -o json" || t.Failed() {
			continue
		}
		doc := decode[struct {
			Findings, Ignored []struct{ Rule string }
			Unused            []struct{ Line int } `json:"unused_ignores"`
		}](t, r.stdout)
		if len(doc.Ignored) != accepted || len(doc.Findings) != len(f.want)-accepted || len(doc.Unused) != hidden {
			t.Errorf("%d ignored, %d left, %d entries without effect; want %d, %d and %d",
				len(doc.Ignored), len(doc.Findings), len(doc.Unused), accepted, len(f.want)-accepted, hidden)
		}
	}
}

// The value has no shape that redaction would know, so nothing of the command
// line may be repeated.
func TestNoErrorMessageHoldsAPartOfASecret(t *testing.T) {
	f := newFixture(t, 1)
	f.write(t)
	value := f.shapeless("value on the command line", 24)
	l := f.leaks()
	cases := map[string][]string{
		"command":              {value},
		"flag":                 {"scan", "--" + value},
		"flag with a value":    {"scan", "--" + value + "=" + value},
		"flag, bad syntax":     {"scan", "--=" + value},
		"shorthand":            {"scan", "-t" + value},
		"help topic":           {"help", value},
		"hidden completion":    {"__complete", "scan", value},
		"argument of version":  {"version", value},
		"--incident":           {"triage", "--incident", value},
		"--since":              {"triage", "--since", value},
		"--since, in days":     {"triage", "--since", value + "d"},
		"--fail-on":            {"check", "--fail-on", value},
		"--max-age":            {"check", "--max-age", value},
		"--world-readable":     {"check", "--fail-world-readable=" + value},
		"--output":             {"scan", "--output", value},
		"--output of triage":   {"triage", "-o", value},
		"export, missing dir":  {"scan", "--keyspan-export", filepath.Join(value, "x.json")},
		"export, name of link": {"scan", "--no-home", "--repo", "repo", "--keyspan-export", filepath.Join("repo", "out", value)},
	}
	for _, command := range []string{"scan", "triage", "check"} {
		cases[command+" argument"] = []string{command, value}
		cases[command+" --ci"] = []string{command, "--ci=" + value}
		cases[command+" --home"] = []string{command, "--home", value}
		cases[command+" --repo"] = []string{command, "--repo", value}
		cases[command+" --repo, in a dir"] = []string{command, "--repo", filepath.Join("repo", value, "x")}
		cases[command+" --providers"] = []string{command, "--providers", "github," + value}
		cases[command+" --providers, bad list"] = []string{command, "--providers", `"` + value}
	}
	for name, args := range cases {
		cmd := exec.Command(binary, args...)
		cmd.Dir = f.dir
		cmd.Env = []string{"HOME=" + filepath.Join(f.dir, "home")}

		r := execute(t, cmd)

		f.assertInert(t, name, l, r)
		if r.code != 1 || r.stdout != "" || !strings.HasPrefix(r.stderr, "tokencensus: ") || strings.Count(r.stderr, "\n") != 1 {
			t.Errorf("%s: exit %d, %d bytes of stdout, %d lines of stderr", name, r.code, len(r.stdout), strings.Count(r.stderr, "\n"))
		}
	}
}

// A checkout can hold a link with the name that the user, or a CI job, exports to.
func TestTheExportDoesNotFollowALinkOfARepository(t *testing.T) {
	f := newFixture(t, 1)
	f.write(t)
	before := snapshot(t, f.dir)
	for _, export := range []string{"repo/linked/.env", "repo/out/credentials", "repo/out/new.json"} {
		cmd := exec.Command(binary, append([]string{"scan", "--keyspan-export", filepath.FromSlash(export)}, sources...)...)
		cmd.Dir = f.dir

		r := execute(t, cmd)

		f.assertInert(t, export, f.leaks(), r)
		if r.code != 1 || r.stdout != "" || strings.Count(r.stderr, "\n") != 1 {
			t.Errorf("%s: exit %d, %d bytes of stdout", export, r.code, len(r.stdout))
		}
	}
	after := snapshot(t, f.dir)
	if !maps.Equal(before, after) {
		t.Error("an export changed, added or removed a file")
	}
}

// TestNoPackageHandsOutAPartOfASecret names the package that leaks. Its fixed
// salt also proves, by fingerprint, that the scanner saw each canary.
func TestNoPackageHandsOutAPartOfASecret(t *testing.T) {
	withFixtures(t, testNoPackageHandsOutAPartOfASecret)
}

func testNoPackageHandsOutAPartOfASecret(t *testing.T, f *fixture) {
	l := f.leaks()
	salt := []byte(f.body(alnum, 32))
	now := time.Now().UTC().Truncate(time.Second)

	res := f.scan(salt)

	if names := l.in(fmt.Sprintf("%+v", res)); len(names) > 0 {
		t.Fatalf("discover LEAKS a part of: %s", strings.Join(names, ", "))
	}
	scored := score.Apply(res.Findings, now)
	if names := l.in(fmt.Sprintf("%+v", scored)); len(names) > 0 {
		t.Fatalf("score LEAKS a part of: %s", strings.Join(names, ", "))
	}

	fingerprint := func(secret string) string {
		if secret == "" {
			return ""
		}
		mac := hmac.New(sha256.New, salt)
		mac.Write([]byte(secret))
		return hex.EncodeToString(mac.Sum(nil)[:8])
	}
	places := map[string]int{} // of each secret
	for _, w := range f.want {
		places[w.secret]++
	}
	var got, want []string
	rules := map[string]bool{}
	for _, w := range f.want {
		rules[w.rule] = true
		reuse := places[w.secret]
		if w.secret == "" {
			reuse = 0
		}
		want = append(want, fmt.Sprintf("%s | %s | %s | %s | %d", w.path, w.key, w.rule, fingerprint(w.secret), reuse))
	}
	for _, item := range scored {
		got = append(got, fmt.Sprintf("%s | %s | %s | %s | %d", item.Path, item.Key, item.Rule, item.Fingerprint, item.Reuse))
	}
	assertSame(t, "findings with their fingerprints and reuse", got, want)
	for _, s := range shapes {
		if !rules[s.rule] {
			t.Errorf("the fixture has no %s", s.rule)
		}
	}
	for _, rule := range otherRules {
		if !rules[rule] {
			t.Errorf("the fixture has no %s", rule)
		}
	}

	for name, text := range renderAll(t, reportOf(res, now)) {
		if text == "" {
			t.Errorf("render.%s writes nothing", name)
		}
		if names := l.in(text); len(names) > 0 {
			t.Errorf("render.%s LEAKS a part of: %s", name, strings.Join(names, ", "))
		}
		for form, hidden := range map[string]string{
			"salt, plain": string(salt), "salt, hex": hex.EncodeToString(salt), "salt, base64": base64.StdEncoding.EncodeToString(salt),
			"fingerprint of a token outside": fingerprint(f.unread[0]), "fingerprint of a password outside": fingerprint(f.unread[1]),
		} {
			if strings.Contains(text, hidden) {
				t.Errorf("render.%s shows the %s", name, form)
			}
		}
	}
}

// scan scans the fixture in this process.
func (f *fixture) scan(salt []byte) discover.Result {
	return discover.Scan(discover.Options{
		Home:  filepath.Join(f.dir, "home"),
		Repos: []discover.Repo{{Dir: filepath.Join(f.dir, "repo"), Label: "repo"}},
		CI:    true, Inspector: classify.NewInspector(salt),
	})
}

// reportOf returns the report that the command makes of a result.
func reportOf(res discover.Result, now time.Time) finding.Report {
	open, ignored := score.SplitIgnored(score.Apply(res.Findings, now))
	return finding.Report{
		Version: "test", Generated: now, Roots: res.Roots,
		Findings: open, Ignored: ignored, Skipped: res.Skipped, Unused: res.Unused,
	}
}

// renderAll returns a scored report in every format, by the name of the renderer.
func renderAll(t *testing.T, report finding.Report) map[string]string {
	t.Helper()
	triage, _ := score.Triage(report, "all", 72*time.Hour)
	verdict := score.Evaluate(report, finding.Policy{FailOn: finding.Medium, MaxAgeDays: 90, FailWorldReadable: true})
	texts := map[string]string{}
	for name, write := range map[string]func(*bytes.Buffer) error{
		"Human":          func(b *bytes.Buffer) error { return render.Human(b, report, true) },
		"JSON":           func(b *bytes.Buffer) error { return render.JSON(b, report) },
		"Markdown":       func(b *bytes.Buffer) error { return render.Markdown(b, report) },
		"SARIF":          func(b *bytes.Buffer) error { return render.SARIF(b, report) },
		"Keyspan":        func(b *bytes.Buffer) error { return render.Keyspan(b, report) },
		"TriageHuman":    func(b *bytes.Buffer) error { return render.TriageHuman(b, triage, true) },
		"TriageMarkdown": func(b *bytes.Buffer) error { return render.TriageMarkdown(b, triage) },
		"TriageJSON":     func(b *bytes.Buffer) error { return render.TriageJSON(b, triage) },
		"Check":          func(b *bytes.Buffer) error { return render.Check(b, verdict, true) },
	} {
		var b bytes.Buffer
		if err := write(&b); err != nil {
			t.Errorf("render.%s: %v", name, err)
		}
		texts[name] = b.String()
	}
	return texts
}

func TestTheBinaryCannotReachTheNetworkOrStartPrograms(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", command).Output()
	if err != nil {
		t.Fatal(err)
	}
	packages := strings.Fields(string(out))
	if !slices.Contains(packages, "github.com/spf13/cobra") {
		t.Fatal("the dependency list is not complete")
	}
	for _, banned := range []string{"net/http", "os/exec", "log"} {
		if slices.Contains(packages, banned) {
			t.Errorf("the binary contains %s", banned)
		}
	}
}

// The parts of the JSON formats that the tests read.
type (
	scanJSON struct {
		Findings []struct {
			Path, Key, Rule string
			Scopes          []string
		}
		Skipped []struct{ Path, Reason string }
	}
	triageJSON struct{ Steps []struct{ Findings []any } }
	sarif      struct{ Runs []struct{ Results []any } }
)

func decode[T any](t *testing.T, text string) T {
	t.Helper()
	var doc T
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatal("the output is not the JSON document that was asked for")
	}
	return doc
}

// assertSame compares two lists, in any order. Call it only with text that was
// checked for leaks: it shows the differences.
func assertSame(t *testing.T, what string, got, want []string) {
	t.Helper()
	count := map[string]int{}
	for _, line := range want {
		count[line]++
	}
	for _, line := range got {
		count[line]--
	}
	for _, line := range slices.Sorted(maps.Keys(count)) {
		if n := count[line]; n > 0 {
			t.Errorf("%s: %d missing: %s", what, n, line)
		} else if n < 0 {
			t.Errorf("%s: %d too many: %s", what, -n, line)
		}
	}
}

// snapshot describes every file and directory below dir.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		content := ""
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			content = fmt.Sprintf("%x", sha256.Sum256(raw))
		}
		tree[path] = fmt.Sprint(info.Mode(), info.Size(), info.ModTime().UnixNano(), content)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}
