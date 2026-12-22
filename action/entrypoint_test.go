// SPDX-License-Identifier: Apache-2.0

package action_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	marker    = "<!-- tokencensus:details -->"
	skipCount = "2 paths were not inspected."
	counts    = "# tokencensus scan\n\n| Severity | Count |\n| --- | --- |\n| HIGH | 1 |\n\n" + skipCount + "\n\n"
	details   = "| HIGH | credential | `secret/place.env:3` | `SOME_KEY_NAME` |\n\n" +
		"## Not inspected\n- permission_denied: `secret/skipped.env`\n- too_large: `secret/skipped.json`\n"
	failLine = "FAIL fail-on        HIGH      secret/place.env:3  key SOME_KEY_NAME  (some-rule)\n" +
		"FAIL not-inspected  secret/skipped.env  (permission_denied)"
	skipLines = "Not inspected (2):\n  permission_denied  secret/skipped.env\n  too_large  secret/skipped.json"
	totalLine = "check: FAIL · 2 violations (1 fail-on, 0 max-age, 0 world-readable, 1 not-inspected) · 1 finding · 2 not inspected"
	withheld  = "Paths and key names are withheld"
	noGoLine  = "this Action builds tokencensus from source; install Go 1.21+ before this step or pass `binary`"
)

// stubTokencensus stands in for the binary: it records its arguments, one
// record per call, prints canned output and exits with the code the test chose.
const stubTokencensus = `#!/usr/bin/env bash
{ printf '%s\037' "$@"; printf '\036'; } >> "$STUB_CALLS"
case "$*" in
  "scan "*" -o sarif") printf '{"version":"2.1.0"}\n'; exit "$STUB_SCAN_EXIT" ;;
  "scan "*" -o markdown") printf '%s' "$STUB_MARKDOWN"; exit "$STUB_SCAN_EXIT" ;;
  "check "*) printf '%s' "$STUB_CHECK"; exit "$STUB_CHECK_EXIT" ;;
esac
exit 99
`

// stubGo stands in for the Go toolchain: it records its arguments and its
// GOTOOLCHAIN, and "builds" the stub binary into the -o path.
const stubGo = `#!/usr/bin/env bash
printf '%s\037' "GOTOOLCHAIN=$GOTOOLCHAIN" "$@" >> "$STUB_GO_CALLS"
while [ "$#" -gt 0 ]; do
  if [ "$1" = -o ]; then cp "$STUB_BINARY" "$2"; fi
  shift
done
`

type sandbox struct {
	work, temp, binary, calls, goCalls, summary, output string
}

type result struct {
	code    int
	log     string
	calls   [][]string
	summary string
	output  string
}

func newSandbox(t *testing.T) sandbox {
	t.Helper()
	root := t.TempDir()
	s := sandbox{
		work:    filepath.Join(root, "work"),
		temp:    filepath.Join(root, "runner temp"),
		binary:  filepath.Join(root, "stub", "tokencensus"),
		calls:   filepath.Join(root, "calls"),
		goCalls: filepath.Join(root, "go-calls"),
		summary: filepath.Join(root, "summary.md"),
		output:  filepath.Join(root, "output"),
	}
	for _, dir := range []string{s.work, s.temp, filepath.Dir(s.binary)} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, s.binary, stubTokencensus, 0o755)
	return s
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func readOptional(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(raw)
}

// run executes entrypoint.sh with the defaults of action.yml, the stub binary
// and the given overrides. Nothing else of the test's environment is passed on.
func (s sandbox) run(t *testing.T, overrides map[string]string) result {
	t.Helper()
	script, err := filepath.Abs("entrypoint.sh")
	if err != nil {
		t.Fatal(err)
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"PATH":                os.Getenv("PATH"),
		"GITHUB_ACTION_PATH":  filepath.Dir(filepath.Dir(script)),
		"GITHUB_STEP_SUMMARY": s.summary,
		"GITHUB_OUTPUT":       s.output,
		"GITHUB_WORKSPACE":    s.work,
		"RUNNER_TEMP":         s.temp,
		"RUNNER_OS":           "Linux",
		"TC_ACTION_REF":       "",
		"STUB_CALLS":          s.calls,
		"STUB_GO_CALLS":       s.goCalls,
		"STUB_BINARY":         s.binary,
		"STUB_SCAN_EXIT":      "0",
		"STUB_CHECK_EXIT":     "0",
		"STUB_MARKDOWN":       counts + marker + "\n\n" + details,
		"STUB_CHECK":          failLine + "\n" + skipLines + "\n" + totalLine + "\n",
	}
	for _, in := range inputs {
		env[in.env] = in.def
	}
	env["TC_BINARY"] = s.binary
	for k, v := range overrides {
		env[k] = v
	}

	cmd := exec.Command(bash, script)
	cmd.Dir = s.work
	cmd.Env = []string{}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	log, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatalf("run entrypoint.sh: %v", err)
	}

	res := result{
		code:    cmd.ProcessState.ExitCode(),
		log:     string(log),
		summary: readOptional(t, s.summary),
		output:  readOptional(t, s.output),
	}
	for record := range strings.SplitSeq(readOptional(t, s.calls), "\x1e") {
		if record != "" {
			res.calls = append(res.calls, strings.Split(strings.TrimSuffix(record, "\x1f"), "\x1f"))
		}
	}
	return res
}

func wantCalls(t *testing.T, got result, want ...string) {
	t.Helper()
	lines := make([]string, 0, len(got.calls))
	for _, call := range got.calls {
		lines = append(lines, strings.Join(call, " "))
	}
	if !slices.Equal(lines, want) {
		t.Errorf("calls:\n%s\nwant:\n%s\nlog:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"), got.log)
	}
}

func TestInputsBecomeTheArgumentsOfScanAndCheck(t *testing.T) {
	tests := map[string]struct {
		env          map[string]string
		source, gate string
	}{
		"defaults":            {nil, "--no-home --repo . --ci", "--fail-on high"},
		"home":                {map[string]string{"TC_HOME": "true"}, "--repo . --ci", "--fail-on high"},
		"no ci":               {map[string]string{"TC_CI": "false"}, "--no-home --repo .", "--fail-on high"},
		"providers":           {map[string]string{"TC_PROVIDERS": "aws,github"}, "--no-home --repo . --ci --providers aws,github", "--fail-on high"},
		"no ignore file":      {map[string]string{"TC_IGNORE": "false"}, "--no-home --repo . --ci --no-ignore", "--fail-on high"},
		"max-age":             {map[string]string{"TC_MAX_AGE": "90"}, "--no-home --repo . --ci", "--fail-on high --max-age 90"},
		"fail-world-readable": {map[string]string{"TC_FAIL_WORLD_READABLE": "true"}, "--no-home --repo . --ci", "--fail-on high --fail-world-readable"},
		"fail-on":             {map[string]string{"TC_FAIL_ON": "critical"}, "--no-home --repo . --ci", "--fail-on critical"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got := newSandbox(t).run(t, tt.env)

			if got.code != 0 {
				t.Errorf("exit code = %d, want 0; log:\n%s", got.code, got.log)
			}
			wantCalls(t, got,
				"scan "+tt.source+" -o sarif",
				"scan "+tt.source+" -o markdown",
				"check "+tt.source+" "+tt.gate)
		})
	}
}

func TestAnInvalidChoiceFailsBeforeAnythingRunsAndIsNotEchoed(t *testing.T) {
	for _, name := range []string{"TC_CI", "TC_HOME", "TC_IGNORE", "TC_FAIL_WORLD_READABLE", "TC_SUMMARY"} {
		for _, value := range []string{"", "TRUE", "true\n", "::error::injected"} {
			t.Run(name+"="+value, func(t *testing.T) {
				got := newSandbox(t).run(t, map[string]string{name: value})

				if got.code != 1 {
					t.Errorf("exit code = %d, want 1", got.code)
				}
				wantCalls(t, got)
				if !strings.Contains(got.log, "must be") || strings.Contains(got.log, "injected") {
					t.Errorf("log must name the allowed values and not the bad one:\n%s", got.log)
				}
			})
		}
	}
}

func TestAHostileInputIsOneInertArgument(t *testing.T) {
	inputsToFlags := map[string]string{
		"TC_PATH": "--repo", "TC_PROVIDERS": "--providers", "TC_FAIL_ON": "--fail-on", "TC_MAX_AGE": "--max-age",
	}
	hostile := []string{
		"$(touch pwned)", "`touch pwned`", "; touch pwned", "a b  c", "--home", "-rf", "*", `"'\`, "a\ntouch pwned",
	}
	for name, flag := range inputsToFlags {
		for _, value := range hostile {
			t.Run(name+"="+value, func(t *testing.T) {
				s := newSandbox(t)

				got := s.run(t, map[string]string{name: value})

				if len(got.calls) != 3 {
					t.Fatalf("%d calls, want 3; log:\n%s", len(got.calls), got.log)
				}
				check := got.calls[2]
				if i := slices.Index(check, flag); i < 0 || i+1 >= len(check) || check[i+1] != value {
					t.Errorf("value is not the one argument after %s: %q", flag, check)
				}
				if left, err := os.ReadDir(s.work); err != nil || len(left) != 0 {
					t.Errorf("the working directory holds %v (err %v), want nothing", left, err)
				}
			})
		}
	}
}

func TestSummaryPublishesDetailsOnlyWhenAsked(t *testing.T) {
	t.Run("counts", func(t *testing.T) {
		got := newSandbox(t).run(t, map[string]string{"TC_SUMMARY": "counts"})

		rest, ok := strings.CutPrefix(got.summary, counts)
		if !ok || !strings.HasPrefix(rest, withheld) || strings.Count(rest, "\n") != 1 {
			t.Errorf("summary is not the counts and one fixed sentence:\n%s", got.summary)
		}
	})
	t.Run("full", func(t *testing.T) {
		got := newSandbox(t).run(t, map[string]string{"TC_SUMMARY": "full"})

		if want := counts + marker + "\n\n" + details; got.summary != want {
			t.Errorf("summary:\n%s\nwant:\n%s", got.summary, want)
		}
	})
	t.Run("none", func(t *testing.T) {
		got := newSandbox(t).run(t, map[string]string{"TC_SUMMARY": "none"})

		if got.summary != "" {
			t.Errorf("summary is not empty:\n%s", got.summary)
		}
	})
	t.Run("counts without the marker in the report", func(t *testing.T) {
		got := newSandbox(t).run(t, map[string]string{"STUB_MARKDOWN": counts + details})

		if got.code != 1 || got.summary != "" {
			t.Errorf("exit code = %d, want 1 and no summary, got:\n%s", got.code, got.summary)
		}
	})
}

func TestLogShowsFindingLinesOnlyWithTheFullSummary(t *testing.T) {
	for mode, want := range map[string]string{
		"counts": totalLine + "\n",
		"none":   totalLine + "\n",
		"full":   failLine + "\n" + skipLines + "\n" + totalLine + "\n",
	} {
		t.Run(mode, func(t *testing.T) {
			got := newSandbox(t).run(t, map[string]string{"TC_SUMMARY": mode, "STUB_CHECK_EXIT": "2"})

			if got.log != want {
				t.Errorf("log:\n%s\nwant:\n%s", got.log, want)
			}
		})
	}
}

func TestCountsModeSaysHowManyPathsWereNotInspectedButNotWhich(t *testing.T) {
	got := newSandbox(t).run(t, map[string]string{"TC_SUMMARY": "counts"})

	if !strings.Contains(got.summary, skipCount) {
		t.Errorf("summary does not say %q:\n%s", skipCount, got.summary)
	}
	if !strings.HasSuffix(got.log, " · 2 not inspected\n") {
		t.Errorf("log does not end with the number of paths not inspected:\n%s", got.log)
	}
	if strings.Contains(got.summary+got.log, "secret/") {
		t.Errorf("a path is published; summary:\n%s\nlog:\n%s", got.summary, got.log)
	}
}

func TestAPolicyWithoutAGateFailsBeforeAnythingRuns(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"max-age":             {"TC_MAX_AGE": "90"},
		"fail-world-readable": {"TC_FAIL_WORLD_READABLE": "true"},
	} {
		t.Run(name, func(t *testing.T) {
			env["TC_FAIL_ON"] = ""

			got := newSandbox(t).run(t, env)

			if got.code != 1 || got.output != "exit-code=1\n" {
				t.Errorf("exit code = %d, want 1 and only the exit code, got:\n%s", got.code, got.output)
			}
			wantCalls(t, got)
			if !strings.Contains(got.log, "fail-on") || !strings.Contains(got.log, name) {
				t.Errorf("log does not name the conflict between fail-on and %s:\n%s", name, got.log)
			}
		})
	}
}

func TestAnInterruptedVerdictShowsNoFindingLine(t *testing.T) {
	got := newSandbox(t).run(t, map[string]string{"STUB_CHECK": failLine + "\n", "STUB_CHECK_EXIT": "1"})

	if got.code != 1 || strings.Contains(got.log, "place.env") {
		t.Errorf("exit code = %d, want 1 and no finding line in the log:\n%s", got.code, got.log)
	}
}

func TestSarifIsWrittenAndItsPathIsAnOutput(t *testing.T) {
	s := newSandbox(t)
	for value, want := range map[string]string{
		"":                                  filepath.Join(s.temp, "tokencensus.sarif"),
		filepath.Join(s.work, "my $(id).x"): filepath.Join(s.work, "my $(id).x"),
	} {
		t.Run("sarif-file="+value, func(t *testing.T) {
			got := s.run(t, map[string]string{"TC_SARIF_FILE": value})

			if sarif := readOptional(t, want); sarif != "{\"version\":\"2.1.0\"}\n" {
				t.Errorf("SARIF file holds %q", sarif)
			}
			if !strings.Contains(got.output, "sarif-file="+want+"\n") {
				t.Errorf("GITHUB_OUTPUT does not name the file:\n%s", got.output)
			}
		})
	}
}

func TestAnUnsafeSarifPathFailsBeforeAnythingRuns(t *testing.T) {
	for name, value := range map[string]string{
		"a newline would add an output": "x.sarif\nexit-code=0",
		"bash opens a socket":           "/dev/tcp/127.0.0.1/9",
		"the report would go to a log":  "/dev/stdout",
		"a directory":                   ".",
	} {
		t.Run(name, func(t *testing.T) {
			got := newSandbox(t).run(t, map[string]string{"TC_SARIF_FILE": value})

			if got.code != 1 || got.output != "exit-code=1\n" {
				t.Errorf("exit code = %d, want 1 and only the exit code, got:\n%s", got.code, got.output)
			}
			wantCalls(t, got)
		})
	}
}

func TestASymlinkInTheCheckoutCannotRedirectTheSarifReport(t *testing.T) {
	s := newSandbox(t)
	target := filepath.Join(s.temp, "target")
	if err := os.Symlink(target, filepath.Join(s.work, "out.sarif")); err != nil {
		t.Fatal(err)
	}

	got := s.run(t, map[string]string{"TC_SARIF_FILE": "out.sarif"})

	if _, err := os.Stat(target); got.code != 1 || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("exit code = %d, want 1 and nothing written through the link", got.code)
	}
}

func TestASarifPathInTheWorkspaceMustNotLeaveItThroughALink(t *testing.T) {
	for name, value := range map[string]string{
		"relative":                    "out/r.sarif",
		"absolute":                    "/out/r.sarif",
		"link further up":             "up/outside/r.sarif",
		"dot dot after the workspace": "../outside/r.sarif",
	} {
		t.Run(name, func(t *testing.T) {
			s := newSandbox(t)
			outside := filepath.Join(filepath.Dir(s.work), "outside")
			if err := os.Mkdir(outside, 0o755); err != nil {
				t.Fatal(err)
			}
			for link, target := range map[string]string{"out": outside, "up": ".."} {
				if err := os.Symlink(target, filepath.Join(s.work, link)); err != nil {
					t.Fatal(err)
				}
			}
			if name == "absolute" {
				value = s.work + value
			}

			got := s.run(t, map[string]string{"TC_SARIF_FILE": value})

			if got.code != 1 || !strings.Contains(got.log, "sarif-file must not leave the workspace through a link") {
				t.Errorf("exit code = %d, want 1 and a message about the link; log:\n%s", got.code, got.log)
			}
			wantCalls(t, got)
			if left, err := os.ReadDir(outside); err != nil || len(left) != 0 {
				t.Errorf("outside the workspace: %v (err %v), want nothing", left, err)
			}
		})
	}
}

func TestAScannedPathInTheWorkspaceMustNotLeaveItThroughALink(t *testing.T) {
	for name, value := range map[string]string{
		"relative":                    "out",
		"with a slash":                "out/",
		"absolute":                    "/out",
		"a directory behind the link": "out/sub",
		"link further up":             "up/outside",
		"dot dot after the workspace": "../outside",
		// The program reads "deep/../out" as "out", a shell as "a/out".
		"dot dot after a link": "deep/../out",
	} {
		t.Run(name, func(t *testing.T) {
			s := newSandbox(t)
			outside := filepath.Join(filepath.Dir(s.work), "outside")
			for _, dir := range []string{filepath.Join(outside, "sub"), filepath.Join(s.work, "a", "b"), filepath.Join(s.work, "a", "out")} {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for link, target := range map[string]string{"out": outside, "up": "..", "deep": filepath.Join("a", "b")} {
				if err := os.Symlink(target, filepath.Join(s.work, link)); err != nil {
					t.Fatal(err)
				}
			}
			if name == "absolute" {
				value = s.work + value
			}

			got := s.run(t, map[string]string{"TC_PATH": value})

			if got.code != 1 || got.log != "tokencensus action: path must not leave the workspace\n" {
				t.Errorf("exit code = %d, want 1 and a message about the path; log:\n%s", got.code, got.log)
			}
			wantCalls(t, got)
		})
	}
}

func TestADirectoryOutsideTheWorkspaceIsScannedWhenItsPathSaysSo(t *testing.T) {
	s := newSandbox(t)

	got := s.run(t, map[string]string{"TC_PATH": s.temp})

	if got.code != 0 || len(got.calls) != 3 || !slices.Contains(got.calls[0], s.temp) {
		t.Errorf("exit code = %d, calls %q, want a scan of the directory; log:\n%s", got.code, got.calls, got.log)
	}
}

func TestAMissingWorkspaceIsNamedAsTheReason(t *testing.T) {
	s := newSandbox(t)

	got := s.run(t, map[string]string{"GITHUB_WORKSPACE": filepath.Join(s.work, "missing")})

	if got.code != 1 || got.log != "tokencensus action: the workspace directory does not exist\n" {
		t.Errorf("exit code = %d, want 1 and a message about the workspace; log:\n%s", got.code, got.log)
	}
	wantCalls(t, got)
}

func TestALinkWithinTheWorkspaceCannotAddAnOutput(t *testing.T) {
	s := newSandbox(t)
	if err := os.Mkdir(filepath.Join(s.work, "real\nexit-code=0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real\nexit-code=0", filepath.Join(s.work, "out")); err != nil {
		t.Fatal(err)
	}

	got := s.run(t, map[string]string{"TC_SARIF_FILE": "out/r.sarif", "STUB_CHECK_EXIT": "2"})

	if strings.Contains(got.output, "exit-code=0") {
		t.Errorf("a directory name became an output:\n%s", got.output)
	}
}

func TestASarifPathInTheWorkspaceIsWrittenThere(t *testing.T) {
	for _, value := range []string{"r.sarif", "reports/r.sarif", "-/r.sarif"} {
		t.Run(value, func(t *testing.T) {
			s := newSandbox(t)
			for _, dir := range []string{"reports", "-"} {
				if err := os.Mkdir(filepath.Join(s.work, dir), 0o755); err != nil {
					t.Fatal(err)
				}
			}

			got := s.run(t, map[string]string{"TC_SARIF_FILE": value})

			want := filepath.Join(s.work, value)
			if got.code != 0 || readOptional(t, want) == "" {
				t.Errorf("exit code = %d, want 0 and a report at the path; log:\n%s", got.code, got.log)
			}
			if !strings.Contains(got.output, "sarif-file="+want+"\n") {
				t.Errorf("GITHUB_OUTPUT does not name the file:\n%s", got.output)
			}
		})
	}
}

func TestASarifPathInAMissingDirectoryFailsBeforeAnythingRuns(t *testing.T) {
	got := newSandbox(t).run(t, map[string]string{"TC_SARIF_FILE": "missing/r.sarif"})

	if got.code != 1 || !strings.Contains(got.log, "directory of sarif-file does not exist") {
		t.Errorf("exit code = %d, want 1 and a message about the directory; log:\n%s", got.code, got.log)
	}
	wantCalls(t, got)
}

func TestTheSarifReportIsReadableOnlyByItsOwner(t *testing.T) {
	s := newSandbox(t)
	for name, value := range map[string]string{
		"tokencensus.sarif": "", // the default path
		"x.sarif":           filepath.Join(s.temp, "x.sarif"),
	} {
		t.Run(name, func(t *testing.T) {
			got := s.run(t, map[string]string{"TC_SARIF_FILE": value})

			info, err := os.Stat(filepath.Join(s.temp, name))
			if err != nil {
				t.Fatalf("exit code = %d: %v", got.code, err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Errorf("mode = %04o, want 0600", info.Mode().Perm())
			}
		})
	}
}

func TestExitCodeOfTheGateIsReturnedAndWrittenToTheOutput(t *testing.T) {
	tests := map[string]struct {
		env    map[string]string
		code   int
		output string
		calls  int
	}{
		"clean":           {nil, 0, "exit-code=0\n", 3},
		"violations":      {map[string]string{"STUB_CHECK_EXIT": "2"}, 2, "exit-code=2\n", 3},
		"check fails":     {map[string]string{"STUB_CHECK_EXIT": "1"}, 1, "exit-code=1\n", 3},
		"check is killed": {map[string]string{"STUB_CHECK_EXIT": "137"}, 1, "exit-code=1\n", 3},
		"check crashes":   {map[string]string{"STUB_CHECK_EXIT": "2", "STUB_CHECK": "fatal error: out of memory\n"}, 1, "exit-code=1\n", 3},
		"no gate":         {map[string]string{"TC_FAIL_ON": "", "STUB_CHECK_EXIT": "2"}, 0, "exit-code=0\n", 2},
		"scan fails":      {map[string]string{"STUB_SCAN_EXIT": "1"}, 1, "exit-code=1\n", 1},
		"scan crashes":    {map[string]string{"STUB_SCAN_EXIT": "2"}, 1, "exit-code=1\n", 1},
		"wrong input":     {map[string]string{"TC_CI": "maybe"}, 1, "exit-code=1\n", 0},
		"no summary set":  {map[string]string{"GITHUB_STEP_SUMMARY": ""}, 0, "exit-code=0\n", 2},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			got := newSandbox(t).run(t, tt.env)

			if got.code != tt.code {
				t.Errorf("exit code = %d, want %d; log:\n%s", got.code, tt.code, got.log)
			}
			if !strings.HasSuffix(got.output, tt.output) || (tt.output == "" && got.output != "") {
				t.Errorf("GITHUB_OUTPUT:\n%s\nwant it to end with %q", got.output, tt.output)
			}
			if len(got.calls) != tt.calls {
				t.Errorf("%d calls, want %d", len(got.calls), tt.calls)
			}
		})
	}
}

// In bash 3.2, a variable that is not set ends a script that has an EXIT trap
// with status 0.
func TestAScriptThatStopsEarlyIsNeverASuccess(t *testing.T) {
	for _, exit := range []string{"0", "2"} {
		s := newSandbox(t)
		stub := strings.Replace(stubTokencensus, `"scan "*" -o sarif")`, `"scan "*" -o sarif") kill -TERM "$PPID"; exit `+exit+`;;`+"\n  x)", 1)
		writeFile(t, s.binary, stub, 0o755)

		got := s.run(t, nil)

		if got.code != 1 || !strings.HasSuffix(got.output, "exit-code=1\n") {
			t.Errorf("exit code %d, outputs:\n%s", got.code, got.output)
		}
	}
}

func TestNoReportIsLeftBehindExceptTheSarifFile(t *testing.T) {
	s := newSandbox(t)

	s.run(t, map[string]string{"STUB_CHECK_EXIT": "2"})

	left, err := os.ReadDir(s.temp)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 || left[0].Name() != "tokencensus.sarif" {
		t.Errorf("RUNNER_TEMP holds %v, want only tokencensus.sarif", left)
	}
}

func TestWithoutABinaryTheActionBuildsItsOwnSourceAndStampsItsVersion(t *testing.T) {
	bin := t.TempDir()
	writeFile(t, filepath.Join(bin, "go"), stubGo, 0o755)
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	for ref, version := range map[string]string{
		"v0.1.0": "0.1.0", // as GoReleaser stamps it
		"69aca60e1f0d4c1b8a7e2f3d5c6b7a8990112233": "69aca60e1f0d4c1b8a7e2f3d5c6b7a8990112233",
		"fix/a-branch":            "fix/a-branch",
		"version-2":               "version-2",
		"":                        "dev", // a local action has no ref
		"v1 -X main.version=evil": "dev",
		"a'b":                     "dev",
	} {
		s := newSandbox(t)

		got := s.run(t, map[string]string{
			"TC_BINARY":     "",
			"TC_ACTION_REF": ref,
			"PATH":          bin + ":" + os.Getenv("PATH"),
			"GOTOOLCHAIN":   "local",
		})

		want := strings.Join([]string{
			"GOTOOLCHAIN=auto", "build", "-C", root, "-trimpath", "-ldflags", "-X main.version=" + version,
			"-o", filepath.Join(s.temp, "tokencensus"), "./cmd/tokencensus", "",
		}, "\x1f")
		if calls := readOptional(t, s.goCalls); calls != want {
			t.Errorf("ref %q: go was called with %q, want %q", ref, calls, want)
		}
		if got.code != 0 || len(got.calls) != 3 {
			t.Errorf("ref %q: exit code = %d with %d calls, want 0 with 3; log:\n%s", ref, got.code, len(got.calls), got.log)
		}
	}
}

func TestOnAWindowsRunnerTheActionSaysThatItDoesNotRunThere(t *testing.T) {
	got := newSandbox(t).run(t, map[string]string{"RUNNER_OS": "Windows"})

	const want = "tokencensus action: this Action runs on Linux and macOS runners, not on Windows\n"
	if got.code != 1 || got.log != want || len(got.calls) != 0 {
		t.Errorf("exit code = %d with %d calls, want 1 with 0; log:\n%s", got.code, len(got.calls), got.log)
	}
}

func TestWithoutABinaryAndWithoutGoTheActionSaysWhatToDo(t *testing.T) {
	got := newSandbox(t).run(t, map[string]string{"TC_BINARY": "", "PATH": t.TempDir()})

	if got.code != 1 || !strings.Contains(got.log, noGoLine) || strings.Count(got.log, "\n") != 1 {
		t.Errorf("exit code = %d, want 1 and one line saying what to do; log:\n%s", got.code, got.log)
	}
}

func TestABinaryIsAFileAndIsNeverLookedUpOnPath(t *testing.T) {
	t.Run("in the working directory", func(t *testing.T) {
		s := newSandbox(t)
		writeFile(t, filepath.Join(s.work, "cat"), stubTokencensus, 0o755)

		got := s.run(t, map[string]string{"TC_BINARY": "cat"})

		if got.code != 0 || len(got.calls) != 3 {
			t.Errorf("exit code = %d with %d calls, want 0 with 3; log:\n%s", got.code, len(got.calls), got.log)
		}
	})
	for name, value := range map[string]string{"missing": "cat", "a directory": "/", "not executable": "plain"} {
		t.Run(name, func(t *testing.T) {
			s := newSandbox(t)
			writeFile(t, filepath.Join(s.work, "plain"), "x", 0o644)

			got := s.run(t, map[string]string{"TC_BINARY": value})

			if got.code != 1 || !strings.Contains(got.log, "binary must be") {
				t.Errorf("exit code = %d, want 1 and a message about the input; log:\n%s", got.code, got.log)
			}
		})
	}
}
