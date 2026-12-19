// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

// testEnv returns an env that captures output and has a fixed clock and salt.
func testEnv(t *testing.T) (e env, stdout, stderr *bytes.Buffer) {
	t.Helper()
	stdout, stderr = &bytes.Buffer{}, &bytes.Buffer{}
	home := t.TempDir()
	return env{
		stdout:  stdout,
		stderr:  stderr,
		now:     func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) },
		newSalt: func() []byte { return bytes.Repeat([]byte{7}, 32) },
		homeDir: func() (string, error) { return home, nil },
	}, stdout, stderr
}

// canary returns a generated GitHub token and its secret part.
func canary() (token, body string) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	r := rand.New(rand.NewPCG(1, 2))
	b := make([]byte, 36)
	for i := range b {
		b[i] = alphabet[r.IntN(len(alphabet))]
	}
	return "ghp_" + string(b), string(b)
}

func isOneErrorLine(stderr string) bool {
	return strings.HasPrefix(stderr, "tokencensus: ") && strings.Count(stderr, "\n") == 1 && strings.HasSuffix(stderr, "\n")
}

func TestVersionPrintsTheVersion(t *testing.T) {
	e, stdout, stderr := testEnv(t)

	code := run([]string{"version"}, e)

	if code != 0 || stdout.String() != "tokencensus dev\n" || stderr.Len() != 0 {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

func TestABuildWithoutAStampReportsTheVersionOfItsModule(t *testing.T) {
	for name, tc := range map[string]struct{ stamped, module, want string }{
		"release build":            {"0.1.0", "v0.2.0", "0.1.0"},
		"go install of a release":  {"dev", "v0.1.0", "v0.1.0"},
		"go build in a checkout":   {"dev", "(devel)", "dev"},
		"build without build info": {"dev", "", "dev"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := versionOf(tc.stamped, tc.module); got != tc.want {
				t.Errorf("versionOf(%q, %q) = %q, want %q", tc.stamped, tc.module, got, tc.want)
			}
		})
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestVersionFailsWhenStdoutCannotBeWritten(t *testing.T) {
	e, _, stderr := testEnv(t)
	e.stdout = failingWriter{}

	code := run([]string{"version"}, e)

	if code != 1 || !isOneErrorLine(stderr.String()) {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}

func TestUsageErrorsExitOneWithOneLine(t *testing.T) {
	for name, args := range map[string][]string{
		"unknown command":              {"nonsense"},
		"misspelt command":             {"versio"},
		"unknown flag":                 {"--nonsense"},
		"unknown flag of a command":    {"version", "--nonsense"},
		"unknown shorthand":            {"version", "-x"},
		"positional argument":          {"version", "extra"},
		"disabled completion command":  {"completion", "bash"},
		"unknown help topic":           {"help", "nonsense"},
		"cobra's hidden completion":    {"__complete", "version", ""},
		"same, without descriptions":   {"__completeNoDesc", "version", ""},
		"same, behind an unknown flag": {"--nonsense=1", "__complete", "version", ""},
	} {
		e, stdout, stderr := testEnv(t)

		code := run(args, e)

		if code != 1 || !isOneErrorLine(stderr.String()) || stdout.Len() != 0 {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, stdout, stderr)
		}
	}
}

func TestHelpSucceedsAndListsNoCompletionCommand(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"help"}, {"help", "version"}, {"version", "--help"}, {}} {
		e, stdout, stderr := testEnv(t)

		code := run(args, e)

		if code != 0 || stdout.Len() == 0 || stderr.Len() != 0 {
			t.Errorf("%v: exit %d, %d bytes of stdout, stderr %q", args, code, stdout.Len(), stderr)
		}
		if strings.Contains(stdout.String(), "completion") {
			t.Errorf("%v: the help mentions a completion command", args)
		}
	}
}

// The value has no shape that redaction would know: it must not be repeated at all.
func TestNothingFromTheCommandLineIsRepeatedInAnError(t *testing.T) {
	token, body := canary()
	value := body[:20]
	const (
		unknownCommand = "unknown command; see tokencensus --help"
		unknownFlag    = "unknown flag; see --help"
		noArguments    = "this command takes no arguments"
	)
	cases := map[string]struct {
		args []string
		want string // start of the message
	}{
		"command":                    {[]string{value}, unknownCommand},
		"command, known shape":       {[]string{token}, unknownCommand},
		"flag":                       {[]string{"--" + value}, unknownFlag},
		"flag with a value":          {[]string{"--" + value + "=1"}, unknownFlag},
		"flag, bad syntax":           {[]string{"version", "--=" + value}, unknownFlag},
		"glued to a shorthand":       {[]string{"version", "-t" + value}, unknownFlag},
		"help topic":                 {[]string{"help", value}, unknownCommand},
		"hidden completion":          {[]string{"__complete", value, ""}, unknownCommand},
		"hidden completion flag":     {[]string{"__completeNoDesc", "version", "--" + value, ""}, unknownCommand},
		"argument of version":        {[]string{"version", value}, noArguments},
		"missing value":              {[]string{"scan", "--home"}, "--home needs a value"},
		"missing value, shorthand":   {[]string{"scan", "-o"}, "--output needs a value"},
		"-o":                         {[]string{"scan", "-o", value}, "--output must be one of: "},
		"-o of triage":               {[]string{"triage", "-o" + value}, "--output must be one of: "},
		"--incident":                 {[]string{"triage", "--incident", value}, "--incident must be one of: "},
		"--since":                    {[]string{"triage", "--since", value}, "--since must be a positive duration"},
		"--fail-on":                  {[]string{"check", "--fail-on", value}, "--fail-on must be one of: "},
		"--max-age":                  {[]string{"check", "--max-age", value}, "invalid value for --max-age"},
		"--ci":                       {[]string{"check", "--ci=" + value}, "invalid value for --ci"},
		"--keyspan-export, no dir":   {[]string{"scan", "--keyspan-export", filepath.Join(value, "x.json")}, "--keyspan-export: cannot write the file: "},
		"--keyspan-export, too long": {[]string{"scan", "--keyspan-export", strings.Repeat(value, 20)}, "--keyspan-export: cannot write the file: "},
	}
	for _, command := range []string{"scan", "triage", "check"} {
		cases["argument of "+command] = struct {
			args []string
			want string
		}{[]string{command, value}, noArguments}
		for flag, want := range map[string]string{
			"--home": "--home must be an existing directory", "--repo": "--repo must be an existing directory",
			"--providers": "--providers must be one of: ",
		} {
			cases[command+" "+flag] = struct {
				args []string
				want string
			}{[]string{command, flag, value}, want}
		}
		cases[command+" --providers, bad list"] = struct {
			args []string
			want string
		}{[]string{command, "--providers", `"` + value}, "invalid value for --providers"}
	}
	t.Chdir(t.TempDir())
	for name, tc := range cases {
		e, stdout, stderr := testEnv(t)
		processStderr := captureProcessStderr(t)

		code := run(tc.args, e)

		out := stdout.String() + stderr.String() + processStderr()
		for i := 0; i+8 <= len(body); i++ {
			if strings.Contains(out, body[i:i+8]) {
				t.Fatalf("%s: a part of the value is printed", name)
			}
		}
		if code != 1 || stdout.Len() != 0 || !isOneErrorLine(stderr.String()) || !strings.HasPrefix(stderr.String(), "tokencensus: "+tc.want) {
			t.Errorf("%s: exit %d, %d bytes of stdout, stderr %q, want %q", name, code, stdout.Len(), stderr, tc.want)
		}
	}
}

// captureProcessStderr redirects os.Stderr, which cobra's completion code
// writes to directly. The returned function restores it and returns the text.
func captureProcessStderr(t *testing.T) func() string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = f
	return func() string {
		os.Stderr = old
		defer f.Close()
		text, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(text)
	}
}

func TestAPanicIsReportedWithoutItsValue(t *testing.T) {
	token, body := canary()
	e, stdout, stderr := testEnv(t)
	root := newRootCmd(e)
	root.AddCommand(&cobra.Command{Use: "boom", Run: func(*cobra.Command, []string) { panic("value " + token) }})

	code := execute(root, []string{"boom"}, e)

	want := "tokencensus: internal error; details withheld so that scanned content cannot leak\n"
	if code != 1 || stdout.Len() != 0 || strings.Contains(stderr.String(), body) {
		t.Fatalf("exit %d, %d bytes of stdout, or the panic value is printed", code, stdout.Len())
	}
	if stderr.String() != want {
		t.Errorf("stderr %q", stderr)
	}
}

func TestPolicyViolationsExitTwoSilently(t *testing.T) {
	e, _, stderr := testEnv(t)
	root := newRootCmd(e)
	root.AddCommand(&cobra.Command{Use: "gate", RunE: func(*cobra.Command, []string) error { return errViolations }})

	code := execute(root, []string{"gate"}, e)

	if code != 2 || stderr.Len() != 0 {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}
