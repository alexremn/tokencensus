// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"flag"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite examples/outputs")

// TestExamples compares examples/outputs with what the commands print for the
// materialised fixture. make examples rewrites them.
func TestExamples(t *testing.T) {
	examples, err := filepath.Abs("../../examples")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// 1796083200 is the clock of testEnv.
	if out, err := exec.Command("bash", filepath.Join(examples, "materialize.sh"), dir, "1796083200").CombinedOutput(); err != nil {
		t.Fatalf("materialize.sh: %v\n%s", err, out)
	}
	values := generatedValues(t, filepath.Join(examples, "fixture"), dir)
	t.Chdir(dir)
	const export = "keyspan-export.json"

	outputs := map[string][]byte{}
	sources := []string{"--home", "home", "--repo", "repo", "--ci"}
	for name, tc := range map[string]struct {
		args string
		code int
	}{
		"scan.txt":    {"scan --keyspan-export " + export, 0},
		"scan.json":   {"scan -o json", 0},
		"scan.md":     {"scan -o markdown", 0},
		"scan.sarif":  {"scan -o sarif", 0},
		"triage.txt":  {"triage --incident ai-cli --since 72h", 0},
		"triage.md":   {"triage --incident ai-cli --since 72h -o markdown", 0},
		"triage.json": {"triage --incident ai-cli --since 72h -o json", 0},
		"check.txt":   {"check", 2},
	} {
		e, stdout, stderr := testEnv(t)
		if code := run(append(strings.Fields(tc.args), sources...), e); code != tc.code || stderr.Len() != 0 {
			t.Errorf("%s: exit %d, want %d, %d bytes of stderr", name, code, tc.code, stderr.Len())
		}
		outputs[name] = stdout.Bytes()
	}
	if outputs[export], err = os.ReadFile(export); err != nil {
		t.Fatal(err)
	}

	for name, got := range outputs {
		for value := range values {
			if leaks(string(got), value) {
				t.Fatalf("%s holds a part of a generated value", name) // and must not be written
			}
		}
		path := filepath.Join(examples, "outputs", name)
		if *update {
			if err := os.WriteFile(path, got, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if want, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s is not what the command prints (%v); run make examples", name, err)
		}
	}
}

// leaks reports whether text holds eight bytes in a row of value. The safe
// prefix is no secret, and a window that starts in it is not looked for.
func leaks(text, value string) bool {
	for _, prefix := range []string{"sk-ant-api03-", "sk-ant-oat01-", "sk-ant-ort01-", "github_pat_", "sk-proj-", "sk_live_", "AKIA"} {
		value = strings.TrimPrefix(value, prefix)
	}
	for i := 0; i+8 <= len(value); i++ {
		if strings.Contains(text, value[i:i+8]) {
			return true
		}
	}
	return false
}

var placeholder = regexp.MustCompile(`__TC_DUMMY_[A-Z_]+?__`)

// generatedValues returns what materialize.sh put in the place of each
// placeholder of a template.
func generatedValues(t *testing.T, templates, dir string) map[string]bool {
	t.Helper()
	values := map[string]bool{}
	err := filepath.WalkDir(templates, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel, err := filepath.Rel(templates, path)
		if err != nil {
			return err
		}
		template, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		filled, err := os.ReadFile(filepath.Join(dir, rel))
		if err != nil {
			return err // also when manifest.tsv does not list the template
		}
		was, is := strings.Split(string(template), "\n"), strings.Split(string(filled), "\n")
		for i, line := range was {
			at := placeholder.FindStringIndex(line)
			if at == nil {
				continue
			}
			value := strings.TrimSuffix(strings.TrimPrefix(is[i], line[:at[0]]), line[at[1]:])
			if len(value) < 16 || placeholder.MatchString(value) {
				t.Errorf("%s:%d: the placeholder is not filled in", rel, i+1)
			}
			values[value] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 11 {
		t.Errorf("%d distinct values, want 11", len(values))
	}
	return values
}
