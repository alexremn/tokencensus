// SPDX-License-Identifier: Apache-2.0

package discover_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// places returns "line key" of every finding of a scan of one file, which is
// read as a file of the home directory and of a repository.
func places(t *testing.T, path, content string) []string {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, tree{path: content})
	o := repoOptions(dir)
	o.Home = dir
	var got []string
	for _, f := range scan(t, o).Findings {
		got = append(got, fmt.Sprintf("%d %s", f.Line, f.Key))
	}
	return got
}

func TestATokenInACommentIsFoundAtItsLine(t *testing.T) {
	tok := githubPAT()
	for name, tc := range map[string]struct {
		path, content string
		want          []string
	}{
		"dotenv": {".env", strings.ReplaceAll(`# A=T
A=1 # T
  #T
B="x # y" # T
C='x
y' # T
D= # T
E=x	# T
F=a#b
no assignment # T
G="T" # T`, "T", tok), []string{"1 (comment)", "2 (comment)", "3 (comment)", "4 (comment)", "6 (comment)", "7 (comment)", "8 (comment)", "10 (comment)", "11 (comment)", "11 G"}},
		"INI": {".aws/credentials", "# " + tok + "\n; " + tok + "\n[default] # " + tok + "\nregion = x # " + tok + "\n# x",
			[]string{"1 (comment)", "2 (comment)", "3 (comment)", "4 (comment)"}},
		"npmrc": {".npmrc", "; " + tok + "\n#//host/:_authToken=" + tok + "\nregistry=https://host.example/ # " + tok,
			[]string{"1 (comment)", "2 (comment)", "3 (comment)"}},
		"netrc": {".netrc", "# machine a password " + tok + "\nmachine a login b # " + tok + "\n  password x",
			[]string{"1 (comment)", "2 (comment)"}},
		"TOML": {".codex/config.toml", "# " + tok + "\n[a] # " + tok + "\nb = \"x # " + tok + "\" # " + tok + "\nc = [1, 2] # " + tok + "\n[\"d#e\"]\nf = '" + tok + "'",
			[]string{"1 (comment)", "2 (comment)", "3 (comment)", "3 a.b", "4 (comment)", "6 d#e.f"}},
		"a malformed YAML file": {".cursor/a.yaml", "# " + tok + "\na: b # " + tok + "\n- c # " + tok + "\n}",
			[]string{"1 (comment)", "2 (comment)", "3 (comment)"}},
		"a YAML file of comments": {".cursor/a.yaml", "# " + tok + "\n\n  # " + tok, []string{"1 (comment)", "3 (comment)"}},
		"workflow":                {workflowPath, "on: push\njobs:\n  a:\n    # TOKEN: " + tok + "\n    runs-on: ubuntu-latest\n", []string{"4 (comment)"}},
		"GitLab CI":               {".gitlab-ci.yml", "a:\n  script: [x] # " + tok, []string{"2 (comment)"}},
		"kubeconfig":              {".kube/config", "users: [] # " + tok, []string{"1 (comment)"}},
		"aider":                   {".aider.conf.yml", "# api-key: " + tok + "\na: b", []string{"1 (comment)"}},
	} {
		if got := places(t, tc.path, tc.content); !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

// A "#" in a string does not start a comment: its token is found once, as a
// part of the string.
func TestYAMLCommentsAreToldFromStrings(t *testing.T) {
	content := strings.ReplaceAll(`# T
a: "x \" # T" # T
run: | # T
  # T
  echo '

  x
# T
fold: >-

  y # z
  # T
b: 'it''s # T
  more' # T
c: don't # T
d: {e: [f, "g"], "h": "i # T" # T
  }
é: "ü # T" # T
tagged: !!str &x "# T" # T
? ["k # T", l] # T
: m
---
# T
n: |
# T
o: z#T
p:
- |-

  q
  # T
# T
z: "x # T"
`, "T", githubPAT())
	got := places(t, ".cursor/a.yaml", content)
	want := []string{
		"1 (comment)", "2 (comment)", "2 a", "3 (comment)", "4 run", "8 (comment)", "9 fold", "13 b", "14 (comment)",
		"15 (comment)", "16 (comment)", "16 d.h", "18 (comment)", "18 é", "19 (comment)", "19 tagged", "20 (comment)", "20 (other text)",
		"23 (comment)", "25 (comment)", "26 o", "31 p[0]", "32 (comment)", "33 z",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got := places(t, ".cursor/a.yaml", strings.ReplaceAll(content, "\n", "\r\n")); !slices.Equal(got, want) {
		t.Errorf("with Windows line ends: got\n%s", strings.Join(got, "\n"))
	}
}

// Prose in comments has key names and example addresses.
func TestOnlyTokenShapesCountInAComment(t *testing.T) {
	for path, prefix := range map[string]string{
		".env": "# ", ".aws/credentials": "; ", ".npmrc": "# ", ".netrc": "# ", ".codex/config.toml": "a = 1 # ",
		".cursor/a.yaml": "a: 1 # ", ".cursor/b.yaml": "}\n# ", workflowPath: "on: push # ",
	} {
		for _, pair := range []string{"password = ", "password: ", "password ", "postgresql://user:"} {
			if got := places(t, path, prefix+pair+shapeless()+"@host.example/db"); len(got) != 0 {
				t.Errorf("%s: %q in a comment gives %q", path, pair, got)
			}
		}
	}
}

func TestACommentedOutPrivateKeyIsOneFinding(t *testing.T) {
	key := "# " + strings.ReplaceAll(pemKey("\n"), "\n", "\n# ")
	for _, path := range []string{".env", ".npmrc", ".netrc", ".codex/config.toml", ".cursor/a.yaml"} {
		if got := places(t, path, key+"\n"); !slices.Equal(got, []string{"1 (comment)"}) {
			t.Errorf("%s: got %q", path, got)
		}
	}
}
