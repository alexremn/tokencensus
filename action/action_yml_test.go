// SPDX-License-Identifier: Apache-2.0

package action_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// manifest holds the parts of a composite action.yml that the tests assert on.
type manifest struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
	Branding    struct {
		Icon  string `yaml:"icon"`
		Color string `yaml:"color"`
	} `yaml:"branding"`
	Inputs map[string]struct {
		Description string  `yaml:"description"`
		Default     *string `yaml:"default"`
	} `yaml:"inputs"`
	Outputs map[string]struct {
		Description string `yaml:"description"`
		Value       string `yaml:"value"`
	} `yaml:"outputs"`
	Runs struct {
		Using string `yaml:"using"`
		Steps []struct {
			ID    string            `yaml:"id"`
			Shell string            `yaml:"shell"`
			Run   string            `yaml:"run"`
			Env   map[string]string `yaml:"env"`
		} `yaml:"steps"`
	} `yaml:"runs"`
}

// inputs is the contract of the Action: name, default, variable.
var inputs = []struct{ name, def, env string }{
	{"path", ".", "TC_PATH"},
	{"ci", "true", "TC_CI"},
	{"home", "false", "TC_HOME"},
	{"providers", "", "TC_PROVIDERS"},
	{"ignore", "true", "TC_IGNORE"},
	{"fail-on", "high", "TC_FAIL_ON"},
	{"max-age", "", "TC_MAX_AGE"},
	{"fail-world-readable", "false", "TC_FAIL_WORLD_READABLE"},
	{"summary", "counts", "TC_SUMMARY"},
	{"sarif-file", "", "TC_SARIF_FILE"},
	{"binary", "", "TC_BINARY"},
}

func loadManifest(t *testing.T) manifest {
	t.Helper()
	raw, err := os.ReadFile("../action.yml")
	if err != nil {
		t.Fatalf("read action.yml: %v", err)
	}
	var m manifest
	if err := yaml.Unmarshal(raw, &m); err != nil {
		t.Fatalf("parse action.yml: %v", err)
	}
	return m
}

func TestManifestMeetsTheRulesOfTheMarketplace(t *testing.T) {
	m := loadManifest(t)

	if m.Name == "" || m.Branding.Icon == "" || m.Branding.Color == "" {
		t.Errorf("name %q, icon %q, color %q: all three are needed", m.Name, m.Branding.Icon, m.Branding.Color)
	}
	if n := len(m.Description); n == 0 || n >= 125 {
		t.Errorf("the description has %d characters, want 1 to 124", n)
	}
	if found, err := filepath.Glob("action.y*ml"); err != nil || len(found) != 0 {
		t.Errorf("%v next to the one in the root, err = %v", found, err)
	}
}

func TestManifestRunsTheScriptOfTheAction(t *testing.T) {
	const dir = "$GITHUB_ACTION_PATH/"
	run := loadManifest(t).Runs.Steps[0].Run

	path, ok := strings.CutPrefix(strings.Trim(strings.TrimPrefix(run, "bash "), `"`), dir)
	if !ok {
		t.Fatalf("run = %q, want a script below %s", run, dir)
	}
	if _, err := os.Stat(filepath.Join("..", path)); err != nil {
		t.Errorf("run names a script that does not exist: %v", err)
	}
}

func TestManifestDeclaresEveryInputWithItsDefaultAndDescription(t *testing.T) {
	m := loadManifest(t)

	if m.Runs.Using != "composite" {
		t.Errorf("runs.using = %q, want composite", m.Runs.Using)
	}
	if len(m.Inputs) != len(inputs) {
		t.Errorf("%d inputs declared, want %d", len(m.Inputs), len(inputs))
	}
	for _, want := range inputs {
		got, ok := m.Inputs[want.name]
		if !ok {
			t.Errorf("input %q is missing", want.name)
			continue
		}
		if got.Default == nil || *got.Default != want.def {
			t.Errorf("input %q does not default to %q", want.name, want.def)
		}
		if strings.TrimSpace(got.Description) == "" {
			t.Errorf("input %q has no description", want.name)
		}
	}
}

func TestManifestPassesEveryInputThroughEnvAndNeverIntoAScript(t *testing.T) {
	m := loadManifest(t)

	if len(m.Runs.Steps) != 1 {
		t.Fatalf("%d steps, want 1", len(m.Runs.Steps))
	}
	step := m.Runs.Steps[0]
	if step.Shell != "bash" {
		t.Errorf("shell = %q, want bash", step.Shell)
	}
	if strings.Contains(step.Run, "${{") {
		t.Error("run contains an expression: an input could inject shell code")
	}
	for _, in := range inputs {
		if got, want := step.Env[in.env], "${{ inputs."+in.name+" }}"; got != want {
			t.Errorf("env %s = %q, want %q", in.env, got, want)
		}
	}
	if got, want := step.Env["TC_ACTION_REF"], "${{ github.action_ref }}"; got != want {
		t.Errorf("env TC_ACTION_REF = %q, want %q", got, want)
	}
}

func TestManifestExposesTheOutputsOfTheScriptStep(t *testing.T) {
	m := loadManifest(t)

	names := make([]string, 0, len(m.Outputs))
	for name, out := range m.Outputs {
		names = append(names, name)
		if want := "${{ steps." + m.Runs.Steps[0].ID + ".outputs." + name + " }}"; out.Value != want {
			t.Errorf("output %q = %q, want %q", name, out.Value, want)
		}
		if strings.TrimSpace(out.Description) == "" {
			t.Errorf("output %q has no description", name)
		}
	}
	slices.Sort(names)
	if want := []string{"exit-code", "sarif-file"}; !slices.Equal(names, want) {
		t.Errorf("outputs = %v, want %v", names, want)
	}
}

type releaseStep struct {
	Run string `yaml:"run"`
}

type releaseWorkflow struct {
	Jobs map[string]struct {
		If          string            `yaml:"if"`
		Needs       string            `yaml:"needs"`
		Permissions map[string]string `yaml:"permissions"`
		Steps       []releaseStep     `yaml:"steps"`
	} `yaml:"jobs"`
}

func loadRelease(t *testing.T) releaseWorkflow {
	t.Helper()
	raw, err := os.ReadFile("../.github/workflows/release.yml")
	if err != nil {
		t.Fatalf("read release.yml: %v", err)
	}
	var w releaseWorkflow
	if err := yaml.Unmarshal(raw, &w); err != nil {
		t.Fatalf("parse release.yml: %v", err)
	}
	if len(w.Jobs) == 0 {
		t.Fatal("release.yml has no job")
	}
	return w
}

func TestEveryReleaseJobRunsOnlyWhenTheRepositoryIsPublic(t *testing.T) {
	for name, job := range loadRelease(t).Jobs {
		if want := "github.event.repository.private == false"; job.If != want {
			t.Errorf("job %q has if: %q, want %q", name, job.If, want)
		}
	}
}

func TestTheReleaseWaitsForAGateThatCannotWrite(t *testing.T) {
	jobs := loadRelease(t).Jobs

	gate := jobs["gate"]
	if len(gate.Permissions) != 1 || gate.Permissions["contents"] != "read" {
		t.Errorf("permissions of gate = %v, want only contents: read", gate.Permissions)
	}
	if !slices.Contains(gate.Steps, releaseStep{Run: "make check"}) {
		t.Error("gate does not run make check")
	}
	release := jobs["goreleaser"]
	if release.Needs != "gate" {
		t.Errorf("goreleaser needs %q, want gate", release.Needs)
	}
	for _, step := range release.Steps {
		if step.Run != "" {
			t.Errorf("the job that can write runs %q", step.Run)
		}
	}
}
