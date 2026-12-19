// SPDX-License-Identifier: Apache-2.0

//go:build unix

package discover_test

import (
	"path/filepath"
	"syscall"
	"testing"

	"github.com/alexremn/tokencensus/internal/discover"
	"github.com/alexremn/tokencensus/internal/finding"
)

func TestNamedPipesAreReportedAndNeverOpened(t *testing.T) {
	home := t.TempDir()
	write(t, home, tree{".claude/x": "", ".git/x": ""})
	for _, name := range []string{".env", ".netrc", ".claude/settings.json", ".codex", ".git/index", ".git/config"} {
		if err := syscall.Mkfifo(filepath.Join(home, name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(t, home, tree{".npmrc": "//h/:_authToken=" + shapeless()})

	res := within(t, func() discover.Result { return scan(t, discover.Options{Home: home}) })
	assertSkipped(t, res,
		finding.Skip{Path: "~/.claude/settings.json", Reason: finding.SkipNotRegular},
		finding.Skip{Path: "~/.env", Reason: finding.SkipNotRegular},
		finding.Skip{Path: "~/.netrc", Reason: finding.SkipNotRegular})
	if f := one(t, res); f.Git != finding.GitUnknown {
		t.Errorf("git state %s", f.Git)
	}
}

func TestAPipeBehindALinkIsNeverOpened(t *testing.T) {
	parent := t.TempDir()
	write(t, parent, tree{"repo/x": ""})
	for _, name := range []string{"pipe", "repo/pipe"} {
		if err := syscall.Mkfifo(filepath.Join(parent, name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link(t, filepath.Join(parent, "repo"), map[string]string{
		".env": "pipe", "a/.env": "../../pipe", ".github/workflows": "../pipe", "b/.cursor": "../pipe",
	})
	res := within(t, func() discover.Result { return scan(t, repoOptions(filepath.Join(parent, "repo"))) })
	assertSkipped(t, res, finding.Skip{Path: ".env", Reason: finding.SkipNotRegular}, linked("a/.env"))
}
