// SPDX-License-Identifier: Apache-2.0

package action_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// stubCurl answers the question about a push with 200 and the API request with
// the status and the header that the test sets. Like curl, it fails on an error
// status only when it is asked to (-f).
const stubCurl = `#!/bin/sh
case "$*" in
  *git-receive-pack*) printf 200; exit 0 ;;
esac
printf 'HTTP/2 %s\r\n%s' "$STUB_STATUS" "$STUB_HEADER"
case "$1" in
  -f*) [ "$STUB_STATUS" = 200 ] || exit 22 ;;
esac
`

func TestTheTapTokenCheckTrustsOnlyASuccessfulAnswer(t *testing.T) {
	raw, err := os.ReadFile("../.github/workflows/tap-token.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow releaseWorkflow
	if err := yaml.Unmarshal(raw, &workflow); err != nil {
		t.Fatal(err)
	}
	script := workflow.Jobs["check"].Steps[0].Run
	bin := t.TempDir()
	writeFile(t, filepath.Join(bin, "curl"), stubCurl, 0o755)

	for name, tc := range map[string]struct {
		status, header string
		passes         bool
		says           string
	}{
		"no expiry":       {"200", "", true, "the token does not expire"},
		"expiry far away": {"200", "GitHub-Authentication-Token-Expiration: 2999-01-01 00:00:00 UTC\r\n", true, "the token expires 2999"},
		"expiry close":    {"200", "github-authentication-token-expiration: 2020-01-01 00:00:00 UTC\r\n", true, "::warning::"},
		"forbidden":       {"403", "", false, "::error::"},
		"server error":    {"500", "", false, "::error::"},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command("bash", "-c", script)
			cmd.Env = []string{
				"PATH=" + bin + ":" + os.Getenv("PATH"), "TAP_TOKEN=made-up", "TAP=o/r",
				"STUB_STATUS=" + tc.status, "STUB_HEADER=" + tc.header,
			}
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.passes || !strings.Contains(string(out), tc.says) {
				t.Errorf("err = %v, want success = %v and %q in:\n%s", err, tc.passes, tc.says, out)
			}
		})
	}
}
