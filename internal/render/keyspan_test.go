// SPDX-License-Identifier: Apache-2.0

package render_test

import (
	"encoding/json"
	"io"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/alexremn/tokencensus/internal/finding"
	"github.com/alexremn/tokencensus/internal/render"
)

// gitleaksRecord is what keyspan's gitleaks ingester reads.
type gitleaksRecord struct {
	RuleID, File        string
	StartLine           int
	Commit, Fingerprint string
	Secret              string
}

func keyspan(t *testing.T, r finding.Report) (string, []gitleaksRecord) {
	t.Helper()
	text := output(t, func(w io.Writer) error { return render.Keyspan(w, r) })
	var records []gitleaksRecord
	if err := json.Unmarshal([]byte(text), &records); err != nil {
		t.Fatalf("export is not a JSON array: %v", err)
	}
	return text, records
}

func TestKeyspanExportsOnlyCredentialsInReportOrder(t *testing.T) {
	_, got := keyspan(t, fullReport())

	mustEqual(t, "records", got, []gitleaksRecord{
		{
			RuleID: "aws-secret-access-key", File: "~/.aws/credentials", StartLine: 3,
			Fingerprint: "tokencensus:~/.aws/credentials:aws-secret-access-key:3:[default].aws_secret_access_key",
			Secret:      "tokencensus-fp:" + "5f0c2a9b1c3d4e5f",
		},
		{
			RuleID: "github-pat-classic", File: "repo/.env", StartLine: 7,
			Fingerprint: "tokencensus:repo/.env:github-pat-classic:7:GITHUB_TOKEN",
			Secret:      "tokencensus-fp:" + "0123456789abcdef",
		},
	})
}

func TestKeyspanLeavesOutTheSecretOfACredentialWithoutAFingerprint(t *testing.T) {
	text, got := keyspan(t, report(headerOnlyKey()))

	if len(got) != 1 || strings.Contains(text, `"Secret"`) {
		t.Errorf("want one record without a Secret field, got:\n%s", text)
	}
}

func TestKeyspanFingerprintsAreUniqueEvenForHostileNames(t *testing.T) {
	at := func(path string, line int, key string) finding.Finding {
		f := awsKey()
		f.Rule, f.Path, f.Line, f.Key = "r", path, line, key
		return f
	}
	_, got := keyspan(t, report(
		at("p", 1, "k"), at("p", 1, "k"), at("p", 1, "k#2"), at("p", 1, "k"), // one line, names redacted alike
		at("a:r:1:b", 2, "c"), at("a", 1, "b:r:2:c"), // the same text once joined with colons
	))

	if len(got) != 6 {
		t.Fatalf("%d records, want 6", len(got))
	}
	seen := map[string]bool{}
	for _, record := range got {
		if seen[record.Fingerprint] {
			t.Errorf("fingerprint %q is used twice", record.Fingerprint)
		}
		seen[record.Fingerprint] = true
	}
	mustEqual(t, "first fingerprint", got[0].Fingerprint, "tokencensus:p:r:1:k")
}

func TestKeyspanSecretIsOnlyEverATaggedFingerprint(t *testing.T) {
	tagged := regexp.MustCompile(`^tokencensus-fp:[0-9a-f]{16}$`)
	_, got := keyspan(t, hostileReport())

	if len(got) != len(hostile) {
		t.Errorf("%d records, want %d", len(got), len(hostile))
	}
	for _, record := range got {
		if !tagged.MatchString(record.Secret) {
			t.Errorf("Secret of rule %s is not a tagged fingerprint", record.RuleID)
		}
	}
}

func TestKeyspanWritesAnEmptyListWhenThereAreNoCredentials(t *testing.T) {
	if text, _ := keyspan(t, report(writeAll())); strings.TrimSpace(text) != "[]" {
		t.Errorf("export = %q, want []", text)
	}
}

func TestKeyspanStaysFastWhenOneLineHoldsManyEqualNames(t *testing.T) {
	const repeats = 20_000
	start := time.Now()

	_, got := keyspan(t, report(slices.Repeat([]finding.Finding{awsKey()}, repeats)...))

	// A search that starts over for each repeat took over five minutes.
	if elapsed := time.Since(start); len(got) != repeats || elapsed > 30*time.Second {
		t.Errorf("%d records in %v, want %d within 30s", len(got), elapsed, repeats)
	}
}
