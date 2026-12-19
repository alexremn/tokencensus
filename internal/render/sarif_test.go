// SPDX-License-Identifier: Apache-2.0

package render_test

import (
	"io"
	"net/url"
	"strings"
	"testing"

	"github.com/alexremn/tokencensus/internal/finding"
	"github.com/alexremn/tokencensus/internal/render"
)

// sarifRun returns the log, and the driver, rules and results of its only run.
func sarifRun(t *testing.T, r finding.Report) (log, driver map[string]any, rules, results []any) {
	t.Helper()
	log = decode(t, func(w io.Writer) error { return render.SARIF(w, r) })
	runs, _ := log["runs"].([]any)
	if len(runs) != 1 {
		t.Fatalf("%d runs, want 1", len(runs))
	}
	run := runs[0].(map[string]any)
	driver = run["tool"].(map[string]any)["driver"].(map[string]any)
	return log, driver, driver["rules"].([]any), run["results"].([]any)
}

func artifact(t *testing.T, f finding.Finding) map[string]any {
	t.Helper()
	_, _, _, results := sarifRun(t, report(f))
	location := results[0].(map[string]any)["locations"].([]any)[0].(map[string]any)
	return location["physicalLocation"].(map[string]any)["artifactLocation"].(map[string]any)
}

func message(t *testing.T, f finding.Finding) string {
	t.Helper()
	_, _, _, results := sarifRun(t, report(f))
	return results[0].(map[string]any)["message"].(map[string]any)["text"].(string)
}

func TestSARIFNamesTheToolAndSchema(t *testing.T) {
	log, driver, _, _ := sarifRun(t, fullReport())

	mustEqual(t, "$schema", log["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
	mustEqual(t, "version", log["version"], "2.1.0")
	mustEqual(t, "driver name", driver["name"], "tokencensus")
	mustEqual(t, "driver version", driver["version"], "dev")
	mustEqual(t, "driver uri", driver["informationUri"], "https://github.com/alexremn/tokencensus")
}

func TestSARIFHasOneSortedRulePerRuleID(t *testing.T) {
	_, _, rules, results := sarifRun(t, report(githubToken(), awsKey(), awsKey(), keychainLogin(), writeAll()))

	var ids []string
	for _, rule := range rules {
		ids = append(ids, rule.(map[string]any)["id"].(string))
	}
	mustEqual(t, "rule ids", ids, []string{"aws-secret-access-key", "gha-write-all", "github-pat-classic", "keychain-login"})
	mustEqual(t, "rule", rules[0], object(t, `{
		"id": "aws-secret-access-key", "name": "AWS secret access key",
		"shortDescription": {"text": "AWS secret access key"},
		"fullDescription": {"text": "static cloud key"},
		"help": {"text": "static cloud key. Run `+"`tokencensus triage`"+` for rotation steps."},
		"defaultConfiguration": {"level": "error"},
		"properties": {"tags": ["security"], "security-severity": "8.0"}
	}`))
	for _, item := range results {
		result := item.(map[string]any)
		if index := int(result["ruleIndex"].(float64)); ids[index] != result["ruleId"] {
			t.Errorf("ruleIndex %d points at %s, want %s", index, ids[index], result["ruleId"])
		}
	}
}

func TestSARIFRuleShowsTheHighestBaseOfItsFindingsInAnyOrder(t *testing.T) {
	static, temporary := awsKey(), awsKey()
	temporary.Base, temporary.Why = 2, "temporary cloud key"

	for _, r := range []finding.Report{report(temporary, static), report(static, temporary)} {
		_, _, rules, _ := sarifRun(t, r)

		if len(rules) != 1 {
			t.Fatalf("%d rules, want 1", len(rules))
		}
		rule := rules[0].(map[string]any)
		mustEqual(t, "level", rule["defaultConfiguration"], map[string]any{"level": "error"})
		mustEqual(t, "security-severity", rule["properties"].(map[string]any)["security-severity"], "8.0")
		mustEqual(t, "description", rule["fullDescription"], map[string]any{"text": "static cloud key"})
	}
}

func TestSARIFMapsSeveritiesToLevelsAndScores(t *testing.T) {
	for _, tc := range []struct {
		severity     finding.Severity
		base         int
		level, score string
	}{
		{finding.Critical, 5, "error", "9.5"},
		{finding.High, 4, "error", "8.0"},
		{finding.Medium, 3, "warning", "5.5"},
		{finding.Low, 1, "note", "2.0"},
	} {
		f := awsKey()
		f.Severity, f.Base = tc.severity, tc.base

		_, _, rules, results := sarifRun(t, report(f))

		rule := rules[0].(map[string]any)
		mustEqual(t, "result level", results[0].(map[string]any)["level"], tc.level)
		mustEqual(t, "rule level", rule["defaultConfiguration"].(map[string]any)["level"], tc.level)
		mustEqual(t, "security-severity", rule["properties"].(map[string]any)["security-severity"], tc.score)
	}
}

func TestSARIFResultHoldsTheFindingWithoutColumns(t *testing.T) {
	_, _, _, results := sarifRun(t, report(githubToken()))

	mustEqual(t, "result", results[0], object(t, `{
		"ruleId": "github-pat-classic", "ruleIndex": 0, "level": "error",
		"message": {"text": "GitHub personal access token (classic) at key GITHUB_TOKEN: HIGH (4 points). classic token with account-wide scopes (base 4)."},
		"locations": [{"physicalLocation": {
			"artifactLocation": {"uri": "repo/.env", "uriBaseId": "%SRCROOT%"}, "region": {"startLine": 7}
		}}],
		"partialFingerprints": {"tokencensus/v1": "bbbbbbbbbbbbbbbb"},
		"properties": {"severity": "HIGH", "points": 4, "kind": "credential", "class": "pat", "provider": "github",
			"prefix": "ghp_", "fingerprint": "0123456789abcdef", "git": "tracked"}
	}`))
}

func TestSARIFUsesLineOneAndLeavesPropertiesOutWhenUnknown(t *testing.T) {
	_, _, _, results := sarifRun(t, report(keychainLogin()))

	mustEqual(t, "result", results[0], object(t, `{
		"ruleId": "keychain-login", "ruleIndex": 0, "level": "note",
		"message": {"text": "Login held in the OS keychain: LOW (1 point). token is held by the OS keychain (base 1)."},
		"locations": [{"physicalLocation": {"artifactLocation": {"uri": "~/.claude.json"}, "region": {"startLine": 1}}}],
		"partialFingerprints": {"tokencensus/v1": "cccccccccccccccc"},
		"properties": {"severity": "LOW", "points": 1, "kind": "login", "class": "oauth_token", "provider": "anthropic", "git": "none"}
	}`))
}

func TestSARIFOfAnEmptyReportHasEmptyLists(t *testing.T) {
	_, _, rules, results := sarifRun(t, report())

	mustEqual(t, "rules", rules, []any{})
	mustEqual(t, "results", results, []any{})
}

func TestSARIFLocatesEachKindOfPath(t *testing.T) {
	for name, tc := range map[string]struct {
		path      string
		scope     finding.Scope
		permKnown bool
		uri, base string
	}{
		"relative repository path":   {"repo/a b/.env", finding.ScopeRepo, true, "repo/a%20b/.env", "%SRCROOT%"},
		"absolute repository path":   {"/srv/my repo/.env", finding.ScopeRepo, true, "file:///srv/my%20repo/.env", ""},
		"home path":                  {"~/my dir/.env", finding.ScopeHome, true, "~/my%20dir/.env", ""},
		"Windows drive path":         {"C:/my repo/.env", finding.ScopeRepo, false, "file:///C:/my%20repo/.env", ""},
		"directory named C: on Unix": {"C:/.env", finding.ScopeRepo, true, "C%3A/.env", "%SRCROOT%"},
		"directory that looks like a scheme": {
			"javascript:alert(1)/.env", finding.ScopeRepo, true, "javascript%3Aalert%281%29/.env", "%SRCROOT%",
		},
		"query, fragment, percent and control": {
			"a?b#c%2e\n\\/.env", finding.ScopeRepo, true, "a%3Fb%23c%252e%0A%5C/.env", "%SRCROOT%",
		},
	} {
		f := awsKey()
		f.Path, f.Scope, f.PermKnown = tc.path, tc.scope, tc.permKnown

		got := artifact(t, f)

		base, _ := got["uriBaseId"].(string)
		if got["uri"] != tc.uri || base != tc.base {
			t.Errorf("%s: uri %q base %q, want %q %q", name, got["uri"], base, tc.uri, tc.base)
		}
	}
}

func TestSARIFRelativePathsNeverBecomeAbsoluteURIs(t *testing.T) {
	for _, text := range hostile {
		f := githubToken()
		f.Path = text

		u, err := url.Parse(artifact(t, f)["uri"].(string))

		if err != nil || u.IsAbs() || u.Host != "" || u.RawQuery != "" || u.Fragment != "" {
			t.Errorf("path %q does not stay a relative URI path", text)
		}
	}
}

func TestSARIFMessageHoldsNoLinkAndNoPlaceholder(t *testing.T) {
	for _, key := range []string{"[click](https://evil.example)", `[click\](https://evil.example)`, "[a](b)](https://evil.example)"} {
		f := awsKey()
		f.Key = key
		if got := message(t, f); strings.Contains(got, "](") {
			t.Errorf("message holds an embedded link: %q", got)
		}
	}
	f := awsKey()
	f.Key = "a{0}b"
	mustContain(t, message(t, f), "at key a{{0}}b: ")
	mustContain(t, message(t, awsKey()), "at key [default].aws_secret_access_key: ")
}

func TestSARIFMessageHoldsNoControlCharacterOnceDecoded(t *testing.T) {
	f := awsKey()
	f.Key = "a\n\x1b[2J\u202eb"

	mustContain(t, message(t, f), "at key a??[2J?b: ")
}
