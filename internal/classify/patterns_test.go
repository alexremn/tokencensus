// SPDX-License-Identifier: Apache-2.0

package classify_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/alexremn/tokencensus/internal/classify"
	"github.com/alexremn/tokencensus/internal/finding"
)

const (
	urlSafe = alnum + "-_"
	base32  = upper + "234567"
)

// row is one line of the pattern table, with a generated token.
type row struct {
	want  classify.Token
	token string // lead + body
	body  string // the secret part: no window of it may be shown
}

func pat(rule, title, provider string, class finding.Class, prefix string, base int, why, lead, body string) row {
	return row{
		want: classify.Token{
			Rule: rule, Title: title, Provider: provider, Class: class, Prefix: prefix, Base: base, Why: why,
		},
		token: lead + body,
		body:  body,
	}
}

func patternRows() []row {
	const (
		api   = finding.ClassAPIKey
		oauth = finding.ClassOAuthToken
		token = finding.ClassPAT
		run   = finding.ClassRunnerToken
		cloud = finding.ClassCloudKey

		static = "static API key"
		mints  = "refresh token: mints new access tokens"
	)
	pem := pat("private-key", "Private key (PEM)", "unknown", api, "-----BEGIN", 4, "private key material",
		"-----BEGIN "+"RSA PRIVATE"+" KEY-----\n", body(33, alnum+"+", 256))
	pem.token += "\n-----END " + "RSA PRIVATE" + " KEY-----\n"
	return []row{
		pat("anthropic-admin-key", "Anthropic Admin API key", "anthropic", api, "sk-ant-admin01-", 4, "organisation admin key", "sk-ant-admin01-", body(1, urlSafe, 95)),
		pat("anthropic-api-key", "Anthropic API key", "anthropic", api, "sk-ant-api03-", 3, static, "sk-ant-api03-", body(2, urlSafe, 95)),
		pat("anthropic-oauth-access", "Claude OAuth access token", "anthropic", oauth, "sk-ant-oat01-", 3, "OAuth access token of a Claude account", "sk-ant-oat01-", body(3, urlSafe, 95)),
		pat("anthropic-oauth-refresh", "Claude OAuth refresh token", "anthropic", oauth, "sk-ant-ort01-", 3, mints, "sk-ant-ort01-", body(4, urlSafe, 95)),
		pat("anthropic-enterprise-admin-key", "Anthropic Enterprise Admin API key", "anthropic", api, "sk-ant-api01-", 4, "Enterprise Admin API key of a claude.ai organization", "sk-ant-api01-", body(140, urlSafe, 95)),
		pat("anthropic-key-other", "Anthropic credential (unrecognised type)", "anthropic", api, "sk-ant-", 3, "Anthropic credential of a type this version does not know", "sk-ant-api04-", body(5, urlSafe, 95)),
		pat("openai-admin-key", "OpenAI admin key", "openai", api, "sk-admin-", 4, "organisation admin key", "sk-admin-", body(6, urlSafe, 120)),
		pat("openai-api-key", "OpenAI API key", "openai", api, "sk-proj-", 3, static, "sk-proj-", body(7, urlSafe, 120)),
		pat("openai-service-account-key", "OpenAI service account key", "openai", api, "sk-svcacct-", 3, static, "sk-svcacct-", body(8, urlSafe, 120)),
		pat("openai-api-key-legacy", "OpenAI API key (legacy)", "openai", api, "sk-", 3, static, "sk-", body(9, alnum, 20)+"T3Blbk"+"FJ"+body(10, alnum, 20)),
		pat("openrouter-api-key", "OpenRouter API key", "openrouter", api, "sk-or-v1-", 3, static, "sk-or-v1-", body(11, "0123456789abcdef", 64)),
		pat("github-pat-classic", "GitHub personal access token (classic)", "github", token, "ghp_", 4, "classic PAT: broad scopes, no expiry unless set", "ghp_", body(12, alnum, 36)),
		pat("github-pat-fine-grained", "GitHub fine-grained personal access token", "github", token, "github_pat_", 2, "fine-grained PAT: limited to chosen repositories and permissions", "github_pat_", body(13, alnum+"_", 82)),
		pat("github-oauth-token", "GitHub OAuth access token", "github", oauth, "gho_", 3, "OAuth app token: does not expire on a schedule", "gho_", body(14, alnum, 36)),
		pat("github-app-user-token", "GitHub App user access token", "github", oauth, "ghu_", 2, "GitHub App user token: eight hours unless the app turned expiry off", "ghu_", body(15, alnum, 36)),
		pat("github-app-installation-token", "GitHub App installation token", "github", oauth, "ghs_", 1, "installation token: one hour, or the length of its job for a workflow's GITHUB_TOKEN", "ghs_", body(16, alnum, 36)),
		pat("github-refresh-token", "GitHub App refresh token", "github", oauth, "ghr_", 3, mints, "ghr_", body(17, alnum, 76)),
		pat("gitlab-runner-token", "GitLab runner authentication token", "gitlab", run, "glrt-", 4, "a runner token receives every job's secrets", "glrt-", body(18, urlSafe, 20)),
		pat("gitlab-runner-token", "GitLab runner authentication token", "gitlab", run, "glrtr-", 4, "a runner token receives every job's secrets", "glrtr-", body(144, urlSafe, 20)),
		pat("gitlab-runner-registration-token", "GitLab runner registration token", "gitlab", run, "GR1348941", 4, "registers new runners", "GR1348941", body(19, urlSafe, 20)),
		pat("gitlab-ci-job-token", "GitLab CI/CD job token", "gitlab", run, "glcbt-", 1, "valid for one job", "glcbt-", body(20, urlSafe, 24)),
		pat("gitlab-deploy-token", "GitLab deploy token", "gitlab", token, "gldt-", 3, "static deploy token", "gldt-", body(21, urlSafe, 20)),
		pat("gitlab-pat", "GitLab access token", "gitlab", token, "glpat-", 4, "personal, project or group token; scope unknown offline", "glpat-", body(22, urlSafe, 20)),
		pat("gitlab-trigger-token", "GitLab pipeline trigger token", "gitlab", token, "glptt-", 3, "starts pipelines of its project", "glptt-", body(158, "0123456789abcdef", 40)),
		pat("gitlab-agent-token", "GitLab agent for Kubernetes token", "gitlab", token, "glagent-", 4, "connects as the agent of a Kubernetes cluster", "glagent-", body(159, urlSafe, 50)),
		pat("gitlab-scim-token", "GitLab SCIM token", "gitlab", token, "glsoat-", 4, "manages the members of a group", "glsoat-", body(160, urlSafe, 20)),
		pat("gitlab-oauth-app-secret", "GitLab OAuth application secret", "gitlab", api, "gloas-", 3, "secret of an OAuth application", "gloas-", body(161, urlSafe, 64)),
		pat("gitlab-feed-token", "GitLab feed token", "gitlab", token, "glft-", 2, "reads the feeds and calendars of its user; does not expire", "glft-", body(162, urlSafe, 20)),
		pat("gitlab-incoming-mail-token", "GitLab incoming email token", "gitlab", token, "glimt-", 2, "creates issues and merge requests as its user; does not expire", "glimt-", body(163, urlSafe, 25)),
		pat("gitlab-feature-flags-token", "GitLab feature flags client token", "gitlab", token, "glffct-", 2, "reads the feature flags of its project", "glffct-", body(164, urlSafe, 20)),
		pat("aws-access-key-id", "AWS access key ID (long-term)", "aws", cloud, "AKIA", 2, "identifier of a long-term key; the secret is the paired secret access key", "AKIA", body(23, base32, 16)),
		pat("aws-temporary-access-key-id", "AWS access key ID (temporary)", "aws", cloud, "ASIA", 1, "identifier of temporary STS credentials", "ASIA", body(24, base32, 16)),
		pat("aws-bedrock-api-key", "Amazon Bedrock API key (long-term)", "aws", api, "ABSK", 3, "long-term key of an IAM user; lives until the date set for it, if any", "ABSK"+"QmVkcm9ja0FQSUtleS", body(147, alnum+"+/", 110)+"="),
		pat("aws-bedrock-api-key-short-term", "Amazon Bedrock API key (short-term)", "aws", api, "bedrock-api-key-", 1, "short-term key: twelve hours at most", "bedrock-api-key-"+"YmVkcm9jay5hbWF6b25hd3MuY29t", body(148, alnum+"+/", 400)+"=="),
		pat("google-api-key", "Google API key", "google", api, "AIza", 3, "static API key (Gemini, Maps, ...)", "AIza", body(25, urlSafe, 35)),
		pat("google-api-key", "Google API key", "google", api, "AQ.", 3, "authorization key: acts as a service account of a Google Cloud project", "AQ.", "Ab"+body(146, urlSafe, 48)),
		pat("huggingface-token", "Hugging Face access token", "huggingface", api, "hf_", 3, "static access token", "hf_", body(26, lower+upper, 34)),
		pat("perplexity-api-key", "Perplexity API key", "perplexity", api, "pplx-", 3, static, "pplx-", body(27, alnum, 48)),
		pat("groq-api-key", "Groq API key", "groq", api, "gsk_", 3, static, "gsk_", body(28, alnum, 52)),
		pat("xai-api-key", "xAI API key", "xai", api, "xai-", 3, static, "xai-", body(29, alnum, 80)),
		pat("npm-token", "npm access token", "npm", token, "npm_", 4, "can publish packages", "npm_", body(30, alnum, 36)),
		pat("pypi-token", "PyPI upload token", "pypi", token, "pypi-", 4, "can publish packages", "pypi-", "AgEIcHlw"+"aS5vcmc"+body(31, urlSafe, 120)),
		pat("slack-token", "Slack token", "slack", api, "xox", 3, "workspace token", "xoxb-", body(32, digits, 12)+"-"+body(32, alnum, 24)),
		pat("slack-session-token", "Slack browser session token", "slack", oauth, "xoxc-", 3, "session of a signed-in user, together with the xoxd cookie", "xoxc-", body(149, digits, 12)+"-"+body(152, alnum, 64)),
		pat("slack-session-token", "Slack browser session cookie", "slack", oauth, "xoxd-", 3, "cookie of a signed-in user: acts as that user", "xoxd-", body(153, alnum, 40)+"%2F"+body(154, alnum, 40)+"%3D"),
		pat("slack-app-token", "Slack app-level token", "slack", api, "xapp-", 3, "app-level token: does not expire by default", "xapp-", "1-A"+body(155, upper+digits, 10)+"-"+body(156, digits, 13)+"-"+body(157, "0123456789abcdef", 64)),
		pat("stripe-live-key", "Stripe live key", "stripe", api, "sk_live_", 4, "live payment key", "sk_live_", body(34, alnum, 24)),
		pat("stripe-live-key", "Stripe live key", "stripe", api, "rk_live_", 4, "live payment key", "rk_live_", body(145, alnum, 24)),
		pem,
		pat("jwt", "JSON Web Token", "unknown", oauth, "eyJ", 2, "bearer token (JWT)", "eyJ", body(35, urlSafe, 30)+".eyJ"+body(36, urlSafe, 60)+"."+body(37, urlSafe, 43)),
	}
}

// withoutFingerprint makes tokens comparable with the expected rows.
func withoutFingerprint(tok classify.Token) string {
	tok.Fingerprint = ""
	return fmt.Sprintf("%+v", tok)
}

func TestEveryPatternRowIsRecognisedInEveryWrapping(t *testing.T) {
	rows, rules := patternRows(), map[string]bool{}
	for _, r := range rows {
		rules[r.want.Rule] = true
	}
	if len(rules) != 46 { // the README names this number
		t.Fatalf("%d kinds of token, want 46", len(rules))
	}
	wrappings := map[string]func(string) string{
		"bare":          func(v string) string { return v },
		"double quotes": func(v string) string { return `"` + v + `"` },
		"single quotes": func(v string) string { return "'" + v + "'" },
		"bearer":        func(v string) string { return "Bearer " + v },
		"assignment":    func(v string) string { return "name=" + v },
	}
	for _, r := range rows {
		for name, wrap := range wrappings {
			tok, ok := inspect(wrap(r.token), classify.Hint{PatternOnly: true})
			if !ok {
				t.Errorf("%s, %s: not recognised", r.want.Rule, name)
				continue
			}
			if got, want := withoutFingerprint(tok), withoutFingerprint(r.want); got != want {
				// Safe to print: the leak test below covers every field.
				t.Errorf("%s, %s:\n got %s\nwant %s", r.want.Rule, name, got, want)
			}
		}
	}
}

func TestNoTokenHoldsAnyPartOfTheSecret(t *testing.T) {
	for _, r := range patternRows() {
		tok := mustInspect(t, r.token, classify.Hint{})
		if leaks(fmt.Sprintf("%+v", tok), r.body) {
			t.Errorf("%s: the token holds a part of the value", r.want.Rule)
		}
	}
}

func TestDisplayedPrefixIsTheTableConstantNotTheInput(t *testing.T) {
	for _, tc := range []struct{ name, lead, want string }{
		{"stripe restricted key", "rk_live_", "rk_live_"},
		{"gitlab runner registration variant", "glrtr-", "glrtr-"},
		{"slack user token", "xoxp-", "xox"},
		{"unknown anthropic type", "sk-ant-sid01-", "sk-ant-"},
	} {
		tok := mustInspect(t, tc.lead+body(40, alnum, 40), classify.Hint{})
		if tok.Prefix != tc.want {
			t.Errorf("%s: prefix %q, want %q", tc.name, tok.Prefix, tc.want)
		}
	}
}

// GitHub documents the form ghs_APPID_JWT for installation tokens since 2026.
func TestAStatelessInstallationTokenIsTheSameCredentialAsAnOpaqueOne(t *testing.T) {
	token := statelessToken(150)
	want := mustInspect(t, "ghs_"+body(16, alnum, 36), classify.Hint{})
	fingerprint := mustInspect(t, token, classify.Hint{}).Fingerprint
	for name, tc := range map[string]struct {
		value string
		hint  classify.Hint
	}{
		"bare":                   {token, classify.Hint{}},
		"known shapes only":      {token, classify.Hint{PatternOnly: true}},
		"named":                  {token, classify.Hint{Key: "GITHUB_TOKEN"}},
		"header":                 {"Authorization: Bearer " + token, classify.Hint{PatternOnly: true}},
		"address of a clone":     {"https://x-access-token:" + token + "@github.com/o/r.git", classify.Hint{Key: "url"}},
		"end of a sentence":      {"it was " + token + ".", classify.Hint{PatternOnly: true}},
		"next to a weaker token": {token + " ASIA" + body(151, base32, 16), classify.Hint{PatternOnly: true}},
	} {
		got := mustInspect(t, tc.value, tc.hint)
		if withoutFingerprint(got) != withoutFingerprint(want) {
			t.Errorf("%s:\n got %s\nwant %s", name, withoutFingerprint(got), withoutFingerprint(want))
		}
		if got.Fingerprint != fingerprint {
			t.Errorf("%s: the fingerprint is not that of the whole token", name)
		}
	}
	for _, text := range []string{"ghs_helper_module_for_the_2nd_installation_step", "ghs_1_eyJa.a.a", "ghs_12_eyJhbGci.b2.c3"} {
		if tok, ok := inspect(text, classify.Hint{PatternOnly: true}); ok {
			t.Errorf("%s is reported as %s", text, tok.Rule)
		}
	}
}

func TestMoreSpecificPatternsWin(t *testing.T) {
	for _, tc := range []struct{ name, token, want string }{
		{"enterprise admin key", "sk-ant-api01-" + body(41, alnum, 40), "anthropic-enterprise-admin-key"},
		{"known anthropic version", "sk-ant-api03-" + body(41, alnum, 40), "anthropic-api-key"},
		{"next anthropic version", "sk-ant-api04-" + body(41, alnum, 40), "anthropic-key-other"},
		{"anthropic key holding the legacy openai marker", "sk-ant-api03-" + body(42, alnum, 20) + "T3Blbk" + "FJ" + body(43, alnum, 20), "anthropic-api-key"},
		{"fine-grained github token", "github_pat_" + body(44, alnum, 82), "github-pat-fine-grained"},
		{"token whose body starts with another prefix", "sk-proj-" + "ghp_" + body(45, alnum, 36), "openai-api-key"},
	} {
		if tok := mustInspect(t, tc.token, classify.Hint{}); tok.Rule != tc.want {
			t.Errorf("%s: rule %s, want %s", tc.name, tok.Rule, tc.want)
		}
	}
}

func TestTheStrongestTokenOfAValueIsReported(t *testing.T) {
	temporary, npm := "ASIA"+body(141, base32, 16), "npm_"+body(142, alnum, 36)
	classic, other := githubPAT(), "ghp_"+body(143, alnum, 36)
	for name, tc := range map[string]struct{ value, want string }{
		"weak before strong":         {temporary + ":" + npm, npm},
		"strong before weak":         {npm + ":" + temporary, npm},
		"JWT before strong":          {jwt(`{"iss":"login"}`) + " " + classic, classic},
		"the first of one kind":      {classic + " " + other, classic},
		"strong after a placeholder": {"ghp_" + strings.Repeat("x", 36) + " " + temporary + " " + npm, npm},
	} {
		got := mustInspect(t, tc.value, classify.Hint{PatternOnly: true})
		if want := mustInspect(t, tc.want, classify.Hint{PatternOnly: true}); withoutFingerprint(got) != withoutFingerprint(want) || got.Fingerprint != want.Fingerprint {
			t.Errorf("%s: reported as %s, want %s, or another token of that kind was taken", name, got.Rule, want.Rule)
		}
	}
	// On a tie, the first row of the table.
	if tok := mustInspect(t, "npm_"+body(142, alnum, 36)+" "+classic, classify.Hint{}); tok.Rule != "github-pat-classic" {
		t.Errorf("a tie: rule %s", tok.Rule)
	}
}

func TestPatternedPlaceholdersAreNotCredentials(t *testing.T) {
	header := "-----BEGIN " + "PRIVATE KEY-----"
	for name, value := range map[string]string{
		"github body of x":              "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
		"anthropic api body of x":       "sk-ant-api03-xxxxxxxxxxxxxxxxxxxxxxxx",
		"anthropic admin body of x":     "sk-ant-admin01-xxxxxxxxxxxxxxxxxxxxxxxx",
		"next anthropic body of x":      "sk-ant-api04-xxxxxxxxxxxxxxxxxxxxxxxx",
		"anthropic instruction":         "sk-ant-api03-your-api-key-goes-here",
		"unknown anthropic instruction": "sk-ant-your-api-key-goes-here-please",
		"github instruction":            "ghp_" + "YOURTOKENHEREYOURTOKENHEREYOURTOKENHERE",
		"five distinct characters":      "ghp_" + strings.Repeat("ab1C2", 8),
		"documented aws key":            "AKIA" + "IOSFODNN7EXAMPLE",
		"pem header in an instruction":  header + "\nyour-key-here\n-----END " + "PRIVATE KEY-----",
	} {
		for _, h := range []classify.Hint{{PatternOnly: true}, {Key: "ANTHROPIC_API_KEY"}, {Key: "API_KEY", Known: true}} {
			if tok, ok := inspect(value, h); ok {
				t.Errorf("%s with hint %+v: reported as %s", name, h, tok.Rule)
			}
		}
	}
}

func TestARealTokenNextToAPlaceholderIsFound(t *testing.T) {
	placeholder := "AKIA" + "IOSFODNN7EXAMPLE"
	for name, tc := range map[string]struct{ value, want string }{
		"same kind":    {placeholder + " " + "AKIA" + body(46, base32, 16), "aws-access-key-id"},
		"another kind": {"ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx " + "glpat-" + body(47, alnum, 20), "gitlab-pat"},
	} {
		if tok := mustInspect(t, tc.value, classify.Hint{PatternOnly: true}); tok.Rule != tc.want {
			t.Errorf("%s: rule %s, want %s", name, tok.Rule, tc.want)
		}
	}
}

func TestProvidersIsTheSortedList(t *testing.T) {
	want := []string{
		"anthropic", "aws", "github", "gitlab", "google", "groq", "huggingface", "kubernetes", "npm",
		"openai", "openrouter", "perplexity", "pypi", "slack", "stripe", "unknown", "xai",
	}
	got := classify.Providers()
	if !slices.Equal(got, want) || !slices.IsSorted(got) {
		t.Errorf("Providers() = %v, want %v", got, want)
	}
	for _, r := range patternRows() {
		if !slices.Contains(got, r.want.Provider) {
			t.Errorf("%s: provider %s is not listed", r.want.Rule, r.want.Provider)
		}
	}
}
