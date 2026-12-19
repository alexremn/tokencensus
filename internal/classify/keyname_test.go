// SPDX-License-Identifier: Apache-2.0

package classify_test

import (
	"testing"

	"github.com/alexremn/tokencensus/internal/classify"
	"github.com/alexremn/tokencensus/internal/finding"
)

func TestSecretKeyNamesMakeALiteralACredential(t *testing.T) {
	for _, key := range []string{
		"ANTHROPIC_API_KEY", "apiKey", "OPENAI_KEY", "SECRET_KEY_BASE", "//registry.npmjs.org/:_authToken",
		"_auth", "client_secret", "Authorization", "GITHUB_TOKEN", "DB_PASSWORD", "refresh_token",
		"STRIPE_KEY_LIVE", "oauth2Token", "API_KEY_V2", "API_KEY_2", "SSH_PASSPHRASE", "machine api.github.com.password",
		"AWS_SECRET_ACCESS_KEY",
	} {
		if _, ok := inspect(shapeless(), classify.Hint{Key: key}); !ok {
			t.Errorf("%s: not recognised as a secret's name", key)
		}
	}
}

func TestOtherKeyNamesDoNot(t *testing.T) {
	for _, key := range []string{
		"CACHE_KEY", "PRIMARY_KEY", "KEY", "PUBLIC_KEY", "TOKEN_URL", "SECRET_NAME", "AUTH_URL",
		"PASSWORD_MIN_LENGTH", "KEYBOARD_LAYOUT", "apiKeyHelper", "bearer_token_env_var",
		"AWS_ACCESS_KEY_ID", "author", "", "TEST", "PUBLIC_API_KEY",
		"STRIPE_PUBLISHABLE_KEY",
	} {
		if tok, ok := inspect(shapeless(), classify.Hint{Key: key}); ok {
			t.Errorf("%q: reported as %s", key, tok.Rule)
		}
	}
}

func TestWellKnownAWSKeyNames(t *testing.T) {
	want := map[string]classify.Token{
		"AWS_SECRET_ACCESS_KEY": {
			Rule: "aws-secret-access-key", Title: "AWS secret access key", Provider: "aws",
			Class: finding.ClassCloudKey, Base: 4, Why: "static cloud key",
		},
		"AWS_SESSION_TOKEN": {
			Rule: "aws-session-token", Title: "AWS session token", Provider: "aws",
			Class: finding.ClassCloudKey, Base: 2, Why: "temporary STS credentials",
		},
	}
	for key, w := range want {
		// The place of the value does not change what it is.
		for _, class := range []finding.Class{"", finding.ClassMCPEnv} {
			tok := mustInspect(t, shapeless(), classify.Hint{Key: key, Class: class})
			if withoutFingerprint(tok) != withoutFingerprint(w) {
				t.Errorf("%s, hint class %q:\n got %s\nwant %s", key, class, withoutFingerprint(tok), withoutFingerprint(w))
			}
		}
	}
}

func TestACallersRuleWinsOverAWellKnownKeyName(t *testing.T) {
	tok := mustInspect(t, shapeless(), classify.Hint{
		Key: "aws_secret_access_key", Known: true, Class: finding.ClassCloudKey, Rule: "aws-secret-access-key",
		Title: "AWS secret access key", Base: 2, Why: "secret key of temporary STS credentials",
	})
	if tok.Base != 2 || tok.Why != "secret key of temporary STS credentials" {
		t.Errorf("base %d, why %q: the caller's were not used", tok.Base, tok.Why)
	}
}

func TestProviderComesFromKeyWordsThenFromTheHint(t *testing.T) {
	for _, tc := range []struct{ key, hint, want string }{
		{"GITHUB_TOKEN", "npm", "github"},
		{"GH_TOKEN", "", "github"},
		{"CLAUDE_API_KEY", "", "anthropic"},
		{"CODEX_API_KEY", "", "openai"},
		{"GITLAB_TOKEN", "", "gitlab"},
		{"GEMINI_API_KEY", "", "google"},
		{"HF_TOKEN", "", "huggingface"},
		{"NPM_TOKEN", "", "npm"},
		{"TWINE_PASSWORD", "", "pypi"},
		{"SLACK_TOKEN", "", "slack"},
		{"STRIPE_KEY", "", "stripe"},
		{"OPENROUTER_API_KEY", "", "openrouter"},
		{"GROQ_API_KEY", "", "groq"},
		{"GROK_API_KEY", "", "xai"},
		{"PPLX_API_KEY", "", "perplexity"},
		{"K8S_TOKEN", "", "kubernetes"},
		{"machine github.com.password", "", "github"},
		{"machine registry.npmjs.org.password", "", "npm"},
		{"machine git.eu-west-1.amazonaws.com.password", "", "aws"},
		{"DB_PASSWORD", "npm", "npm"},
		{"DB_PASSWORD", "", "unknown"},
	} {
		tok := mustInspect(t, shapeless(), classify.Hint{Key: tc.key, Provider: tc.hint})
		if tok.Provider != tc.want {
			t.Errorf("%s with hint %q: provider %s, want %s", tc.key, tc.hint, tok.Provider, tc.want)
		}
	}
}

func TestClassComesFromKeyWordsThenFromTheHint(t *testing.T) {
	for _, tc := range []struct {
		key  string
		hint finding.Class
		want finding.Class
		base int
	}{
		{"refresh_token", "", finding.ClassOAuthToken, 3},
		{"bearer", "", finding.ClassOAuthToken, 2},
		{"SESSION_TOKEN", "", finding.ClassOAuthToken, 2},
		{"OAUTH_TOKEN", finding.ClassMCPEnv, finding.ClassOAuthToken, 2},
		{"oauth2Token", "", finding.ClassOAuthToken, 2},
		{"id_token", "", finding.ClassOAuthToken, 2},
		{"GITEA_PAT", "", finding.ClassPAT, 2},
		{"PERSONAL_ACCESS_TOKEN", "", finding.ClassPAT, 2},
		{"DB_PASSWORD", finding.ClassMCPEnv, finding.ClassMCPEnv, 2},
		{"DB_PASSWORD", "", finding.ClassAPIKey, 2},
	} {
		tok := mustInspect(t, shapeless(), classify.Hint{Key: tc.key, Class: tc.hint})
		if tok.Class != tc.want || tok.Base != tc.base || tok.Rule != "generic-secret" {
			t.Errorf("%s with hint %q: %s, %s, base %d; want generic-secret, %s, base %d",
				tc.key, tc.hint, tok.Rule, tok.Class, tok.Base, tc.want, tc.base)
		}
	}
}
