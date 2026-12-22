// SPDX-License-Identifier: Apache-2.0

package classify_test

import (
	"testing"

	"github.com/alexremn/tokencensus/internal/classify"
)

func TestWordsForAnEnvironmentOrAnEncodingDoNotHideASecret(t *testing.T) {
	for _, key := range []string{
		"MISTRAL_API_KEY_PRD", "API_KEY_STG", "API_KEY_QA", "DB_PASSWORD_UAT", "API_KEY_SANDBOX", "ENCRYPTION_KEY_BASE64",
		"SIGNING_KEY_HEX", "JWT_SECRET_B64", "OPENAI_API_KEY_PERSONAL", "SECRET_KEY_PREVIOUS", "apiKeyStage",
	} {
		if tok, ok := inspect(plain, classify.Hint{Key: key}); !ok || tok.Rule != "generic-secret" || tok.Base != 2 {
			t.Errorf("%s: reported %v as %q, base %d", key, ok, tok.Rule, tok.Base)
		}
	}
	for _, key := range []string{"PUBLIC_KEY_BASE64", "TOKEN_URL_PRD", "RECAPTCHA_SITE_KEY_QA", "KMS_KEY_STG"} {
		for shape, value := range randomValues(300) {
			if tok, ok := inspect(value, classify.Hint{Key: key}); ok {
				t.Errorf("%s, %s: reported as %s", key, shape, tok.Rule)
			}
		}
	}
}

func TestANameInThePluralIsASecretsWhenItsValueLooksRandom(t *testing.T) {
	for _, key := range []string{
		"MISTRAL_API_KEYS", "API_KEYS", "apiKeys", "AUTH_TOKENS", "TOKENS", "SECRETS", "PASSWORDS", "ACCESS_KEYS", "API_KEYS_PROD", "OPENAI_KEYS",
	} {
		for shape, value := range randomValues(310) {
			for name, value := range map[string]string{"one": value, "two": value + "," + body(311, alnum, 32)} {
				if tok, ok := inspect(value, classify.Hint{Key: key}); !ok || tok.Rule != "generic-secret" || tok.Base != 2 {
					t.Errorf("%s, %s %s: reported %v as %q, base %d", key, name, shape, ok, tok.Rule, tok.Base)
				}
			}
		}
		for _, value := range []string{
			"read,write,admin", "vault-production", "<|endoftext|>", "128000000", "alice-and-bob",
			uuid(313), "projects/acme-1a2b3c/secrets/v3/db-9f8e7d/2026/12/19", "sha256:" + body(314, "0123456789abcdef", 64),
			"pk_" + "test_" + body(315, alnum, 40), "sb_publishable_" + body(316, urlSafe, 22) + "_" + body(317, alnum, 8),
		} {
			if tok, ok := inspect(value, classify.Hint{Key: key}); ok {
				t.Errorf("%s=%s: reported as %s", key, value, tok.Rule)
			}
		}
	}
	if tok, ok := inspect(body(312, alnum, 32), classify.Hint{Key: "CACHE_KEYS"}); !ok || tok.Rule != "possible-secret" {
		t.Errorf("CACHE_KEYS: reported %v as %q", ok, tok.Rule)
	}
}

func TestASecretsNameWithMoreWordsBehindItIsAPossibleSecret(t *testing.T) {
	const why = "random-looking value under a name that has the name of a secret in it"
	for _, key := range []string{
		"API_KEY_ALICE", "MISTRAL_API_KEY_TEAM_A", "apiKeyBilling", "GITHUB_TOKEN_DEPLOY_BOT", "DB_PASSWORD_REPLICA", "API_KEYS_ALICE",
		"CLIENT_SECRET_ACME", "DB_CREDS_ALICE", "DB_PASSWORD_OWNER", "OPENAI_KEY_ALICE", "AZURE_OPENAI_KEY_EAST",
	} {
		for shape, value := range randomValues(320) {
			tok, ok := inspect(value, classify.Hint{Key: key})
			if !ok || tok.Rule != "possible-secret" || tok.Base != 1 || tok.Why != why {
				t.Errorf("%s, %s: reported %v as %q, base %d, %s", key, shape, ok, tok.Rule, tok.Base, tok.Why)
			}
		}
		for _, value := range []string{plain, "production", "users/2026/12/19/report-7.csv", uuid(321)} {
			if tok, ok := inspect(value, classify.Hint{Key: key}); ok {
				t.Errorf("%s=%s: reported as %s", key, value, tok.Rule)
			}
		}
	}
	tok, ok := inspect(body(322, alnum+"+/", 40), classify.Hint{Key: "AWS_SECRET_ACCESS_KEY_ALICE"})
	if !ok || tok.Rule != "aws-secret-access-key" {
		t.Errorf("the AWS key of Alice: reported %v as %q", ok, tok.Rule)
	}
}

func TestWhatANameSaysAboutASecretIsNoSecretWhateverItsValue(t *testing.T) {
	for _, key := range []string{
		"API_KEY_ID", "AWS_ACCESS_KEY_ID", "API_KEY_ID_ALICE", "apiKeyId", "ACCESS_TOKEN_IDS", "SECRET_NAME", "SECRET_ARN", "SECRET_VERSION",
		"API_KEY_NAME", "API_KEY_HEADER", "API_KEY_HASH", "PASSWORD_HASH", "PASSWORD_SALT", "TOKEN_SHA256", "API_KEY_SHA256_PROD",
		"TOKEN_FINGERPRINT", "API_KEYS_FILE", "TOKEN_EXPIRY", "TOKENS_PER_MINUTE", "MAX_TOKENS_LIMIT", "TOKEN_ADDRESS", "USDC_TOKEN_CONTRACT",
		"API_KEYS_TABLE", "SECRETS_BUCKET", "TOKEN_MINT", "TWILIO_API_KEY_SID", "JWT_SECRET_KID", "API_KEY_UUID", "SIGNING_KEY_PUB", "SIGNING_KEY_CERT",
		"ADMIN_PASSWORD_BCRYPT", "TOKEN_AUDIENCE", "TOKEN_ISSUER", "PASSWORD_RESET_TEMPLATE", "apiKeyHelper", "bearer_token_env_var",
		"TOKEN_ENDPOINT_AUTH_METHOD", "AUTH_GOOGLE_CLIENT", "PASS_THROUGH", "KMS_KEY_ALICE", "PUBLIC_API_KEY_ALICE",
	} {
		for shape, value := range randomValues(330) {
			if tok, ok := inspect(value, classify.Hint{Key: key}); ok {
				t.Errorf("%s, %s: reported as %s", key, shape, tok.Rule)
			}
		}
	}
}

// Such names also list the ids of keys, or the "tokens" of a blockchain.
func TestAListOfIdentifiersIsNoSecret(t *testing.T) {
	const hex = "0123456789abcdef"
	address := func(seed uint64) string { return "0x" + body(seed, hex, 40) }
	for _, key := range []string{"API_KEYS", "SUPPORTED_TOKENS", "API_KEY_LIST"} {
		for _, value := range []string{
			address(400), address(401) + "," + address(402), uuid(403) + "," + uuid(404), `["` + uuid(405) + `","` + uuid(406) + `"]`,
			"USDC:" + address(412) + ",DAI:" + address(413), "USDC=" + address(414) + ", DAI=" + address(415), "1:" + address(416) + "|" + address(417),
			"alice:" + uuid(418), "sha256:" + body(419, hex, 64),
		} {
			if tok, ok := inspect(value, classify.Hint{Key: key}); ok {
				t.Errorf("%s: a list of identifiers is reported as %s", key, tok.Rule)
			}
		}
		for _, value := range []string{
			"0x" + body(407, hex, 64), uuid(408) + "," + body(409, alnum, 40), body(410, alnum, 40) + "," + body(411, alnum, 40),
			body(420, alnum, 40) + ", " + body(421, alnum, 40), `["` + body(422, alnum, 40) + `", "` + body(423, alnum, 40) + `"]`,
			"alice:" + body(424, alnum, 40) + ",bob:" + body(425, alnum, 40), "alice=" + body(426, alnum, 40),
		} {
			if _, ok := inspect(value, classify.Hint{Key: key}); !ok {
				t.Errorf("%s: a list with a secret is not reported", key)
			}
		}
	}
}

func TestAVendorsKeyIsASecretWhateverElseItsNameSays(t *testing.T) {
	for _, key := range []string{"AWS_KMS_KEY", "GITHUB_KMS_KEY", "SITE_OPENAI_KEY", "POSTHOG_OPENAI_KEY", "ANON_GITHUB_KEY"} {
		if tok, ok := inspect(plain, classify.Hint{Key: key}); !ok || tok.Rule != "generic-secret" {
			t.Errorf("%s: reported %v as %q", key, ok, tok.Rule)
		}
	}
}

func TestNewerTokensAreFoundWhole(t *testing.T) {
	const tail = ".01.1a2b3c4d5"
	for _, tc := range []struct{ name, token, rest string }{
		{"routable GitLab runner token", "glrt-t3_" + body(340, urlSafe, 40), tail},
		{"GitLab job token in the form of a JWT", "glcbt-", jwt(`{"jti":"` + body(341, alnum, 30) + `"}`)},
		{"escaped Slack cookie", "xoxd-" + body(342, alnum, 24), "%2B" + body(343, alnum, 24) + "%3D"},
	} {
		whole := mustInspect(t, tc.token+tc.rest, classify.Hint{PatternOnly: true})
		other := mustInspect(t, tc.token+tc.rest[:len(tc.rest)-4]+"WXYZ", classify.Hint{PatternOnly: true})
		if whole.Fingerprint == other.Fingerprint {
			t.Errorf("%s: two tokens that differ at their end have one fingerprint", tc.name)
		}
		inText := mustInspect(t, "it was "+tc.token+tc.rest+".", classify.Hint{PatternOnly: true})
		if whole.Fingerprint != inText.Fingerprint {
			t.Errorf("%s: the end of a sentence changes the fingerprint", tc.name)
		}
		if label := classify.Label("old " + tc.token + tc.rest + " x"); leaks(label, tc.rest) || leaks(label, tc.token[6:]) {
			t.Errorf("%s: a name shows a part of it", tc.name)
		}
	}
}

func TestTextBehindADotDoesNotMakeATokenAPlaceholder(t *testing.T) {
	for _, prefix := range []string{"glrt-", "glpat-", "glptt-"} {
		if _, ok := inspect(prefix+body(370, urlSafe, 27)+".example", classify.Hint{PatternOnly: true}); !ok {
			t.Errorf("%s: not reported", prefix)
		}
	}
}

func TestAGoogleAuthorizationKeyIsNeverPublicByDesign(t *testing.T) {
	key := "AQ.Ab" + body(350, urlSafe, 48)
	if tok, ok := inspect(key, classify.Hint{Key: "NEXT_PUBLIC_FIREBASE_API_KEY"}); !ok || tok.Rule != "google-api-key" {
		t.Errorf("reported %v as %q", ok, tok.Rule)
	}
}

func TestTextThatOnlyResemblesANewerTokenIsNone(t *testing.T) {
	for _, text := range []string{
		"FAQ.About-the-new-pricing-model-for-teams-and-more-things", "AQ.Ab" + body(351, urlSafe, 12),
		"ABSK" + body(352, alnum, 120), "xapp-1-" + "example-token-of-an-app-in-the-docs", "xoxc-short-one",
		"glagent-" + "configuration", "glft-" + "xxxxxxxxxxxxxxxxxxxxxxxx", "bedrock-api-key-" + "rotation-runbook-for-the-team",
	} {
		if tok, ok := inspect(text, classify.Hint{PatternOnly: true}); ok {
			t.Errorf("%s: reported as %s", text, tok.Rule)
		}
	}
}
