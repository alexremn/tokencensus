// SPDX-License-Identifier: Apache-2.0

package classify_test

import (
	"strings"
	"testing"

	"github.com/alexremn/tokencensus/internal/classify"
)

// plain is a short secret without any known shape.
const plain = "Xk29fjq0pLmz"

func googleKey() string { return "AIza" + body(110, urlSafe, 35) }

func TestQualifiersAfterASecretWordDoNotHideIt(t *testing.T) {
	for key, provider := range map[string]string{
		"SMTP_PASS": "unknown", "DB_PASS": "unknown", "WP_APP_PASS": "unknown", "dbPass": "unknown",
		"AWS_BEARER_TOKEN_BEDROCK": "aws", "BEDROCK_API_KEY": "aws", "DOTENV_PRIVATE_KEY_PRODUCTION": "unknown",
		"API_KEY_OPENAI": "openai", "KEY_OPENAI": "openai", "GITHUB_TOKEN_READONLY": "github",
		"SESSION_SECRET_DEVELOPMENT": "unknown", "SECRET_KEY_STRIPE_LIVE": "stripe", "TOKEN_GITHUB_2": "github",
		"AMAZON_ADS_CLIENT_SECRET": "unknown", "AMAZON_KEY": "unknown", "AMAZON_AWS_KEY": "aws", "API_KEY_AMAZON": "unknown",
		"AZURE_OPENAI_API_KEY": "unknown", "AZURE_KEY": "unknown", "API_KEY_AZURE": "unknown",
		"AWS_COGNITO_CLIENT_SECRET": "aws",
	} {
		tok, ok := inspect(plain, classify.Hint{Key: key})
		if !ok || tok.Provider != provider || tok.Rule != "generic-secret" {
			t.Errorf("%s: reported %v as %s of %s, want generic-secret of %s", key, ok, tok.Rule, tok.Provider, provider)
		}
	}
}

func TestNamesThatOnlyMentionASecretWordAreNotSecrets(t *testing.T) {
	for _, key := range []string{
		"TOKEN_URL", "SECRET_NAME", "API_KEY_HEADER", "PASSWORD_MIN_LENGTH", "TOKEN_TTL", "DOTENV_PUBLIC_KEY",
		"PASS_THROUGH", "BYPASS", "COMPASS", "TOKEN_ENDPOINT_AUTH_METHOD", "OPENAI", "AWS_PRODUCTION", "PRODUCTION",
		"OPENAI_MODEL", "PASS_COUNT", "AZURE_REGION",
	} {
		if tok, ok := inspect(plain, classify.Hint{Key: key}); ok {
			t.Errorf("%s: reported as %s", key, tok.Rule)
		}
	}
}

// randomValues are made-up keys of the shapes that services hand out.
func randomValues(seed uint64) map[string]string {
	const hex = "0123456789abcdef"
	return map[string]string{
		"32 characters": body(seed, alnum, 32),
		"hex":           body(seed, hex, 32),
		"base36":        body(seed, lower+digits, 32),
		"sk-":           "sk-" + body(seed, lower+digits, 32),
		"dotted":        "SG." + body(seed, urlSafe, 22) + "." + body(seed+1, urlSafe, 43),
		"with a lead":   "sb_secret_" + body(seed, urlSafe, 22) + "_" + body(seed+1, alnum, 8),
		"base64":        body(seed, alnum+"+/", 43) + "=",
	}
}

func TestARandomValueMakesAnyOtherKeyNameASecret(t *testing.T) {
	for _, key := range []string{
		"MISTRAL_KEY", "SUPABASE_KEY", "SUPABASE_SERVICE_ROLE_KEY", "SENDGRID_KEY", "DATADOG_KEY", "DEEPSEEK_KEY",
		"RESEND_KEY", "MAILGUN_KEY", "COHERE_KEY", "TAVILY_KEY", "PINECONE_KEY", "LANGSMITH_KEY", "HONEYCOMB_KEY",
		"HEROKU_KEY", "CLOUDFLARE_GLOBAL_KEY", "WEBHOOK_KEY", "COOKIE_KEY", "mistralKey", "MISTRAL_KEY_PROD",
		"KEY", "key", "COSMOS_PRIMARY_KEY", "SECONDARY_KEY", "PAGERDUTY_ROUTING_KEY", "OBJECT_STORAGE_KEY",
		"ALGOLIA_SEARCH_KEY", "CACHE_KEY", "SORT_KEY", "PARTITION_KEY", "DEPLOYMENT_FILE_KEY", "S3_HOST_KEY",
	} {
		for shape, value := range randomValues(160) {
			tok, ok := inspect(value, classify.Hint{Key: key})
			if !ok || tok.Rule != "possible-secret" || tok.Base != 1 || tok.Provider != "unknown" {
				t.Errorf("%s, %s: reported %v as %q of %q, base %d", key, shape, ok, tok.Rule, tok.Provider, tok.Base)
			}
		}
	}
}

func TestAPlaceForCredentialsMakesAKeyMoreThanAPossibleSecret(t *testing.T) {
	tok := mustInspect(t, body(161, alnum, 32), classify.Hint{Key: "key", Known: true})
	if tok.Rule != "generic-secret" || tok.Base != 2 {
		t.Errorf("reported as %s, base %d", tok.Rule, tok.Base)
	}
}

// uuid returns a made-up identifier.
func uuid(seed uint64) string {
	h := body(seed, "0123456789abcdef", 32)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func TestAnIdentifierOrAPublicValueUnderAnyOtherKeyNameIsNoSecret(t *testing.T) {
	const hex, base64 = "0123456789abcdef", alnum + "+/"
	for shape, value := range map[string]string{
		"UUID":                       uuid(180),
		"UUID in capitals":           strings.ToUpper(uuid(181)),
		"path with a UUID":           "uploads/2026/12/19/" + uuid(182) + ".png",
		"path with a digest":         "exports/" + body(183, hex, 32),
		"path with a random name":    "files/v2-" + body(184, alnum, 32),
		"image digest":               "sha256:" + body(185, hex, 64),
		"SSH fingerprint":            "SHA256:" + body(186, base64, 43),
		"SSH host key":               "AAAAC3NzaC1lZDI1NTE5AAAAI" + body(187, base64, 43),
		"age recipient":              "age1" + body(188, "qpzry9x8gf2tvdw0s3jn54khce6mua7l", 58),
		"Mapbox public token":        "pk.eyJ" + body(189, alnum, 60) + "." + body(190, alnum, 22),
		"Clerk publishable key":      "pk_test_" + body(191, alnum, 40),
		"Stripe publishable key":     "pk_live_" + body(192, alnum, 40),
		"Supabase's publishable key": "sb_publishable_" + body(171, urlSafe, 22) + "_" + body(172, alnum, 8),
	} {
		for _, key := range []string{"MAPBOX_KEY", "VITE_CLERK_KEY", "PRIMARY_KEY", "cacheKey", "KEY"} {
			if tok, ok := inspect(value, classify.Hint{Key: key}); ok {
				t.Errorf("%s, %s: reported as %s", key, shape, tok.Rule)
			}
		}
		if _, ok := inspect(value, classify.Hint{Key: "MY_PASSWORD"}); !ok {
			t.Errorf("%s: not reported under the name of a password", shape)
		}
	}
}

// ClickUp and Klaviyo document "pk_" as the prefix of their personal tokens and
// private keys, so it does not say that a key is public, as it does at Stripe.
func TestASecretThatResemblesAPublicValueIsReported(t *testing.T) {
	for shape, value := range map[string]string{
		"ClickUp personal token":  "pk_" + body(193, digits, 8) + "_" + body(194, upper+digits, 32),
		"Klaviyo private key":     "pk_" + body(195, "0123456789abcdef", 34),
		"Datadog key":             body(196, "0123456789abcdef", 32),
		"Mapbox secret token":     "sk.eyJ" + body(197, alnum, 60) + "." + body(198, alnum, 22),
		"fal key":                 uuid(199) + ":" + body(200, "0123456789abcdef", 32),
		"Firebase server key":     "AAAA" + body(201, urlSafe, 7) + ":APA91b" + body(202, urlSafe, 134),
		"base64 with slashes":     body(203, alnum, 14) + "/" + body(204, alnum, 14) + "/" + body(205, alnum, 13) + "=",
		"base64 without its sign": body(206, alnum, 22) + "/" + body(207, alnum, 20),
	} {
		if tok, ok := inspect(value, classify.Hint{Key: "VENDOR_KEY"}); !ok || tok.Rule != "possible-secret" {
			t.Errorf("%s: reported %v as %q", shape, ok, tok.Rule)
		}
	}
}

// A value that fails the test of randomness by chance is a silent miss.
func TestFewRandomValuesUnderAnyOtherKeyNameAreDropped(t *testing.T) {
	const seeds = 2000
	dropped := map[string]int{}
	for seed := range uint64(seeds) {
		for shape, value := range randomValues(1000 + 2*seed) {
			if _, ok := inspect(value, classify.Hint{Key: "MISTRAL_KEY"}); !ok {
				dropped[shape]++
			}
		}
	}
	for shape, n := range dropped {
		if n > seeds/50 {
			t.Errorf("%s: %d of %d are dropped, want at most 1 in 50", shape, n, seeds)
		}
	}
}

func TestKeysThatAreNoSecretsStayQuietWhateverTheirValue(t *testing.T) {
	for _, key := range []string{
		"PUBLIC_KEY", "JWT_PUBLIC_KEY", "STRIPE_PUBLISHABLE_KEY", "SUPABASE_ANON_KEY", "supabaseAnonKey",
		"MISTRAL_KEY_ID", "KMS_KEY", "KMS_KEY_ID", "IDEMPOTENCY_KEY", "RECAPTCHA_SITE_KEY", "TURNSTILE_SITEKEY",
		"POSTHOG_KEY", "SENTRY_KEY", "KEY_PREFIX", "MISTRAL_KEY_FILE", "MONKEY", "HOTKEY",
	} {
		for shape, value := range randomValues(170) {
			if tok, ok := inspect(value, classify.Hint{Key: key}); ok {
				t.Errorf("%s, %s: reported as %s", key, shape, tok.Rule)
			}
		}
	}
}

func TestAReadableValueUnderAnyOtherKeyNameIsNoSecret(t *testing.T) {
	for _, value := range []string{
		"production", "my-app-cache-v2", "eu-west-1-prod-key-2", "k8s-prod-eu1-build-2026-12-19", "userProfileCacheKeyV2",
		"My-App-Prod-Key-Version-2", "ctrl+shift+p", "users/2026/12/19/report-7.csv", "projects/p1/locations/global/keyRings/r1",
		"com.acme.app.settings.v3", "12345678901234567890", "2026-12-19T21:04:02Z", "v1.27.5-linux-amd64", "node18-npm9-cache",
		"AbCdEfGhIjKlMnOpQrStUv", "short1a2b3c", "/home/me/.ssh/id_ed25519", "~/.ssh/id_rsa_2", "keys/service.pem",
		"https://keys.acme.io/v1/0a1b2c3d4e5f6a7b8c9d", "${MISTRAL}", "20261219T210402Z",
	} {
		for _, key := range []string{"MISTRAL_KEY", "KEY", "CACHE_KEY", "S3_OBJECT_KEY", "USERS_PRIMARY_KEY"} {
			if tok, ok := inspect(value, classify.Hint{Key: key}); ok {
				t.Errorf("%s=%s: reported as %s", key, value, tok.Rule)
			}
		}
	}
}

func TestShortWordsForASecretAreKnown(t *testing.T) {
	for _, key := range []string{"DB_PW", "dbPw", "ADMIN_PASSCODE", "GIT_CREDS"} {
		if _, ok := inspect(plain, classify.Hint{Key: key}); !ok {
			t.Errorf("%s: not reported", key)
		}
	}
	for _, key := range []string{"SHOW_PW", "SHOW_PASSWORD"} {
		if tok, ok := inspect("disabled", classify.Hint{Key: key}); !ok || tok.Rule != "generic-secret" || tok.Base != 2 {
			t.Errorf("%s: reported %v as %q, want both alike", key, ok, tok.Rule)
		}
	}
	if tok, ok := inspect("workload-identity", classify.Hint{Key: "GCP_CREDS"}); ok {
		t.Errorf("a way to log in is reported as %s", tok.Rule)
	}
}

func TestAuthenticationModesAreNotSecrets(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"MAIL_AUTH", "CRAM-MD5"}, {"DB_AUTH", "scram-sha-256"}, {"DB_AUTH", "SCRAM-SHA-256" + "-PLUS"},
		{"REQUIRE_AUTH", "required"}, {"GIT_CREDENTIAL", "osxkeychain"}, {"auth", "oauth-device-flow"},
		{"credentials", "same-origin"}, {"auth", "client_secret_basic"}, {"auth", "private_key_jwt"},
		{"auth", "bearer-token"}, {"AUTH_AWS", "anonymous"},
		{"APP_AUTH", "service_account"}, {"GOOGLE_AUTH", "application_default"}, {"GRANT_AUTH", "authorization_code"},
		{"AZURE_AUTH", "managed-identity"}, {"GKE_AUTH", "workload_identity"}, {"MCP_AUTH", "api_key_header"},
		{"VAULT_AUTH", "username_password"}, {"S3_AUTH", "AWS4-HMAC-SHA256"},
		{"K8S_AUTH", "in-cluster"}, {"AWS_AUTH", "instance-profile"}, {"AWS_AUTH", "instance_role"}, {"GCP_AUTH", "workload-identity-federation"},
		{"K8S_AUTH", "in_cluster_config"},
		{"url", "https://db.internal/?auth=scram-sha-256"},
	} {
		if tok, ok := inspect(tc.value, classify.Hint{Key: tc.key}); ok {
			t.Errorf("%s=%s: reported as %s", tc.key, tc.value, tok.Rule)
		}
	}
}

func TestSecretsUnderAuthenticationNamesAreFound(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"REDIS_AUTH", plain}, {"CHROMA_AUTH_CREDENTIALS", "difyai123456"}, {"BASIC_AUTH", "deploy:" + plain},
		{"BASIC_AUTH", "admin:password"}, {"BASIC_AUTH", "user:password"}, {"BASIC_AUTH", "oauth2:" + plain},
		// A colon separates a user from a password, even when both are such words.
		{"BASIC_AUTH", "client:secret"}, {"BASIC_AUTH", "username:password"},
		{"BASIC_AUTH", "service:" + plain}, {"BASIC_AUTH", "admin-" + plain},
		{"_auth", body(111, alnum, 24)}, {"AUTH", "token-" + plain}, {"AUTH", "sha256:" + plain},
		{"credentials", "correct-horse-battery"}, {"AUTH", "default1"}, {"Authorization", "Basic " + body(112, alnum, 24)},
		{"url", "https://db.internal/?auth=" + plain},
		// The vocabulary belongs to names of a mode, not to names of a secret.
		{"DB_PASSWORD", "oauth-token"}, {"API_TOKEN", "secret-token"},
	} {
		if _, ok := inspect(tc.value, classify.Hint{Key: tc.key}); !ok {
			t.Errorf("%s: a value of %d bytes is not reported", tc.key, len(tc.value))
		}
	}
}

func TestKeysThatArePublicByDesignAreNotFindings(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"NEXT_PUBLIC_FIREBASE_API_KEY", googleKey()},
		{"NEXT_PUBLIC_GOOGLE_MAPS_API_KEY", googleKey()},
		{"NEXT_PUBLIC_SUPABASE_ANON_KEY", jwt(`{"role":"anon","exp":2000000000}`)},
		{"NEXT_PUBLIC_SUPABASE_ANON_KEY", jwt(`{"iss":"supabase"}`)},
		{"supabaseAnonKey", jwt(`{"role":"anon"}`)},
		{"SUPABASE_PUBLISHABLE_KEY", jwt(`{"role":"anon"}`)},
	} {
		for _, h := range []classify.Hint{{Key: tc.key}, {Key: tc.key, PatternOnly: true}} {
			if tok, ok := inspect(tc.value, h); ok {
				t.Errorf("%s, pattern only %v: reported as %s", tc.key, h.PatternOnly, tok.Rule)
			}
		}
	}
}

func TestSecretsWithAPublicNameAreStillFound(t *testing.T) {
	for _, tc := range []struct{ key, value, rule string }{
		{"NEXT_PUBLIC_OPENAI_API_KEY", "sk-proj-" + body(113, urlSafe, 40), "openai-api-key"},
		{"FIREBASE_API_KEY", googleKey(), "google-api-key"},
		{"GOOGLE_MAPS_API_KEY", googleKey(), "google-api-key"},
		{"NEXT_PUBLIC_GEMINI_API_KEY", googleKey(), "google-api-key"},
		{"NEXT_PUBLIC_GOOGLE_API_KEY", googleKey(), "google-api-key"},
		{"NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY", jwt(`{"role":"service_role"}`), "jwt"},
		{"VITE_PUBLIC_TOKEN", jwt(`{"iss":"login"}`), "jwt"},
		// The wrong key behind the public name bypasses every row-level rule.
		{"NEXT_PUBLIC_SUPABASE_ANON_KEY", jwt(`{"iss":"supabase","role":"service_role"}`), "jwt"},
		// The public key does not hide what stands next to it.
		{"NEXT_PUBLIC_FIREBASE_CONFIG", googleKey() + "," + "npm_" + body(114, alnum, 36), "npm-token"},
		{"NEXT_PUBLIC_FIREBASE_CONFIG", googleKey() + "," + jwt(`{"iss":"login"}`), "jwt"},
		{"NEXT_PUBLIC_FIREBASE_SUPABASE_ANON", jwt(`{"role":"anon"}`) + "," + jwt(`{"role":"service_role"}`), "jwt"},
	} {
		for _, only := range []bool{false, true} {
			tok, ok := inspect(tc.value, classify.Hint{Key: tc.key, PatternOnly: only})
			if !ok || tok.Rule != tc.rule {
				t.Errorf("%s, pattern only %v: reported %v as %q, want %s", tc.key, only, ok, tok.Rule, tc.rule)
			}
		}
	}
}

func TestADefaultPasswordOfALocalServiceIsNoSecret(t *testing.T) {
	for _, value := range []string{
		"postgres://postgres:postgres@localhost/x", "postgres://postgres:postgres@LOCALHOST:5432/x",
		"postgres://postgres:postgres@127.0.0.1/x", "postgres://postgres:postgres@127.8.9.1:5432/x",
		"postgres://postgres:postgres@[::1]:5432/x", "postgres://postgres:postgres@db:5432/x", "jdbc:postgresql://postgres:postgres@db/x",
	} {
		for _, h := range []classify.Hint{{Key: "DATABASE_URL"}, {Known: true}} {
			if tok, ok := inspect(value, h); ok {
				t.Errorf("%s: reported as %s", value, tok.Rule)
			}
		}
	}
	for name, value := range map[string]string{
		"public host":           "postgres://postgres:postgres@db.acme.io/x",
		"host like a local one": "postgres://postgres:postgres@localhost.acme.io/x",
		"private address":       "postgres://postgres:postgres@10.0.0.5/x",
		"any address":           "postgres://postgres:postgres@0.0.0.0/x",
		"IPv6 address":          "postgres://postgres:postgres@[2001:db8::1]/x",
		"IPv6 with a zone":      "postgres://postgres:postgres@[fe80::1%25eth0]/x",
		"host given as integer": "postgres://postgres:postgres@3232235777/x",
		"no host":               "postgres://postgres:postgres@/x",
		"another password":      "postgres://postgres:" + plain + "@localhost/x",
		"another case":          "postgres://postgres:Postgres@localhost/x",
		"no user":               "redis://:" + plain + "@localhost/0",
		"a secret in the query": "postgres://postgres:postgres@localhost/x?api_key=" + plain,
	} {
		if tok, ok := inspect(value, classify.Hint{Key: "DATABASE_URL"}); !ok || tok.Rule != "url-credential" {
			t.Errorf("%s: reported %v as %q", name, ok, tok.Rule)
		}
	}
}

func TestAValueThatRepeatsItsKeyNameIsNoSecret(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"POSTGRES_PASSWORD", "postgres"}, {"API_KEY", "api-key"}, {"API_KEY", "API_KEY"}, {"apiKey", "apiKey"},
		{"MY_SERVICE_TOKEN", "my.service"}, {"url", "https://h.acme.io/?postgres_token=postgres"},
	} {
		if tok, ok := inspect(tc.value, classify.Hint{Key: tc.key}); ok {
			t.Errorf("%s=%s: reported as %s", tc.key, tc.value, tok.Rule)
		}
	}
	for _, tc := range []struct{ key, value string }{
		{"API_KEY", "test-api-key"}, {"POSTGRES_PASSWORD", "postgres1"}, {"POSTGRES_PASSWORD", "postgres-2026"},
		{"POSTGRES_PASSWORD", "Postgres!#%"}, {"POSTGRES_PASSWORD", "postgres:postgres"}, {"DB_PASSWORD", "!@#$%^&*()"},
		{"DB_PASSWORD", "пароль-и-ключ"}, {"DB_PASSWORD", "passwordé"}, {"DB_PASSWORD_2", "db2-password"},
		{"PGPASSWORD", "postgres"},
		// A weak secret, but one that services accept: it opens what it protects.
		{"JWT_SECRET", "jwt-secret"}, {"ADMIN_PASSWORD", "admin-password"}, {"MYSQL_ROOT_PASSWORD", "root-password"},
		{"MY_SERVICE_TOKEN", "service.token"}, {"url", "https://h.acme.io/?access_token=access_token"},
	} {
		if _, ok := inspect(tc.value, classify.Hint{Key: tc.key}); !ok {
			t.Errorf("%s=%s: not reported", tc.key, tc.value)
		}
	}
	if _, ok := inspect("postgres", classify.Hint{Key: "POSTGRES_PASSWORD", Known: true}); !ok {
		t.Error("a value whose place in the file says that it is a secret is not reported")
	}
}

func TestASecretWordOutweighsAPublicName(t *testing.T) {
	for _, key := range []string{
		"NEXT_PUBLIC_API_SECRET", "VITE_PUBLIC_STRIPE_SECRET_KEY", "NEXT_PUBLIC_DB_PASSWORD", "PUBLIC_SMTP_PASS",
		"NEXT_PUBLIC_PRIVATE_KEY", "STRIPE_PUBLISHABLE_SECRET", "PGPASSWORD",
		"NEXT_PUBLIC_DB_PWD", "NEXT_PUBLIC_DB_PASSWD", "PUBLIC_PASSPHRASE", "NEXT_PUBLIC_CREDENTIAL", "NEXT_PUBLIC_CREDENTIALS",
	} {
		if _, ok := inspect(plain, classify.Hint{Key: key}); !ok {
			t.Errorf("%s: not reported", key)
		}
	}
	for _, key := range []string{
		"NEXT_PUBLIC_API_KEY", "NEXT_PUBLIC_MAPBOX_TOKEN", "JWT_PUBLIC_KEY", "GITHUB_SECRET_PUBLIC_KEY", "GITHUB_SECRET_PUBLIC_KEY_2",
		"STRIPE_SECRET_PUBLISHABLE_KEY", "AWS_PRIVATE_CA_PUBLIC_KEY", "GITHUB_CREDENTIALS_PUBLIC_KEY", "NEXT_PUBLIC_PASSWORD_MIN_LENGTH", "PGPASSFILE",
	} {
		if tok, ok := inspect(plain, classify.Hint{Key: key}); ok {
			t.Errorf("%s: reported as %s", key, tok.Rule)
		}
	}
}

func TestADroppedKeyDoesNotHideTheOtherCredentialOfItsURL(t *testing.T) {
	anon, placeholder := jwt(`{"role":"anon"}`), "AIza"+strings.Repeat("x", 35)
	want := mustInspect(t, plain, classify.Hint{Key: "API_KEY"}).Fingerprint
	for name, tc := range map[string]struct {
		key, value string
		found      bool
	}{
		"password and public Google key":  {"NEXT_PUBLIC_FIREBASE_URL", "https://u:" + plain + "@h/?key=" + googleKey(), true},
		"password and anon key":           {"SUPABASE_ANON_URL", "postgres://u:" + plain + "@h/?apikey=" + anon, true},
		"password and placeholder":        {"API_URL", "https://u:" + plain + "@h/?key=" + placeholder, true},
		"anon key before a secret":        {"SUPABASE_ANON_URL", "https://h/?apikey=" + anon + "&token=" + plain, true},
		"only an anon key":                {"SUPABASE_ANON_URL", "https://h/?apikey=" + anon, false},
		"anon key as the password":        {"SUPABASE_ANON_URL", "https://u:" + anon + "@h/", false},
		"anon key as an unparsed one":     {"SUPABASE_ANON_URL", "https://u:" + anon + "@tcp(h:1)/", false},
		"placeholder as the password":     {"API_URL", "https://u:" + placeholder + "@h/", false},
		"placeholder as a password field": {"DB_URL", "sqlserver://h;password=" + placeholder, false},
	} {
		tok, ok := inspect(tc.value, classify.Hint{Key: tc.key})
		if ok != tc.found || ok && (tok.Rule != "url-credential" || tok.Fingerprint != want) {
			t.Errorf("%s: reported %v as %q, or another part of the URL was taken", name, ok, tok.Rule)
		}
	}
}

func TestTheDocumentationJWTIsAPlaceholder(t *testing.T) {
	sample := jwt(`{"sub":"1234567890","name":"John Doe","iat":1516239022}`)
	for _, h := range []classify.Hint{{Key: "API_TOKEN"}, {Known: true}, {PatternOnly: true}, {}} {
		if _, ok := inspect("Bearer "+sample, h); ok {
			t.Errorf("hint %+v: reported", h)
		}
	}
	for _, claims := range []string{
		`{"sub":"1234567890","name":"John Roe"}`, `{"sub":"1234567890","iss":"login"}`, `{"sub":"1234567890"}`,
		`{"iss":"login","sub":"1234567890","name":"John Doe"}`, `{"sub":"1234567891","name":"x"}`, `{"sub":"12345678901","name":"x"}`, `{"iss":"login"}`,
	} {
		if _, ok := inspect(jwt(claims), classify.Hint{}); !ok {
			t.Errorf("claims %s: not reported", claims)
		}
	}
}

func TestEncryptedDotenvValuesAreReferences(t *testing.T) {
	if _, ok := inspect("encrypted:BD"+body(115, alnum+"+/", 60), classify.Hint{Key: "API_KEY"}); ok {
		t.Error("a dotenvx ciphertext is reported")
	}
	if _, ok := inspect("x-encrypted:BD"+body(115, alnum, 60), classify.Hint{Key: "API_KEY"}); !ok {
		t.Error("the word inside another value hides it")
	}
}

func TestNoReasonClaimsMoreThanTheShapeProves(t *testing.T) {
	for _, r := range patternRows() {
		why := mustInspect(t, r.token, classify.Hint{}).Why
		for _, claim := range []string{"expiring", "one year", "unknown issuer"} {
			if strings.Contains(why, claim) {
				t.Errorf("%s: the reason says %q", r.want.Rule, claim)
			}
		}
	}
}
