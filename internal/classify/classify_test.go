// SPDX-License-Identifier: Apache-2.0

package classify_test

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/alexremn/tokencensus/internal/classify"
	"github.com/alexremn/tokencensus/internal/finding"
)

func TestAShapelessSecretGetsTheGenericDescription(t *testing.T) {
	tok := mustInspect(t, shapeless(), classify.Hint{Key: "DB_PASSWORD"})

	want := classify.Token{
		Rule: "generic-secret", Title: "Hardcoded secret", Provider: "unknown", Class: finding.ClassAPIKey,
		Base: 2, Why: "secret of unknown type",
	}
	if withoutFingerprint(tok) != withoutFingerprint(want) {
		t.Errorf("got %s\nwant %s", withoutFingerprint(tok), withoutFingerprint(want))
	}
}

func TestReferencesAreNotCredentials(t *testing.T) {
	for _, value := range []string{
		"${API_TOKEN}", "${API_TOKEN:-default}", "${env:API_TOKEN}", "${{ secrets.API_TOKEN }}", "${{ format('{0}', secrets.API_TOKEN) }}", "$(cat token-file)",
		"{{ vault_api_token }}", "{env:API_TOKEN}", "{file:~/.api-token}", "$API_TOKEN", "%API_TOKEN%",
		"op://vault/item/field", "ENC[AES256_GCM,data:abcdef]", "vault:kv/data/app#token",
		"arn:aws:secretsmanager:eu-west-1:123456789012:secret:app", "Bearer ${API_TOKEN}", `"$API_TOKEN"`,
	} {
		for _, h := range []classify.Hint{{Key: "API_TOKEN"}, {Known: true}} {
			if tok, ok := inspect(value, h); ok {
				t.Errorf("%s: reported as %s", value, tok.Rule)
			}
		}
	}
}

func TestNonLiteralValuesAreNotCredentialsUnderASecretKey(t *testing.T) {
	for name, value := range map[string]string{
		"empty":                     "",
		"only quotes":               `""`,
		"too short":                 "a1b2c3d",
		"too long":                  body(50, alnum, 4097),
		"whitespace":                "see the wiki page",
		"all digits":                "1234567890123456",
		"home path":                 "~/secrets/token9",
		"relative path":             "./secrets/token9",
		"parent path":               "../secrets/token9",
		"windows path":              `C:\secrets\token9`,
		"absolute path":             "/run/secrets/token9",
		"url without credentials":   "https://auth.internal.acme.io/token",
		"file url":                  "file:///run/secrets/token9",
		"boolean":                   "true",
		"placeholder word":          "changeme-please",
		"placeholder angle":         "<your-token>",
		"fewer than five distinct":  "abababab-abab",
		"the word password, quoted": `"password"`,
	} {
		if tok, ok := inspect(value, classify.Hint{Key: "API_TOKEN"}); ok {
			t.Errorf("%s: reported as %s", name, tok.Rule)
		}
	}
}

func TestLiteralsAtTheLengthLimitsAreCredentials(t *testing.T) {
	for _, n := range []int{8, 4096} {
		if _, ok := inspect(body(51, alnum, n), classify.Hint{Key: "API_TOKEN"}); !ok {
			t.Errorf("%d bytes: not reported", n)
		}
	}
	if _, ok := inspect("/"+shapeless(), classify.Hint{Key: "API_TOKEN"}); !ok {
		t.Error("a secret that starts with one slash is taken for a path")
	}
}

func TestCredentialsInsideURLs(t *testing.T) {
	secret := shapeless()
	for name, value := range map[string]string{
		"userinfo password":       "postgres://app:" + secret + "@db.internal:5432/app",
		"jdbc query parameter":    "jdbc:postgresql://db.internal/app?user=app&password=" + secret,
		"secret query parameter":  "https://mcp.internal/sse?team=a&api_key=" + secret,
		"jdbc userinfo password":  "jdbc:mysql://root:" + secret + "@db.internal/app",
		"password before a query": "https://app:" + secret + "@mcp.internal/?api_key=" + body(52, alnum, 24),
	} {
		tok := mustInspect(t, value, classify.Hint{Key: "DATABASE_URL", Class: finding.ClassMCPEnv})
		want := classify.Token{
			Rule: "url-credential", Title: "Credential embedded in a URL", Provider: "unknown",
			Class: finding.ClassMCPEnv, Base: 2, Why: "password or token embedded in a URL",
		}
		if withoutFingerprint(tok) != withoutFingerprint(want) {
			t.Errorf("%s:\n got %s\nwant %s", name, withoutFingerprint(tok), withoutFingerprint(want))
		}
		if bare := mustInspect(t, secret, classify.Hint{Known: true}); tok.Fingerprint != bare.Fingerprint {
			t.Errorf("%s: the fingerprint is not that of the embedded secret", name)
		}
	}
}

func TestTheFirstSecretQueryParameterDecides(t *testing.T) {
	first, second := body(53, alnum, 24), body(54, alnum, 24)
	want := mustInspect(t, first, classify.Hint{Known: true}).Fingerprint
	for range 20 {
		tok := mustInspect(t, "https://h.internal/?token="+first+"&api_key="+second, classify.Hint{})
		if tok.Fingerprint != want {
			t.Fatal("another parameter was used")
		}
	}
}

func TestURLsWithoutALiteralCredentialAreNotReported(t *testing.T) {
	for _, value := range []string{
		"https://mcp.internal/sse", "https://app@mcp.internal/", "https://app:${PASS}@mcp.internal/", "https://app:$DB_PASSWORD@mcp.internal/",
		"https://app:changeme@mcp.internal/", "https://mcp.internal/?page=" + shapeless(),
		"https://mcp.internal/?token=short", "://", "https://%zz/",
	} {
		if tok, ok := inspect(value, classify.Hint{Key: "API_TOKEN"}); ok {
			t.Errorf("%s: reported as %s", value, tok.Rule)
		}
	}
}

func TestAPatternedPasswordInAMalformedURLKeepsItsRule(t *testing.T) {
	tok := mustInspect(t, "https://user:"+githubPAT()+"%zz@host.internal/", classify.Hint{Key: "url"})
	if tok.Rule != "github-pat-classic" {
		t.Errorf("rule %s", tok.Rule)
	}
}

func TestPasswordsInURLsThatDoNotFollowTheStandardAreFound(t *testing.T) {
	s := shapeless()
	for name, tc := range map[string]struct{ value, secret string }{
		"raw hash and percent":         {"postgres://app:p#ss%word1@db/x", "p#ss%word1"},
		"raw percent":                  {"postgres://app:" + s + "%zz@db/x", s + "%zz"},
		"raw slash":                    {"postgres://app:ab/" + s + "@db/x", "ab/" + s},
		"raw at sign":                  {"postgres://app:a%@" + s + "@db/x", "a%@" + s},
		"raw hash after digits":        {"postgres://app:42#" + s + "@db/x", "42#" + s},
		"raw hash first":               {"postgres://app:#" + s + "@db/x", "#" + s},
		"no user":                      {"redis://:" + s + "%zz@cache:6379/0", s + "%zz"},
		"go mysql dsn":                 {"mysql://app:" + s + "@tcp(db:3306)/app", s},
		"sqlserver with a port":        {"sqlserver://db:1433;user=sa;password=" + s, s},
		"sqlserver without a port":     {"sqlserver://db;user=sa;password=" + s + ";encrypt=true", s},
		"sqlserver through jdbc":       {"jdbc:sqlserver://db:1433;databaseName=x;user=sa;Password=" + s, s},
		"sqlserver, short name":        {"sqlserver://db:1433;uid=sa; PWD = " + s, s},
		"sqlserver, at sign and colon": {"sqlserver://db:1433;user=sa;password=a:b@" + s, "a:b@" + s},
		"same, without a port":         {"sqlserver://db;user=sa;password=a:b@" + s, "a:b@" + s},
	} {
		tok, ok := inspect(tc.value, classify.Hint{Key: "DATABASE_URL"})
		if !ok || tok.Rule != "url-credential" {
			t.Errorf("%s: reported %v, rule %q", name, ok, tok.Rule)
			continue
		}
		if want := mustInspect(t, tc.secret, classify.Hint{Known: true}).Fingerprint; tok.Fingerprint != want {
			t.Errorf("%s: the fingerprint is not that of the password", name)
		}
		if leaks(fmt.Sprintf("%+v", tok), tc.secret) {
			t.Errorf("%s: the token holds a part of the password", name)
		}
	}
}

func TestMalformedURLsWithoutALiteralPasswordAreNotReported(t *testing.T) {
	for _, value := range []string{
		"http://[bad", "http://[::1/long/path/b@c", "https://acme.io?%zz=a:long-query-b@c", "https://%zz#a:long-fragment-b@c", "https://%zz/", "://", "scheme://:@", "scheme://@:",
		"https://registry.internal:8080/%zz/@scope/package", "https://registry.internal:8080/@scope/package",
		"https://registry.internal:8080?mail=jane%zz@acme.io", "https://registry.internal/%zz/a:long-path-b/@scope/package",
		"https://registry.internal/a:long-path-b/@scope/package", "https://jane%zz@registry.internal:8080/@scope/package",
		"postgres://app:changeme%@db/x", "postgres://app:your-password%@db/x", "postgres://app:${DB_PASSWORD}%zz@db/x",
		"mysql://app:${DB_PASSWORD}@tcp(db:3306)/app", "mysql://app:$DB_PASSWORD@tcp(db:3306)/app", "mysql://app@tcp(db:3306)/app",
		"mysql://app:short@tcp(db:3306)/app", "sqlserver://db:1433;user=sa;password=${DB_PASSWORD}",
		"sqlserver://db:1433;user=sa;password=changeme", "sqlserver://db:1433;user=sa@db;password=changeme", "sqlserver://db;user=sa;password=", "sqlserver://db:1433;user=sa",
		"https://app:changeme@mcp.internal/?mail=jane@acme.io",
	} {
		for _, h := range []classify.Hint{{Key: "API_TOKEN"}, {Known: true}} {
			if tok, ok := inspect(value, h); ok {
				t.Errorf("%s: reported as %s", value, tok.Rule)
			}
		}
	}
}

func TestLongMalformedURLsAreInspectedInLinearTime(t *testing.T) {
	const size = 1 << 20
	for name, value := range map[string]string{
		"at signs":       "a://u:%" + strings.Repeat("@", size),
		"colons":         "a://" + strings.Repeat("u:", size/2) + "%@h",
		"short items":    "a://h:x" + strings.Repeat(";password=x", size/11),
		"url after url":  strings.Repeat("a://u:p%@", size/9),
		"one long value": "a://u:" + body(55, alnum, size) + "%@h;password=" + body(56, alnum, size),
	} {
		inspectsInTime(t, name, value, classify.Hint{Known: true})
	}
}

func TestKnownValuesNeedNoShapeAndNoKeyName(t *testing.T) {
	want := classify.Token{
		Rule: "netrc-password", Title: ".netrc password", Provider: "gitlab", Class: finding.ClassAPIKey,
		Base: 3, Why: "static password or token for a network host",
	}
	h := classify.Hint{
		Known: true, Class: want.Class, Provider: want.Provider, Rule: want.Rule, Title: want.Title,
		Base: want.Base, Why: want.Why,
	}

	tok := mustInspect(t, "hunter2", h)

	if withoutFingerprint(tok) != withoutFingerprint(want) {
		t.Errorf("got %s\nwant %s", withoutFingerprint(tok), withoutFingerprint(want))
	}
	for _, value := range []string{"REDACTED", "DATA+OMITTED", "", "''"} {
		if _, ok := inspect(value, h); ok {
			t.Errorf("%q is reported", value)
		}
	}
}

func TestKnownClassOverridesThePatternAndTheKeyName(t *testing.T) {
	kube := classify.Hint{Known: true, Class: finding.ClassKubeStatic}
	aws := classify.Hint{Key: "aws_session_token", Known: true, Class: finding.ClassCloudKey, Rule: "aws-session-token"}

	if tok := mustInspect(t, jwt(`{"iss":"cluster"}`), kube); tok.Class != finding.ClassKubeStatic {
		t.Errorf("JWT in a kubeconfig: class %s", tok.Class)
	}
	if tok := mustInspect(t, shapeless(), aws); tok.Class != finding.ClassCloudKey {
		t.Errorf("AWS session token: class %s", tok.Class)
	}
	if tok := mustInspect(t, githubPAT(), classify.Hint{Class: finding.ClassMCPEnv}); tok.Class != finding.ClassPAT {
		t.Errorf("patterned token with a class but not known: class %s", tok.Class)
	}
}

func TestStructureDescribesAShapeThatNamesNoIssuer(t *testing.T) {
	kube := classify.Hint{
		Key: "token", Known: true, Class: finding.ClassKubeStatic, Provider: "kubernetes", Rule: "kube-static-token",
		Title: "Kubernetes static bearer token", Base: 4, Why: "static cluster credential, not an exec plugin",
	}

	tok := mustInspect(t, jwt(`{"exp":1800000000}`), kube)

	want := classify.Token{
		Rule: kube.Rule, Title: kube.Title, Provider: kube.Provider, Class: kube.Class, Prefix: "eyJ",
		Base: kube.Base, Why: kube.Why, Expires: tok.Expires,
	}
	if withoutFingerprint(tok) != withoutFingerprint(want) || tok.Expires.Unix() != 1800000000 {
		t.Errorf("JWT in a kubeconfig:\n got %s\nwant %s", withoutFingerprint(tok), withoutFingerprint(want))
	}
	if tok := mustInspect(t, githubPAT(), kube); tok.Rule != "github-pat-classic" || tok.Provider != "github" {
		t.Errorf("a vendor's shape must win over the structure: %s, %s", tok.Rule, tok.Provider)
	}
	// Not Known: the pattern's rule stays, the provider comes from the hint.
	if tok := mustInspect(t, jwt(`{"iss":"login"}`), classify.Hint{Provider: "openai"}); tok.Rule != "jwt" || tok.Provider != "openai" {
		t.Errorf("JWT with a provider hint: %s, %s", tok.Rule, tok.Provider)
	}
}

func TestPatternOnlyDisablesTheOtherTiers(t *testing.T) {
	h := classify.Hint{Key: "API_TOKEN", Known: true, PatternOnly: true}
	for name, value := range map[string]string{
		"shapeless": shapeless(),
		"url":       "https://app:" + shapeless() + "@mcp.internal/",
	} {
		if _, ok := inspect(value, h); ok {
			t.Errorf("%s: reported", name)
		}
	}
	if _, ok := inspect(githubPAT(), h); !ok {
		t.Error("a known shape is not reported")
	}
}

func TestFingerprintIsAStableSaltedHash(t *testing.T) {
	for name, secret := range map[string]string{"patterned": githubPAT(), "shapeless": shapeless()} {
		h := classify.Hint{Key: "Authorization"}
		fp := mustInspect(t, secret, h).Fingerprint

		if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(fp) {
			t.Errorf("%s: the fingerprint is not 16 lower-case hex digits", name)
		}
		for form, value := range map[string]string{
			"again": secret, "bearer": "Bearer " + secret, "lower-case scheme": "bearer " + secret,
			"token scheme": "Token " + secret, "apikey scheme": "ApiKey " + secret, "basic scheme": "Basic " + secret,
			"quoted": `"` + secret + `"`, "spaces": "  " + secret + "\n",
		} {
			if mustInspect(t, value, h).Fingerprint != fp {
				t.Errorf("%s, %s: another fingerprint", name, form)
			}
		}
		other, _ := classify.NewInspector(bytes.Repeat([]byte{8}, 32)).Inspect(secret, h)
		if other.Fingerprint == fp {
			t.Errorf("%s: the salt does not change the fingerprint", name)
		}
	}
	bare := mustInspect(t, githubPAT(), classify.Hint{}).Fingerprint
	embedded := mustInspect(t, "curl -H 'Authorization: token "+githubPAT()+"' https://api.github.com", classify.Hint{}).Fingerprint
	if bare != embedded {
		t.Error("a token inside a longer string has another fingerprint")
	}
}

func TestHintBasedTokensHoldNoPartOfTheSecret(t *testing.T) {
	secret := shapeless()
	for name, value := range map[string]string{
		"literal": secret,
		"url":     "https://app:" + secret + "@mcp.internal/",
		"query":   "https://mcp.internal/?token=" + secret,
	} {
		tok := mustInspect(t, value, classify.Hint{Key: "API_TOKEN", Known: true})
		if leaks(fmt.Sprintf("%+v", tok), secret) || strings.Contains(fmt.Sprintf("%+v", tok), "mcp.internal") {
			t.Errorf("%s: the token holds a part of the value", name)
		}
	}
}

func TestNewSaltIsRandom(t *testing.T) {
	a, b := classify.NewSalt(), classify.NewSalt()
	if len(a) != 32 || len(b) != 32 || bytes.Equal(a, b) {
		t.Errorf("salts of %d and %d bytes, equal: %v", len(a), len(b), bytes.Equal(a, b))
	}
}
