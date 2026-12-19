// SPDX-License-Identifier: Apache-2.0

package classify_test

import (
	"fmt"
	"testing"

	"github.com/alexremn/tokencensus/internal/classify"
	"github.com/alexremn/tokencensus/internal/finding"
)

// A filter that drops a real secret by chance is a silent miss, so every
// generated secret must be reported.
func TestGeneratedSecretsAreNeverDropped(t *testing.T) {
	const base64Std = alnum + "+/"
	for name, tc := range map[string]struct {
		hint     classify.Hint
		generate func(seed uint64) string
	}{
		"AWS secret keys": {
			classify.Hint{Key: "AWS_SECRET_ACCESS_KEY"},
			func(seed uint64) string { return body(seed, base64Std, 40) },
		},
		"passwords under an auth name": {
			classify.Hint{Key: "REDIS_AUTH"},
			func(seed uint64) string { return body(seed, alnum+"-_.:", 16) },
		},
		"PEM bodies": {
			classify.Hint{PatternOnly: true},
			func(seed uint64) string { return pemHeader + "\n" + body(seed, base64Std, 1600) + "\n" + pemFooter },
		},
		"base64 of a known client key": {
			classify.Hint{Known: true},
			func(seed uint64) string { return body(seed, base64Std, 2300) },
		},
		"base36 tokens": {
			classify.Hint{Key: "API_TOKEN"},
			func(seed uint64) string { return body(seed, lower+digits, 32) },
		},
	} {
		for seed := range uint64(2000) {
			if _, ok := inspect(tc.generate(seed), tc.hint); !ok {
				t.Errorf("%s: the secret of seed %d is dropped", name, seed)
			}
		}
	}
}

func TestSecretsThatLookLikeAFilteredValueByChanceAreReported(t *testing.T) {
	a, b := body(90, alnum, 18), body(91, alnum, 18)
	for name, tc := range map[string]struct {
		value string
		hint  classify.Hint
	}{
		"PEM body with a short word":      {pemHeader + "\n" + body(92, alnum, 700) + "tOdO" + body(93, alnum, 700) + "\n" + pemFooter, classify.Hint{}},
		"known base64 with four x":        {body(94, alnum+"+/", 1100) + "XxXx" + body(95, alnum+"+/", 1100), classify.Hint{Known: true}},
		"token with a short word":         {a + "todo" + b, classify.Hint{Key: "API_TOKEN"}},
		"base36 with a short word":        {body(98, lower+digits, 18) + "todo" + body(99, lower+digits, 18), classify.Hint{Key: "API_TOKEN"}},
		"letters with a short word":       {body(98, lower+upper, 18) + "todo" + body(99, lower+upper, 18), classify.Hint{Key: "API_TOKEN"}},
		"AWS secret shaped like a path":   {"/" + a + "Zq/" + b, classify.Hint{Key: "AWS_SECRET_ACCESS_KEY"}},
		"access key id of 7 characters":   {"AKIA" + body(96, "ABCDEF2", 16), classify.Hint{PatternOnly: true}},
		"password with $(":                {"aB3$(kd9Lm2Qw8zR", classify.Hint{Key: "DB_PASSWORD"}},
		"password with ${":                {"kd9${Lm2Qw8zRaB3", classify.Hint{Key: "DB_PASSWORD"}},
		"password with {{":                {"kd9{{Lm2Qw8zRaB3", classify.Hint{Key: "DB_PASSWORD"}},
		"known password with $(":          {"aB3$(kd9Lm2Qw8zR", classify.Hint{Known: true}},
		"known password with ${":          {"kd9${Lm2Qw8zRaB3", classify.Hint{Known: true}},
		"known password with {{":          {"kd9{{Lm2Qw8zRaB3", classify.Hint{Known: true}},
		"absolute path of unknown origin": {"/certs/key9", classify.Hint{Key: "API_KEY"}},
	} {
		if _, ok := inspect(tc.value, tc.hint); !ok {
			t.Errorf("%s: dropped", name)
		}
	}
}

func TestPathsAreNotCredentials(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"GOOGLE_APPLICATION_CREDENTIALS", "secrets/service-account.json"},
		{"GOOGLE_APPLICATION_CREDENTIALS", "/srv2/keys/service-account.json"},
		{"API_TOKEN", "/vault/app.v2/token"},
		{"SSH_KEY", "$HOME/.ssh/id_ed25519"},
		{"CLIENT_KEY", "certs/client.pem"},
		{"API_TOKEN", "/run/secrets/api_token"},
		{"API_TOKEN", "/Users/me/token"},
	} {
		if tok, ok := inspect(tc.value, classify.Hint{Key: tc.key}); ok {
			t.Errorf("%s=%s: reported as %s", tc.key, tc.value, tok.Rule)
		}
	}
}

func TestKnownWithAClassForcesItOverAVendorsShape(t *testing.T) {
	tok := mustInspect(t, githubPAT(), classify.Hint{Known: true, Class: finding.ClassRunnerToken})
	if tok.Class != finding.ClassRunnerToken || tok.Rule != "github-pat-classic" {
		t.Errorf("class %s, rule %s", tok.Class, tok.Rule)
	}
	for _, h := range []classify.Hint{{Known: true}, {Class: finding.ClassMCPEnv}} {
		if tok := mustInspect(t, githubPAT(), h); tok.Class != finding.ClassPAT {
			t.Errorf("hint %+v: class %s, want pat", h, tok.Class)
		}
	}
}

func TestInspectorIsSafeForConcurrentUse(t *testing.T) {
	in := classify.NewInspector(testSalt)
	results := make(chan string)
	for range 8 {
		go func() {
			tok, ok := in.Inspect(pemHeader+`\n`+body(97, alnum, 200), classify.Hint{})
			results <- fmt.Sprint(ok, tok)
		}()
	}
	first := <-results
	for range 7 {
		if <-results != first {
			t.Error("concurrent calls disagree")
		}
	}
}
