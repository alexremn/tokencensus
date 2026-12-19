// SPDX-License-Identifier: Apache-2.0

package classify_test

import (
	"strings"
	"testing"

	"github.com/alexremn/tokencensus/internal/classify"
)

const (
	pemHeader = "-----BEGIN " + "PRIVATE KEY-----"
	pemFooter = "-----END " + "PRIVATE KEY-----"
)

// wrap breaks s into lines of n characters, each followed by eol.
func wrap(s string, n int, eol string) string {
	var b strings.Builder
	for ; len(s) > n; s = s[n:] {
		b.WriteString(s[:n] + eol)
	}
	return b.String() + s + eol
}

func TestAPrivateKeyHasOneFingerprintHoweverItIsWritten(t *testing.T) {
	key := body(60, alnum+"+/", 1600)
	want := mustInspect(t, pemHeader+"\n"+key+"\n"+pemFooter, classify.Hint{}).Fingerprint

	for name, value := range map[string]string{
		"wrapped at 64 columns":     pemHeader + "\n" + wrap(key, 64, "\n") + pemFooter + "\n",
		"windows line ends":         pemHeader + "\r\n" + wrap(key, 64, "\r\n") + pemFooter,
		"one line with escapes":     pemHeader + `\n` + wrap(key, 64, `\n`) + pemFooter + `\n`,
		"inside double quotes":      `"` + pemHeader + `\r\n` + wrap(key, 64, `\r\n`) + pemFooter + `"`,
		"indented":                  pemHeader + "\n  " + wrap(key, 64, "\n  ") + pemFooter,
		"assigned":                  `KEY="` + pemHeader + "\n" + wrap(key, 64, "\n") + pemFooter + `"`,
		"cut off before the footer": `"` + pemHeader + "\n" + wrap(key, 64, "\n") + `"`,
	} {
		if mustInspect(t, value, classify.Hint{}).Fingerprint != want {
			t.Errorf("%s: another fingerprint", name)
		}
	}
	other := pemHeader + "\n" + body(61, alnum+"+/", 1600) + "\n" + pemFooter
	if mustInspect(t, other, classify.Hint{}).Fingerprint == want {
		t.Error("two private keys share a fingerprint")
	}
}

func TestAPEMHeaderAloneIsACredentialWithoutAFingerprint(t *testing.T) {
	for name, value := range map[string]string{
		"bare": pemHeader, "with an open quote": `"` + pemHeader, "with an escape": pemHeader + `\n`,
	} {
		tok := mustInspect(t, value, classify.Hint{PatternOnly: true})
		if tok.Rule != "private-key" || tok.Fingerprint != "" {
			t.Errorf("%s: rule %s, fingerprint %q", name, tok.Rule, tok.Fingerprint)
		}
	}
}

func TestPlaceholderPrivateKeysAreNotCredentials(t *testing.T) {
	for name, text := range map[string]string{
		"instruction":       "your-key-here",
		"dots":              "...",
		"63 characters":     body(62, alnum, 63),
		"one letter":        strings.Repeat("x", 200),
		"workflow secret":   "${{ secrets.THE_NAME_OF_THE_SECRET_THAT_HOLDS_THE_DEPLOYMENT_KEY_OF_STAGING }}",
		"shell variable":    "$(printf '%s' \"$THE_DEPLOYMENT_KEY_OF_STAGING\" | base64 --decode | fold -w 64 | sed 's/ //g')",
		"camel case names":  "${{ secrets.deploymentKeyOfTheStagingEnvironment }} ${{ secrets.deploymentKeyOfTheProductionEnvironment }} ${theOtherDeploymentKeyOfStaging}",
		"script with paths": "\" > $HOME/work/deployments/staging/credentials\ncat $HOME/work/deployments/production/credentials >> /var/lib/deployments/staging/keys\n",
		"chart value":       "{{ .Values.global.deployment.credentials.staging.privateKey | b64dec | indent 4 }}",
		"documentation key": body(63, alnum, 100) + "EXAMPLE" + body(64, alnum, 100),
	} {
		value := pemHeader + "\n" + text + "\n" + pemFooter
		for _, h := range []classify.Hint{{PatternOnly: true}, {Key: "PRIVATE_KEY"}, {Key: "PRIVATE_KEY", Known: true}} {
			if _, ok := inspect(value, h); ok {
				t.Errorf("%s with hint %+v: reported", name, h)
			}
		}
	}
	if _, ok := inspect(pemHeader+"\n"+body(62, alnum, 64)+"\n"+pemFooter, classify.Hint{}); !ok {
		t.Error("a body of 64 characters, the length of an Ed25519 key, is not reported")
	}
}

func TestARealPrivateKeyNextToATemplateExpressionIsFound(t *testing.T) {
	key := wrap(body(66, alnum+"+/", 1600), 64, "\n")
	for name, value := range map[string]string{
		"before the key":    "${{ github.actor }} " + pemHeader + "\n" + key + pemFooter,
		"in the header":     pemHeader + "\nComment: ${{ github.actor }}\n" + key + pemFooter,
		"between lines":     pemHeader + "\n" + key[:65] + "{{ .Values.x }}\n" + key[65:] + pemFooter,
		"after the key":     pemHeader + "\n" + key + "$(date)\n" + pemFooter,
		"short lines":       pemHeader + "\n# " + wrap(body(67, alnum+"+/", 1600), 40, "\n# ") + "$X\n" + pemFooter,
		"short Ed25519":     pemHeader + "\n" + wrap(body(68, alnum+"+/", 64), 40, "\n") + "# $X\n" + pemFooter,
		"lines of a script": "echo '" + pemHeader + "' > $F\necho '" + wrap(body(69, alnum+"+/", 1600), 20, "' >> $F\necho '") + pemFooter + "' >> $F",
		"line after line":   "echo '" + pemHeader + "' > $F\necho '" + strings.ReplaceAll(strings.TrimSpace(key), "\n", "' >> $F\necho '") + "' >> $F\necho '" + pemFooter + "' >> $F",
	} {
		if tok, ok := inspect(value, classify.Hint{PatternOnly: true}); !ok || tok.Rule != "private-key" {
			t.Errorf("%s: not reported as a private key", name)
		}
	}
}

// Which characters a key has must not decide whether it is found.
func TestNoShortPrivateKeyIsMissedNextToAVariable(t *testing.T) {
	missed := 0
	for seed := range uint64(5000) {
		value := pemHeader + "' > $F\necho '" + wrap(body(2000+seed, alnum+"+/", 64), 40, "' >> $F\necho '") + pemFooter
		if _, ok := inspect(value, classify.Hint{PatternOnly: true}); !ok {
			missed++
		}
	}
	if missed > 5 {
		t.Errorf("%d of 5000 are missed, want at most 1 in 1000", missed)
	}
}

func TestARealPrivateKeyAfterAPlaceholderKeyIsFound(t *testing.T) {
	realKey := pemHeader + "\n" + body(65, alnum, 200) + "\n" + pemFooter
	placeholder := pemHeader + "\nyour-key-here\n" + pemFooter

	tok := mustInspect(t, placeholder+"\n"+realKey, classify.Hint{PatternOnly: true})

	if tok.Fingerprint != mustInspect(t, realKey, classify.Hint{}).Fingerprint {
		t.Error("the fingerprint is not that of the real key")
	}
}

// With work per header that grows with the value, the first case takes over an hour.
func TestManyPEMHeadersAreInspectedInLinearTime(t *testing.T) {
	for _, tc := range []struct {
		name, block string
		size        int
	}{
		{"placeholder bodies", pemHeader + " example\n", 8 << 20},
		{"complete short keys", pemHeader + "\nyour-key-here\n" + pemFooter + "\n", 1 << 20},
		{"empty bodies", pemHeader + "\n", 1 << 20},
	} {
		inspectsInTime(t, tc.name, strings.Repeat(tc.block, tc.size/len(tc.block)), classify.Hint{PatternOnly: true})
	}
}
