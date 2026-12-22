// SPDX-License-Identifier: Apache-2.0

package classify_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/alexremn/tokencensus/internal/classify"
)

func TestTokenShapesAreRedactedEverywhere(t *testing.T) {
	for _, r := range patternRows() {
		for name, text := range map[string]string{
			"alone":                  r.token,
			"in a path":              "/home/me/" + r.token + "/.env",
			"in an error":            `unknown command "` + r.token + `" for "tokencensus"`,
			"glued to a short flag":  "unknown shorthand flag: 't' in -t" + r.token,
			"glued to an underscore": "backup_" + r.token + "_old",
		} {
			for fn, got := range map[string]string{"Clean": classify.Clean(text), "Label": classify.Label(text)} {
				if leaks(got, r.body) {
					t.Errorf("%s, %s %s: a part of the value is left", r.want.Rule, fn, name)
				}
				if !strings.Contains(got, r.want.Prefix) || !strings.Contains(got, "[redacted]") {
					t.Errorf("%s, %s %s: no redaction mark", r.want.Rule, fn, name)
				}
			}
		}
	}
}

func TestTokensGluedTogetherAreRedactedWhole(t *testing.T) {
	for name, tc := range map[string]struct {
		prefix, alphabet string
		n                int
	}{
		"hugging face": {"hf_", lower + upper, 34},
		"github":       {"ghp_", alnum, 36},
		"aws":          {"AKIA", base32, 16},
		"google":       {"AIza", urlSafe, 35},
	} {
		first, second := body(120, tc.alphabet, tc.n), body(121, tc.alphabet, tc.n)
		for form, text := range map[string]string{
			"two tokens":       "x/" + tc.prefix + first + tc.prefix + second + "/y",
			"glued in front":   "x/old_" + tc.prefix + first + "/y",
			"glued at the end": "x/" + tc.prefix + first + "_" + second + "/y",
		} {
			for fn, got := range map[string]string{"Clean": classify.Clean(text), "Label": classify.Label(text)} {
				if leaks(got, first) || strings.Contains(form, "two") && leaks(got, second) {
					t.Errorf("%s, %s, %s: a part of a token is left", name, form, fn)
				}
			}
			if got := classify.Clean(text); !strings.HasPrefix(got, "x/") || !strings.HasSuffix(got, "[redacted]/y") {
				t.Errorf("%s, %s: the separators are gone", name, form)
			}
		}
	}
}

// The end of one token must not hide the start of the next one, whatever
// characters their kinds allow.
func TestEveryPairOfTokensGluedTogetherIsRedactedWhole(t *testing.T) {
	rows := patternRows()
	for _, first := range rows {
		for _, second := range rows {
			if first.want.Rule == "private-key" || second.want.Rule == "private-key" { // nothing can follow the one, and the other has line breaks
				continue
			}
			for _, glue := range []string{"", "_"} {
				got := classify.Clean("x/" + first.token + glue + second.token + ":y")
				if leaks(got, first.body) || leaks(got, second.body) || !strings.HasPrefix(got, "x/") || !strings.HasSuffix(got, "[redacted]:y") {
					t.Errorf("%s, %q, %s: a part of a token is left, or the text around them is gone", first.want.Rule, glue, second.want.Rule)
				}
			}
		}
	}
}

func TestTheRestOfATokenWithOtherCharactersIsRedacted(t *testing.T) {
	const tail = ".01.1a2b3c4d5"
	for _, prefix := range []string{"glrt-", "gldt-", "glpat-", "glptt-", "glagent-", "glsoat-", "gloas-", "glft-", "glimt-", "glffct-", "glcbt-"} {
		if got := classify.Clean("x/" + prefix + body(360, urlSafe, 27) + tail + "/y"); got != "x/"+prefix+"[redacted]/y" {
			t.Errorf("%s: a part of the token is left", prefix)
		}
	}
	first, second := body(361, alnum, 30), body(362, alnum, 90)
	if got := classify.Clean("ABSK" + "QmVkcm9ja0FQSUtleS" + first + "%2B" + second + ":y"); leaks(got, second) {
		t.Error("the rest of an escaped Bedrock key is left")
	}
}

func TestJWTsGluedTogetherAreRedactedWhole(t *testing.T) {
	second := jwt(`{"iss":"login"}`)
	got := classify.Clean("x/" + jwt(`{"iss":"other"}`) + second + "/y")
	for _, part := range strings.Split(second, ".") {
		if leaks(got, part) {
			t.Error("a part of the second token is left")
		}
	}
	if !strings.HasPrefix(got, "x/") || !strings.HasSuffix(got, "/y") {
		t.Error("the separators are gone")
	}
}

func TestAStatelessInstallationTokenIsRedactedWhole(t *testing.T) {
	token := statelessToken(152)
	secret := strings.TrimPrefix(token, "ghs_")
	firstDot := strings.IndexByte(token, '.')
	for name, text := range map[string]string{
		"in a path":              "x/" + token + "/y",
		"glued to an underscore": "x/old_" + token + "_old/y",
		"two tokens":             "x/" + token + token + "/y",
		"without its signature":  "x/" + token[:strings.LastIndexByte(token, '.')] + "/y",
		"cut in its payload":     "x/" + token[:firstDot+20] + "/y",
		"cut in its header":      "x/" + token[:firstDot-5] + "/y",
	} {
		for fn, got := range map[string]string{"Clean": classify.Clean(text), "Label": classify.Label(text)} {
			if leaks(got, secret) {
				t.Errorf("%s, %s: a part of the token is left", name, fn)
			}
			if !strings.HasPrefix(got, "x/") || !strings.HasSuffix(got, "ghs_[redacted]/y") {
				t.Errorf("%s, %s: the redaction mark or the text around it is gone", name, fn)
			}
		}
	}
}

func TestUserInformationOfAURLIsRedacted(t *testing.T) {
	for in, want := range map[string]string{
		"//deploy:Summer2026pw@host/:_authToken":          "//[redacted]@host/:_authToken",
		"https://bob:hunter2hunter2@mcp.example.com/":     "https://[redacted]@mcp.example.com/",
		"https://s3cretToken@host/a":                      "https://[redacted]@host/a",
		"https://bob:p@ssw0rd@host/a":                     "https://[redacted]@host/a",
		"https://bob:p#ss?word@host/a":                    "https://[redacted]@host/a",
		"a https://b:secret1@h/x and https://c:secret2@i": "a https://[redacted]@h/x and https://[redacted]@i",
		// No user information: unchanged.
		"git@github.com:a/b":               "git@github.com:a/b",
		"a@b":                              "a@b",
		"//registry.npmjs.org/:_authToken": "//registry.npmjs.org/:_authToken",
		"//registry.npmjs.org/@acme/pkg:_authToken": "//registry.npmjs.org/@acme/pkg:_authToken",
		"open //srv/x: mail root@host":              "open //srv/x: mail root@host",
	} {
		if got := classify.Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
		if got := classify.Label(in); got != want {
			t.Errorf("Label(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRedactionKeepsTheTextAroundAToken(t *testing.T) {
	text := "open /srv/" + githubPAT() + "/.env: no such file"
	if got, want := classify.Clean(text), "open /srv/ghp_[redacted]/.env: no such file"; got != want {
		t.Errorf("Clean did not keep the text around the token (length %d, want %d)", len(got), len(want))
	}
}

func TestControlAndBidiCharactersAndInvalidUTF8BecomeQuestionMarks(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"nul, tab, newline":      {"a\x00b\tc\nd\re", "a?b?c?d?e"},
		"escape sequence":        {"a\x1b[31mred", "a?[31mred"},
		"osc 8 link":             {"\x1b]8;;http://x\x07t", "?]8;;http://x?t"},
		"delete":                 {"a\x7fb", "a?b"},
		"c1 csi":                 {"a\u009b31mb", "a?31mb"},
		"bidi override":          {"a\u202eb\u202ac", "a?b?c"},
		"bidi isolate":           {"a\u2066b\u2069c", "a?b?c"},
		"zero width and hidden":  {"a\u200bb\u200ec\U000E0041d\u00ade\ufefff", "a?b?c?d?e?f"},
		"variation selectors":    {"a\ufe0fb\U000E0100c", "a?b?c"},
		"invisible letters":      {"a\u3164b\u115fc\u034fd", "a?b?c?d"},
		"line separators":        {"a\u2028b\u2029c", "a?b?c"},
		"invalid bytes":          {"a\xff\xfeb", "a??b"},
		"printable text is kept": {"café → 日本 …", "café → 日本 …"},
		"first allowed after c1": {"a\u00a0b", "a\u00a0b"},
	} {
		if got := classify.Clean(tc.in); got != tc.want {
			t.Errorf("Clean, %s: %q, want %q", name, got, tc.want)
		}
		if got := classify.Label(tc.in); got != tc.want {
			t.Errorf("Label, %s: %q, want %q", name, got, tc.want)
		}
	}
}

func TestLabelRedactsRandomLookingWords(t *testing.T) {
	for name, word := range map[string]string{
		"mixed letters and digits": "aB3" + body(80, alnum, 17),
		"hex":                      "0a1b2c3d4e" + body(81, "0123456789abcdef", 30),
		"digits":                   body(82, digits, 20),
	} {
		if got := classify.Label("servers." + word + ".env"); got != "servers.[redacted].env" {
			t.Errorf("%s: not redacted as one word", name)
		}
	}
}

func TestLabelRedactsBase64Secrets(t *testing.T) {
	for seed := range uint64(200) {
		secret := body(seed, alnum, 9) + "/" + body(seed+1000, alnum, 15) + "/" + body(seed+2000, alnum, 14)
		if leaks(classify.Label("env."+secret), secret) {
			t.Errorf("the secret of seed %d is shown in part", seed)
		}
	}
}

func TestLabelKeepsIdentifiers(t *testing.T) {
	for _, name := range []string{
		"AWS_SECRET_ACCESS_KEY", "mcpServers.github.env.GITHUB_TOKEN",
		"arn:aws:eks:us-east-1:123456789012:cluster/prod", "//registry.npmjs.org/:_authToken",
		"[default].aws_secret_access_key", "users[admin].client-key-data", "projects[…].mcpServers.linear.args[3]",
		"a-very-long-but-readable-server-name", "aB3aB3aB3aB3aB3aB3a",
	} {
		if got := classify.Label(name); got != name {
			t.Errorf("%s became %s", name, got)
		}
	}
}

func TestLongLabelsKeepTheirTail(t *testing.T) {
	long := strings.Repeat("é.", 144) + "GITHUB_TOKEN" // 300 runes

	got := classify.Label(long)

	if n := utf8.RuneCountInString(got); n != 120 {
		t.Errorf("%d runes, want 120", n)
	}
	if tail, ok := strings.CutPrefix(got, "…"); !ok || !strings.HasSuffix(long, tail) {
		t.Errorf("the label is not … plus the tail: %s", got)
	}
	if exact := strings.Repeat("é", 120); classify.Label(exact) != exact {
		t.Error("a label of exactly 120 runes is cut")
	}
}

func TestCleanKeepsHexDirectoryNamesAndLongPaths(t *testing.T) {
	path := "/cache/" + body(83, "0123456789abcdef", 40) + "/" + strings.Repeat("nested/", 60) + ".env"
	if classify.Clean(path) != path {
		t.Error("the path was changed")
	}
}

// The GitHub Actions runner obeys "##[name]" anywhere in a line.
func TestCleanBreaksUpRunnerCommands(t *testing.T) {
	for in, want := range map[string]string{
		"a/##[add-mask]x":  "a/#?[add-mask]x",
		"####[error]x":     "###?[error]x",
		"##[a]b##[c]d":     "#?[a]b#?[c]d",
		"#[a] ## b # #[c]": "#[a] ## b # #[c]",
	} {
		if got := classify.Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}
