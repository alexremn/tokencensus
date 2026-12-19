// SPDX-License-Identifier: Apache-2.0

package discover_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/alexremn/tokencensus/internal/finding"
)

func parseErrorAt(path string) finding.Skip {
	return finding.Skip{Path: path, Reason: finding.SkipParse, Scope: finding.ScopeHome}
}

// scan also checks that no part of the tokens, and so no parser error, is in
// the result.
func TestATokenInAMalformedFileIsFoundAndTheFileIsReported(t *testing.T) {
	tok := githubPAT()
	for name, tc := range map[string]struct{ path, content, want string }{
		"truncated JSON":      {".cursor/a.json", "{\n \"env\": {\"GITHUB_TOKEN\": \"" + tok + "\"", "a.json:2 GITHUB_TOKEN"},
		"JSON cut in a value": {".cursor/a.json", "{\n \"env\": {\"GITHUB_TOKEN\": \"" + tok, "a.json:2 "},
		"JSON type error":     {".cursor/a.json", `{"GITHUB_TOKEN":"` + tok + `" "x"}`, "a.json:1 GITHUB_TOKEN"},
		"two JSON values":     {".cursor/a.json", "{}\n{\"GITHUB_TOKEN\":\"" + tok + `"}`, "a.json:2 GITHUB_TOKEN"},
		"JSON with comments":  {".cursor/a.json", "{\n// x\n\"GITHUB_TOKEN\":\"" + tok + "\"}", "a.json:3 GITHUB_TOKEN"},
		"JSON list element":   {".cursor/a.json", "{\n\"args\": [\"--key\", \"" + tok + "\"", "a.json:2 "},
		"unknown anchor":      {".cursor/a.yaml", "GITHUB_TOKEN: " + tok + "\nb: *" + tok, "a.yaml:1 GITHUB_TOKEN"},
		"tab indentation":     {".cursor/a.yaml", "a:\n  - GITHUB_TOKEN: '" + tok + "'\n\tb: c", "a.yaml:2 GITHUB_TOKEN"},
		"second document":     {".cursor/a.yml", "a: b\n---\nGITHUB_TOKEN: " + tok + " # x\n}", "a.yml:3 GITHUB_TOKEN"},
	} {
		res := scanHome(t, tree{tc.path: tc.content})
		if len(res.Findings) == 0 || !strings.HasPrefix(describe(res.Findings[0]), "~/.cursor/"+tc.want) || res.Findings[0].Rule != "github-pat-classic" {
			t.Errorf("%s: %d findings, want one at %s", name, len(res.Findings), tc.want)
		}
		if len(res.Skipped) != 1 || res.Skipped[0] != parseErrorAt("~/"+tc.path) {
			t.Errorf("%s: skipped %v", name, res.Skipped)
		}
	}
}

func TestAShapelessSecretInAMalformedFileIsFoundByItsKey(t *testing.T) {
	json, yaml, key := shapeless(), shapeless(), pemKey("\n")
	res := scanHome(t, tree{
		".cursor/a.json": "{\"apiKey\" : \"" + json + "\",",
		".cursor/b.yaml": "apiKey: " + yaml + " # old\nkey: |\n  " + strings.ReplaceAll(key, "\n", "\n  ") + "\n}",
	})
	assertFindings(t, res,
		"~/.cursor/a.json:1 apiKey | generic-secret | cursor ai-cli | api_key unknown",
		"~/.cursor/b.yaml:1 apiKey | generic-secret | cursor ai-cli | api_key unknown",
		"~/.cursor/b.yaml:3 key | private-key | cursor ai-cli | api_key unknown")
	whole := one(t, scanHome(t, tree{".cursor/b.yaml": "apiKey: " + yaml}))
	if res.Findings[1].Fingerprint != whole.Fingerprint {
		t.Error("the fallback gives the same value another fingerprint")
	}
	if res.Findings[2].Fingerprint == "" {
		t.Error("the key's body was not read")
	}
}

// Without the structure, nothing says whether a key belongs to an MCP server.
func TestTheFallbackDoesNotBlameTheVendorOfTheFile(t *testing.T) {
	assertFindings(t, scanHome(t, tree{".claude.json": `{"mcpServers":{"x":{"env":{"SERVICE_TOKEN":"` + shapeless() + `"}}`}),
		"~/.claude.json:1 SERVICE_TOKEN | generic-secret | claude-code ai-cli | api_key unknown")
}

func TestAJSONCFileIsReadWithoutASkip(t *testing.T) {
	res := scanHome(t, tree{".config/opencode/opencode.jsonc": "{\n  // comment\n  \"provider\": {\"x\": {\"options\": {\"apiKey\": \"" +
		shapeless() + "\"}}},\n  \"command\": [\"npx\", \"" + githubPAT() + "\"],\n}"})
	assertFindings(t, res,
		"~/.config/opencode/opencode.jsonc:3 apiKey | generic-secret | opencode ai-cli | api_key unknown",
		"~/.config/opencode/opencode.jsonc:4 command | github-pat-classic | opencode ai-cli | pat github")
	assertSkipped(t, res)
}

func TestNamesShapedLikeSecretsAreRedactedInTheKey(t *testing.T) {
	name, blob := githubPAT, func() string { return body(base64Al, 43) + "/" }
	res := scanHome(t, tree{
		".cursor/a.json":   `{"` + blob() + `":{"apiKey":"` + shapeless() + `"}}`,
		".cursor/mcp.json": `{"mcpServers":{"` + name() + `":{"env":{"API_KEY":"` + shapeless() + `"}}}}`,
		".env":             name() + "_TOKEN=" + shapeless(),
		".kube/config":     "users:\n- name: " + name() + "\n  user: {token: " + shapeless() + "}",
		".netrc":           "machine " + name() + " login x password " + shapeless(),
	})
	assertFindings(t, res,
		"~/.cursor/a.json:1 [redacted].apiKey | generic-secret | cursor ai-cli | api_key unknown",
		"~/.cursor/mcp.json:1 (other text) | github-pat-classic | cursor mcp | pat github",
		"~/.cursor/mcp.json:1 mcpServers.ghp_[redacted].env.API_KEY | generic-secret | cursor mcp | mcp_env unknown",
		"~/.env:1 (other text) | github-pat-classic | dotenv local | pat github",
		"~/.env:1 ghp_[redacted] | generic-secret | dotenv local | api_key unknown",
		"~/.kube/config:2 (other text) | github-pat-classic | kubectl local | pat github",
		"~/.kube/config:3 users[ghp_[redacted]].token | kube-static-token | kubectl local | kube_static kubernetes",
		"~/.netrc:1 (other text) | github-pat-classic | netrc local | pat github",
		"~/.netrc:1 machine ghp_[redacted].password | netrc-password | netrc local | api_key unknown")
}

func TestKeyPathsShowListsAndLongPathsKeepTheirEnd(t *testing.T) {
	long := strings.Repeat("long", 2000)
	res := scanHome(t, tree{
		".cursor/a.json": `{"a":[1,{"b":["x",["` + githubPAT() + `"]]}]}`,
		".cursor/b.json": `{"` + long + `":{"` + long + `":{"apiKey":"` + shapeless() + `"}}}`,
		".cursor/c.json": `[["` + githubPAT() + `"]]`,
	})
	if len(res.Findings) != 3 {
		t.Fatalf("%d findings, want 3", len(res.Findings))
	}
	if a, c := res.Findings[0].Key, res.Findings[2].Key; a != "a[1].b[1][0]" || c != "[0][0]" {
		t.Errorf("keys %q and %q", a, c)
	}
	if b := res.Findings[1].Key; b != "…" {
		t.Errorf("key %q", b)
	}
}

// A name that is cut inside a token must not show the rest of the token, which
// nothing recognises without its start.
func TestACutNameShowsNoPartOfATokenInIt(t *testing.T) {
	// Names are cut to 512 bytes, and what is redacted after the cut makes room
	// for the part before it.
	for start := 40; start <= 100; start++ {
		name := strings.Repeat("a ", 100)[:start] + githubPAT() + " " + strings.Repeat("aB3", 200)
		name = name[:596] + " end"
		res := scanHome(t, tree{
			".cursor/a.json":   `{"` + name + `":"` + githubPAT() + `"}`,
			".aws/credentials": "[" + name + "]\naws_secret_access_key = " + shapeless(),
		})
		want := 2
		if start%2 == 0 { // the token in the name does not stand at the end of a word
			want = 4
		}
		if len(res.Findings) != want {
			t.Fatalf("%d findings, want %d", len(res.Findings), want)
		}
		for _, f := range res.Findings {
			if f.Key != "(other text)" && (!strings.Contains(f.Key, " end") || !strings.HasPrefix(strings.TrimPrefix(f.Key, "["), "…")) {
				t.Errorf("%s: key %q", f.Path, f.Key)
			}
		}
	}
	// The password of a URL has characters that no token has.
	url := "https://deploy:" + body(alnum, 12) + "$!" + body(alnum, 12) + "@host.example/" + strings.Repeat("aB3", 160)
	one(t, scanHome(t, tree{".cursor/a.json": `{"` + url + `":"` + githubPAT() + `"}`}))
	// A dotted TOML name is cut into its parts, and a JWT has dots.
	res := scanHome(t, tree{".codex/config.toml": "[" + jwt(`{"pad":"`+strings.Repeat("a", 600)+`"}`) + "]\na = '" + githubPAT() + "'"})
	if len(res.Findings) != 2 {
		t.Errorf("%d findings, want 2", len(res.Findings))
	}
}

func TestATableBelowAnArrayOfTablesShowsItsElement(t *testing.T) {
	runner := func() string {
		return "[[runners]]\ntoken = \"" + shapeless() + "\"\n[runners.cache.s3]\nSecretKey = \"" + shapeless() + "\"\n"
	}
	res := scanRepo(t, tree{"config.toml": runner() + runner() + `[[ "runners" ]]
[[runners.x]]
[[runners.x]]
[runners.x.y]
a_token = "` + shapeless() + `"
[[runners]]
[[runners.x]]
a_token = "` + shapeless() + `"
[other.runners]
a_token = "` + shapeless() + `"
`})
	var keys []string
	ids := map[string]bool{}
	for _, f := range res.Findings {
		keys = append(keys, f.Key)
		ids[f.ID] = true
	}
	want := []string{
		"runners[0].token", "runners[0].cache.s3.SecretKey", "runners[1].token", "runners[1].cache.s3.SecretKey",
		"runners[2].x[1].y.a_token", "runners[3].x[0].a_token", "other.runners.a_token",
	}
	if !slices.Equal(keys, want) || len(ids) != len(want) {
		t.Errorf("%d ids, keys %q, want %q", len(ids), keys, want)
	}
}

func TestAMultiLineStringIsReadLineByLine(t *testing.T) {
	a, b, c := githubPAT(), githubPAT(), githubPAT()
	res := scanHome(t, tree{
		".cursor/a.json": "{\n\"script\":\"export A=" + a + `\nexport B=` + b + "\"}",
		".cursor/b.yaml": "script: |\n  # first\n\n  export A=" + a + "\n  export B=" + b + "\nfolded: >\n  x\n\n  " + c,
	})
	assertFindings(t, res,
		"~/.cursor/a.json:2 script | github-pat-classic | cursor ai-cli | pat github",
		"~/.cursor/a.json:2 script | github-pat-classic | cursor ai-cli | pat github",
		"~/.cursor/b.yaml:4 script | github-pat-classic | cursor ai-cli | pat github",
		"~/.cursor/b.yaml:5 script | github-pat-classic | cursor ai-cli | pat github",
		"~/.cursor/b.yaml:6 folded | github-pat-classic | cursor ai-cli | pat github")
	if res.Findings[0].Fingerprint == res.Findings[1].Fingerprint || res.Findings[0].Fingerprint != res.Findings[2].Fingerprint {
		t.Error("fingerprints do not follow the tokens")
	}
}

func TestARealTokenNextToAPlaceholderIsFound(t *testing.T) {
	dummy := "ghp_" + strings.Repeat("x", 36)
	assertFindings(t, scanHome(t, tree{
		".cursor/a.json": `{"note":"` + dummy + " " + githubPAT() + `"}`,
		".env":           "TOKENS=" + dummy + "," + githubPAT() + "\nGITHUB_TOKEN=" + dummy,
	}),
		"~/.cursor/a.json:1 note | github-pat-classic | cursor ai-cli | pat github",
		"~/.env:1 TOKENS | github-pat-classic | dotenv local | pat github")
}

func TestOnePrivateKeyHasOneFingerprintInEveryFormat(t *testing.T) {
	key := pemKey("\n")
	escaped := strings.ReplaceAll(key, "\n", `\n`)
	indented := strings.ReplaceAll(key, "\n", "\n    ")
	res := scanHome(t, tree{
		".cursor/a.json":     "{\n\"private_key\":\"" + escaped + "\\n\"}",
		".cursor/b.yaml":     "x:\n  private_key: |\n    " + indented + "\n",
		".codex/config.toml": "# x\na = \"" + escaped + "\"\nb = \"\"\"\n" + key + "\n\"\"\"\nc = \"\"\"" + key + "\"\"\"\n",
		".aws/credentials":   "[a]\nprivate_key = " + key + "\n",
		".env":               "QUOTED=\"" + key + "\"\nBARE=" + key + "\nESCAPED=\"" + escaped + "\"\nCRLF='" + strings.ReplaceAll(key, "\n", "\r\n") + "'\n",
		".npmrc":             "key=" + escaped + "\n",
	})
	assertFindings(t, res,
		"~/.aws/credentials:2 [a].private_key | private-key | aws-cli local | api_key aws",
		"~/.codex/config.toml:2 a | private-key | codex ai-cli | api_key unknown",
		"~/.codex/config.toml:4 b | private-key | codex ai-cli | api_key unknown",
		"~/.codex/config.toml:19 c | private-key | codex ai-cli | api_key unknown",
		"~/.cursor/a.json:2 private_key | private-key | cursor ai-cli | api_key unknown",
		"~/.cursor/b.yaml:3 x.private_key | private-key | cursor ai-cli | api_key unknown",
		"~/.env:1 QUOTED | private-key | dotenv local | api_key unknown",
		"~/.env:15 BARE | private-key | dotenv local | api_key unknown",
		"~/.env:29 ESCAPED | private-key | dotenv local | api_key unknown",
		"~/.env:30 CRLF | private-key | dotenv local | api_key unknown",
		"~/.npmrc:1 key | private-key | npm local | api_key unknown")
	for _, f := range res.Findings {
		if f.Fingerprint == "" || f.Fingerprint != res.Findings[0].Fingerprint {
			t.Errorf("%s:%d has another fingerprint", f.Path, f.Line)
		}
	}
}

// A fragment of a key would pass for a placeholder or for another key.
func TestAPrivateKeyWithoutItsEndIsReportedOnceWithoutAFingerprint(t *testing.T) {
	cut := strings.TrimSuffix(pemKey("\n"), "\n"+pemFooter)
	short := pemHeader + "\n" + body(base64Al, 40)
	escape := func(s string) string { return strings.ReplaceAll(s, "\n", `\n`) }
	for name, files := range map[string]tree{
		"bare in .env":       {".env": "PRIVATE_KEY=" + cut + "\n"},
		"short in .env":      {".env": "PRIVATE_KEY=" + short + "\n"},
		"unclosed quote":     {".env": "PRIVATE_KEY=\"" + cut + "\n"},
		"closed quote":       {".env": "PRIVATE_KEY=\"" + cut + "\"\n"},
		"one quoted line":    {".env": "PRIVATE_KEY=\"" + escape(short) + "\"\n"},
		"header only":        {".env": "PRIVATE_KEY=\"" + pemHeader + "\"\n"},
		"JSON string":        {".cursor/a.json": `{"private_key":"` + escape(cut) + `"}`},
		"short JSON string":  {".cursor/a.json": `{"private_key":"` + escape(short) + `"}`},
		"YAML block":         {".cursor/a.yaml": "private_key: |\n  " + strings.ReplaceAll(cut, "\n", "\n  ")},
		"more than 200 rows": {".env": "PRIVATE_KEY=" + pemHeader + strings.Repeat("\n"+body(base64Al, 64), 201) + "\n" + pemFooter},
	} {
		res := scanHome(t, files)
		if len(res.Findings) != 1 || res.Findings[0].Rule != "private-key" || res.Findings[0].Fingerprint != "" {
			t.Errorf("%s: %d findings, want one private key without a fingerprint", name, len(res.Findings))
		}
	}
}

func TestAHeaderWithoutAnEndDoesNotHideWhatFollows(t *testing.T) {
	assertFindings(t, scanHome(t, tree{
		".cursor/a.yaml": "run: |\n  echo '" + pemHeader + "' > x\n  curl -u " + githubPAT() + "\n  " + strings.ReplaceAll(pemKey("\n"), "\n", "\n  "),
		".env":           "A=" + pemHeader + "\nB_TOKEN=" + shapeless() + "\nC=" + pemKey("\n"),
	}),
		"~/.cursor/a.yaml:2 run | private-key | cursor ai-cli | api_key unknown",
		"~/.cursor/a.yaml:3 run | github-pat-classic | cursor ai-cli | pat github",
		"~/.cursor/a.yaml:4 run | private-key | cursor ai-cli | api_key unknown",
		"~/.env:1 A | private-key | dotenv local | api_key unknown",
		"~/.env:2 B_TOKEN | generic-secret | dotenv local | api_key unknown",
		"~/.env:3 C | private-key | dotenv local | api_key unknown")
}

func TestATokenBehindAHeaderOnTheSameLineIsFound(t *testing.T) {
	for name, files := range map[string]tree{
		"workflow block":     {".github/workflows/a.yml": "jobs:\n  a:\n    steps:\n      - run: |\n          echo '" + certHeader + "' > c; curl -u x:" + githubPAT() + " https://h/\n"},
		"MCP environment":    {".mcp.json": `{"mcpServers":{"a":{"command":"x","env":{"C":"` + certHeader + " " + githubPAT() + `"}}}}`},
		"JSON escape":        {".mcp.json": `{"mcpServers":{"a":{"command":"x","env":{"C":"` + certHeader + `\t` + githubPAT() + `"}}}}`},
		"YAML escape":        {".gitlab-ci.yml": "a:\n  script: \"" + certHeader + `\t` + githubPAT() + "\"\n"},
		"quoted value":       {".env": "C=\"" + certHeader + " " + githubPAT() + "\"\n"},
		"bare value":         {".env": "C=" + certHeader + " " + githubPAT() + "\n"},
		"comment":            {".env": "# " + certHeader + " " + githubPAT() + "\n"},
		"npmrc comment":      {".npmrc": "# " + certHeader + " " + githubPAT() + "\n"},
		"private key header": {".env": "C=\"" + pemHeader + " " + githubPAT() + "\"\n"},
	} {
		found := slices.ContainsFunc(scanRepo(t, files).Findings, func(f finding.Finding) bool { return f.Rule == "github-pat-classic" })
		if !found {
			t.Errorf("%s: the token is not found", name)
		}
	}
}

func TestATokenBehindAHeaderHasThePlaceOfItsValue(t *testing.T) {
	assertFindings(t, scanRepo(t, tree{".env": "C=\"" + certHeader + " " + githubPAT() + "\"\n"}),
		".env:1 C | github-pat-classic | dotenv local | pat github")
}

func TestEveryTokenOnTheLineOfAHeaderIsReported(t *testing.T) {
	for name, tc := range map[string]struct {
		path, before, after, key string
		more                     []string
	}{
		"quoted":             {".env", "C=\"" + certHeader + " ", "\"", "C", nil},
		"before the header":  {".env", "C=\"", " " + certHeader + "\"", "C", nil},
		"comment":            {".env", "# " + certHeader + " ", "", "(comment)", nil},
		"bare":               {".env", "C=" + certHeader + " ", "", "(other text)", nil},
		"glued":              {".env", "C=\"" + certHeader, certHeader + "\"", "C", nil},
		"private key header": {".env", "C=\"" + pemHeader + " ", "\"", "C", []string{"private-key"}},
		"MCP server":         {".mcp.json", `{"mcpServers":{"a":{"env":{"C":"` + certHeader + " ", `"}}}}`, "mcpServers.a.env.C", nil},
		"escape":             {".mcp.json", `{"mcpServers":{"a":{"env":{"C":"` + certHeader + `\t`, `"}}}}`, "mcpServers.a.env.C", nil},
	} {
		text := tc.before + githubPAT() + " " + awsKeyID() + " " + anthropicKey() + tc.after + "\n"
		var got []string
		for _, f := range scanRepo(t, tree{tc.path: text}).Findings {
			if f.Key != tc.key {
				t.Errorf("%s: %s has the key %s, want %s", name, f.Rule, f.Key, tc.key)
			}
			got = append(got, f.Rule)
		}
		slices.Sort(got)
		want := append([]string{"anthropic-api-key", "aws-access-key-id", "github-pat-classic"}, tc.more...)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
}

func TestATokenInTheBlockOfAPrivateKeyDoesNotHideTheKey(t *testing.T) {
	key := pemKey("\n")
	oneLine := strings.ReplaceAll(key, "\n", `\n`) // as in a dotenv value
	alone := scanRepo(t, tree{".env": "C=\"" + key + "\"\n"}).Findings[0].Fingerprint
	for name, value := range map[string]string{
		"before the header":           githubPAT() + " " + key,
		"in the body":                 strings.Replace(key, "\n"+pemFooter, "\n"+githubPAT()+"\n"+pemFooter, 1),
		"after the footer":            key + " " + githubPAT(),
		"one line, before the header": githubPAT() + `\n` + oneLine,
		"one line, in the body":       strings.Replace(oneLine, `\n`+pemFooter, `\n`+githubPAT()+`\n`+pemFooter, 1),
		"one line, after the footer":  oneLine + `\n` + githubPAT(),
	} {
		for form, text := range map[string]string{"quoted": "C=\"" + value + "\"\n", "bare": "C=" + value + "\n", "other text": "x " + value + "\n"} {
			rules := map[string]int{}
			for _, f := range scanRepo(t, tree{".env": text}).Findings {
				rules[f.Rule]++
				if f.Rule == "private-key" && f.Fingerprint != alone {
					t.Errorf("%s, %s: the fingerprint is not that of the key", name, form)
				}
			}
			if len(rules) != 2 || rules["private-key"] != 1 || rules["github-pat-classic"] != 1 {
				t.Errorf("%s, %s: %v, want the key and the token, each once", name, form, rules)
			}
		}
	}
}

func TestEveryLineBetweenTheLinesOfACertificateIsRead(t *testing.T) {
	assertFindings(t, scanRepo(t, tree{
		".env": "C=\"" + certHeader + "\n" + githubPAT() + "\n" + body(base64Al, 64) + "\n" + awsKeyID() + "\n" + certFooter + " " + anthropicKey() + "\"\n",
	}),
		".env:2 C | github-pat-classic | dotenv local | pat github",
		".env:4 C | aws-access-key-id | dotenv local | cloud_key aws",
		".env:5 C | anthropic-api-key | dotenv local | api_key anthropic")
}

func TestTokensGluedToEachOtherInABlockAreAllReported(t *testing.T) {
	assertFindings(t, scanRepo(t, tree{
		".env": "C=\"" + certHeader + "\n" + githubPAT() + "." + awsKeyID() + "." + anthropicKey() + "\n" + certFooter + "\"\n",
	}),
		".env:2 C | anthropic-api-key | dotenv local | api_key anthropic",
		".env:2 C | aws-access-key-id | dotenv local | cloud_key aws",
		".env:2 C | github-pat-classic | dotenv local | pat github")
}

func TestATokenGluedToTheBodyOfAPrivateKeyDoesNotHideTheKey(t *testing.T) {
	assertFindings(t, scanRepo(t, tree{
		".env": "C=\"" + pemHeader + "\n" + githubPAT() + "." + body(alnum, 64) + "\n" + pemFooter + "\"\n",
	}),
		".env:1 C | private-key | dotenv local | api_key unknown",
		".env:2 C | github-pat-classic | dotenv local | pat github")
}

func TestAWorkflowThatWritesAKeyFromASecretHoldsNoKey(t *testing.T) {
	assertFindings(t, scanRepo(t, tree{".github/workflows/a.yml": "jobs:\n  a:\n    steps:\n      - run: |\n" +
		"          echo \"" + pemHeader + "\" > \"$RUNNER_TEMP/key.pem\"\n" +
		"          echo \"${{ secrets.KEY_BODY }}\" | fold -w 64 >> \"$RUNNER_TEMP/key.pem\"\n" +
		"          echo \"" + pemFooter + "\" >> \"$RUNNER_TEMP/key.pem\"\n"}))
}

func TestAYAMLAliasIsNotFollowed(t *testing.T) {
	assertFindings(t, scanHome(t, tree{".continue/config.yaml": "a: &x\n  apiKey: " + shapeless() + "\nb: *x\nc:\n  <<: *x\n"}),
		"~/.continue/config.yaml:2 a.apiKey | generic-secret | continue ai-cli | api_key unknown")
}

func TestEveryKindOfLineEndGivesTheSameFindings(t *testing.T) {
	files := tree{
		".env":                    "A_TOKEN=" + shapeless() + "\n# " + githubPAT() + "\nB_TOKEN=\"" + shapeless() + "\"\nPRIVATE_KEY=\"" + pemKey("\n") + "\"\n",
		".npmrc":                  "a=b\n//r/:_authToken=" + shapeless() + "\n",
		".mcp.json":               "{\"mcpServers\":{\n\"a\":{\"env\":{\n\"A_TOKEN\":\"" + shapeless() + "\"}}}}\n",
		".github/workflows/a.yml": "on: push\njobs:\n  a:\n    steps:\n      - run: |\n          echo\n          echo " + githubPAT() + " # " + githubPAT() + "\n",
	}
	ended := func(eol string) []string {
		changed := tree{}
		for path, text := range files {
			changed[path] = strings.ReplaceAll(text, "\n", eol)
		}
		var got []string
		for _, f := range scanRepo(t, changed).Findings {
			got = append(got, describe(f)+" "+f.Fingerprint)
		}
		return got
	}
	want := ended("\n")
	if len(want) < 7 {
		t.Fatalf("%d findings, want at least 7", len(want))
	}
	for name, eol := range map[string]string{"Windows": "\r\n", "old Mac": "\r"} {
		if got := ended(eol); !slices.Equal(got, want) {
			t.Errorf("%s:\n%s\nwant:\n%s", name, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

func TestAByteOrderMarkIsIgnored(t *testing.T) {
	const bom = "\ufeff"
	res := scanHome(t, tree{
		".env":           bom + "API_TOKEN=" + shapeless(),
		".cursor/a.json": bom + `{"apiKey":"` + shapeless() + `"}`,
	})
	if len(res.Findings) != 2 || len(res.Skipped) != 0 {
		t.Errorf("%d findings, skipped %v", len(res.Findings), res.Skipped)
	}
}

func TestADuplicateYAMLKeyHidesNothing(t *testing.T) {
	name := githubPAT()
	res := scanHome(t, tree{".continue/config.yaml": name + ": {apiKey: " + shapeless() + "}\n" + name + ": {apiKey: " + shapeless() + "}\n"})
	assertFindings(t, res,
		"~/.continue/config.yaml:1 (other text) | github-pat-classic | continue ai-cli | pat github",
		"~/.continue/config.yaml:1 ghp_[redacted].apiKey | generic-secret | continue ai-cli | api_key unknown",
		"~/.continue/config.yaml:2 (other text) | github-pat-classic | continue ai-cli | pat github",
		"~/.continue/config.yaml:2 ghp_[redacted].apiKey | generic-secret | continue ai-cli | api_key unknown")
	assertSkipped(t, res)
}

func TestATokenInAListIsFoundNextToAnotherSecretOnTheLine(t *testing.T) {
	list := func() string { return `["--key", "` + githubPAT() + `"]` }
	assertFindings(t, scanHome(t, tree{
		".codex/config.toml": "[mcp_servers]\ns = { args = " + list() + ", env = { A_TOKEN = \"" + shapeless() + "\" } }\n",
		".cursor/a.jsonc":    `"apiKey": "` + shapeless() + `", "args": ` + list(),
	}),
		"~/.codex/config.toml:2 mcp_servers.s | github-pat-classic | codex mcp | pat github",
		"~/.codex/config.toml:2 mcp_servers.s.A_TOKEN | generic-secret | codex mcp | mcp_env unknown",
		"~/.cursor/a.jsonc:1 apiKey | generic-secret | cursor ai-cli | api_key unknown",
		"~/.cursor/a.jsonc:1 args | github-pat-classic | cursor ai-cli | pat github")
}

// The end of a name says what its value is, however long the name is.
func TestAShapelessSecretUnderAVeryLongNameIsFound(t *testing.T) {
	one(t, scanHome(t, tree{".env": strings.Repeat("SERVICE_", 100) + "API_KEY=" + shapeless()}))
}
