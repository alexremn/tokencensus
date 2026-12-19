// SPDX-License-Identifier: Apache-2.0

package discover_test

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

// check passes on a file without findings, so a token in a line that its reader
// does not understand must be found like any other.
func TestATokenIsFoundWhereverItStandsInAFile(t *testing.T) {
	const other = "(other text)"
	tok, second := githubPAT(), "npm_"+body(alnum, 36)
	farQuote := "A=\"x\n" + strings.Repeat("line\n", 250) + "echo @@\n\""
	for name, tc := range map[string]struct {
		path, content string
		want          []string // line and key
	}{
		"dotenv, colon":                {".env", "GITHUB_TOKEN: @@", []string{"1 " + other}},
		"dotenv, bare token":           {".env", "\n@@\n", []string{"2 " + other}},
		"dotenv, Windows":              {".env", "set GITHUB_TOKEN=@@\n$env:GITHUB_TOKEN=\"@@\"", []string{"1 " + other, "2 " + other}},
		"dotenv, odd names":            {".env", "MY TOKEN=@@\n1TOKEN=@@\nA/B=@@", []string{"1 " + other, "2 " + other, "3 " + other}},
		"dotenv, continuation":         {".env", "GITHUB_TOKEN=\\\n@@\nB=x \\\n  @@", []string{"2 " + other, "4 " + other}},
		"dotenv, merge conflict":       {".env", "<<<<<<< HEAD\nA_TOKEN=@@\n=======\n>>>>>>> @@", []string{"2 A_TOKEN", "4 " + other}},
		"dotenv, quote far below":      {".env", farQuote, []string{"252 " + other}},
		"dotenv, after a word":         {".env", "export @@", []string{"1 " + other}},
		"dotenv, name":                 {".env", "@@=1", []string{"1 " + other}},
		"dotenv, one line, two places": {".env", "A=@@\n@@: @@", []string{"1 A", "2 " + other, "2 " + other}},
		"dotenv, example":              {".env.example", "GITHUB_TOKEN: @@", []string{"1 " + other}},
		"dotenv, private key":          {".env", "a\n" + pemKey("\n"), []string{"2 " + other}},
		"dotenv, headers of keys":      {".env", "a " + pemHeader + " " + pemHeader, []string{"1 " + other}},
		"dotenv, spaced value":         {".env", "A = @@ and %%", []string{"1 A"}},
		"npmrc, no equals sign":        {".npmrc", "//registry.npmjs.org/:_authToken @@\n@@", []string{"1 " + other, "2 " + other}},
		"npmrc, name":                  {".npmrc", "//host/@@/:x=1\n[@@]", []string{"1 " + other, "2 " + other}},
		"INI":                          {".aws/credentials", "[a @@]\n@@\n  @@", []string{"1 " + other, "2 " + other, "3 " + other}},
		"INI, name":                    {".pypirc", "@@ = x\n= @@", []string{"1 " + other, "2 " + other}},
		"netrc, macro":                 {".netrc", "macdef init\n@@\n\nmachine a login b password x", []string{"2 " + other}},
		"netrc, other words":           {".netrc", "@@\nmachine @@ login b\nport @@", []string{"1 " + other, "2 " + other, "3 " + other}},
		"netrc, login":                 {".netrc", "machine a login @@", []string{"1 machine a.login"}},
		"TOML":                         {".codex/config.toml", "@@\n[a.@@]\n@@ = 1\n[b\nx = @@\ny = \"\"\"\n@@\n\"\"\"", []string{"1 ", "2 " + other, "3 " + other, "5 a.ghp_[redacted].x", "7 a.ghp_[redacted].y"}},
		"JSON, name":                   {".cursor/a.json", "{\n\"@@\":{\"a\":1},\"b\":\"@@\"}", []string{"2 " + other, "2 b"}},
		"JSON, malformed":              {".cursor/a.json", "{\n\"@@\":{\"a\":1,@@\n}", []string{"2 " + other, "2 a"}},
		"YAML, name":                   {".cursor/a.yaml", "@@: a\nb: {@@: 1}\n? [@@]\n: c", []string{"1 " + other, "2 " + other, "3 " + other}},
		"YAML, alias and tag":          {".cursor/a.yaml", "a: &@@ b\nc: *@@\nd: !@@ e", []string{"1 " + other, "2 " + other, "3 " + other}},
		"workflow, name":               {workflowPath, "on: push\njobs: {@@: {}}", []string{"2 " + other}},
		"kubeconfig, unread fields":    {".kube/config", "clusters: [{name: @@}]\nusers:\n- name: @@\n  user: {exec: {args: [@@], env: [{name: A, value: @@}]}}", []string{"1 " + other, "3 " + other, "4 " + other, "4 users[ghp_[redacted]].exec.env.A"}},
		"gh":                           {".config/gh/hosts.yml", "github.com:\n  oauth_token: @@\n  @@: x", []string{"2 github.com.oauth_token", "3 " + other}},
	} {
		content := strings.NewReplacer("@@", tok, "%%", second).Replace(tc.content)
		if got := places(t, tc.path, content); !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestTheTextOfEveryFileIsChecked(t *testing.T) {
	const want = ":1 (other text) | aws-access-key-id | dotenv local | cloud_key aws"
	line := func() string { return "key: " + awsKeyID() } // the shortest token
	assertFindings(t, scanRepo(t, tree{".env": line(), "a/.env": line(), "b/.env": line()}), ".env"+want, "a/.env"+want, "b/.env"+want)
}

// What a reader looked at and dismissed is not looked at again without its name.
func TestADismissedValueIsNotFoundAgain(t *testing.T) {
	firebase, anon := "AIza"+body(alnum, 35), jwt(`{"role":"anon"}`)
	for path, content := range map[string]string{
		".env":               "NEXT_PUBLIC_FIREBASE_API_KEY=" + firebase + "\nNEXT_PUBLIC_SUPABASE_ANON_KEY=\"" + anon + "\"\n",
		".cursor/a.json":     `{"public":{"firebaseApiKey":1},"NEXT_PUBLIC_FIREBASE_API_KEY":"` + firebase + `","list":["a\nb",{"anonKey":"` + anon + `"}]}`,
		".cursor/a.yaml":     "NEXT_PUBLIC_FIREBASE_API_KEY: >-\n  " + firebase + "\nanonKey: '" + anon + "'\n",
		".codex/config.toml": "NEXT_PUBLIC_FIREBASE_API_KEY = \"" + firebase + "\"\nanon_key = '" + anon + "'\n",
	} {
		if got := places(t, path, content); len(got) != 0 {
			t.Errorf("%s: got %q", path, got)
		}
	}
}

func TestProseAddsNoFinding(t *testing.T) {
	prose := "The password is " + shapeless() + " and the api_key: " + shapeless() + "\ntoken " + shapeless() +
		"\nsee ghp_ and sk-ant-api03- or ghp_" + strings.Repeat("x", 36) + "\n-----BEGIN CERTIFICATE-----\n" + body(base64Al, 64) + "\n-----END CERTIFICATE-----\n"
	for _, path := range []string{".env", ".npmrc", ".aws/credentials", ".pypirc", ".codex/config.toml", ".cursor/a.yml", ".cursor/a.jsonc", workflowPath} {
		for _, key := range places(t, path, prose) {
			if strings.Contains(key, "(") {
				t.Errorf("%s: got %q", path, key)
			}
		}
	}
}

// PowerShell writes UTF-16 when its output goes to a file.
func TestAFileInUTF16IsRead(t *testing.T) {
	text := "GITHUB_TOKEN=" + githubPAT() + "\r\nB=1\r\n"
	encode := func(littleEndian bool, units ...uint16) string {
		var b []byte
		for _, u := range append(units, utf16.Encode([]rune(text))...) {
			if littleEndian {
				b = append(b, byte(u), byte(u>>8))
			} else {
				b = append(b, byte(u>>8), byte(u))
			}
		}
		return string(b)
	}
	for name, content := range map[string]string{
		"little endian": encode(true, 0xfeff), "big endian": encode(false, 0xfeff), "no mark": encode(true),
	} {
		if got := places(t, ".env", content); !slices.Equal(got, []string{"1 GITHUB_TOKEN"}) {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

// A file that only has the name of a runner's config says nothing about one.
func TestAnUnrelatedConfigTomlIsNotSearched(t *testing.T) {
	assertFindings(t, scanRepo(t, tree{"config.toml": "a = \"" + githubPAT() + "\"\n"}))
}
