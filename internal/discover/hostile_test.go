// SPDX-License-Identifier: Apache-2.0

package discover_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alexremn/tokencensus/internal/discover"
	"github.com/alexremn/tokencensus/internal/finding"
)

// hostileLimit leaves room for a busy machine.
const hostileLimit = 45 * time.Second

// within fails when run takes longer than hostileLimit.
func within(t *testing.T, run func() discover.Result) discover.Result {
	t.Helper()
	done := make(chan discover.Result, 1)
	start := time.Now()
	go func() { done <- run() }()
	select {
	case res := <-done:
		t.Logf("%s in %s, %d findings", t.Name(), time.Since(start).Round(time.Millisecond), len(res.Findings))
		return res
	case <-time.After(hostileLimit):
		t.Fatalf("not finished after %s", hostileLimit)
		return discover.Result{}
	}
}

// fill repeats s up to the size of a hostile file, with room for a wrapper.
func fill(s string) string { return strings.Repeat(s, (hostileSize-1024)/len(s)) }

// upTo repeats s n times, or as often as a part of a hostile file holds it.
func upTo(n int, s string) string { return strings.Repeat(s, min(n, hostileSize*2/3/len(s))) }

func TestHostileFilesAreFinishedQuickly(t *testing.T) {
	var bomb strings.Builder
	bomb.WriteString("a0: &a0 [x,x,x,x,x,x,x,x,x]\n")
	for i := 1; i < 30; i++ {
		fmt.Fprintf(&bomb, "a%d: &a%d [%s*a%d]\n", i, i, strings.Repeat(fmt.Sprintf("*a%d,", i-1), 8), i-1)
	}
	pat, secret := githubPAT(), shapeless()
	long := strings.Repeat("token", hostileSize/4/5)
	nested := strings.Repeat(`{"`+strings.Repeat("k", hostileSize/64)+`":`, 60)

	for name, files := range map[string]tree{
		"JSON: open lists":            {".cursor/a.json": fill("[")},
		"JSON: closed deep lists":     {".cursor/a.json": strings.Repeat("[", hostileSize/3) + strings.Repeat("]", hostileSize/3)},
		"JSON: many strings":          {".cursor/a.json": `{"apiKey":[` + fill(`"abcdefgh",`) + `""]}`},
		"JSON: many strings in limit": {".cursor/a.json": `{"apiKey":[` + upTo(150_000, `"`+secret+`",`) + `""]}`},
		"JSON: many tokens":           {".cursor/a.json": `{"apiKey":[` + fill(`"`+pat+`",`) + `""]}`},
		"JSON: many unclosed pairs":   {".cursor/a.json": fill(`"a":"b",`)},
		"JSON: unclosed quotes":       {".cursor/a.json": fill(`"`)},
		"JSON: backslashes":           {".cursor/a.json": `{"a":"` + fill(`\`)},
		"JSON: one string":            {".cursor/a.json": `{"apiKey":"` + fill("a") + `"}`},
		"JSON: long key, many values": {".cursor/a.json": `{"` + long + `":[` + upTo(100_000, `"`+pat+`",`) + `""]}`},
		"JSON: long nested keys":      {".cursor/a.json": nested + `["` + pat + `"]` + strings.Repeat("}", 60)},
		"JSON: lines in one string":   {".cursor/a.json": `{"apiKey":"` + fill(`abcdefgh\n`) + `"}`},
		"JSON: PEM headers":           {".cursor/a.json": `{"apiKey":"` + fill(pemHeader+`\n`) + `"}`},
		"MCP: many arguments":         {".cursor/mcp.json": `{"mcpServers":{"a":{"command":"npx","args":[` + upTo(150_000, `"--token=`+secret+`",`) + `""]}}}`},
		"MCP: many servers":           {".cursor/mcp.json": `{"mcpServers":{` + upTo(30_000, `"a":{"command":"npx","args":["--token","`+secret+`"]},`) + `"b":{}}}`},
		"YAML: alias bomb":            {".continue/a.yaml": bomb.String()},
		"YAML: open flow lists":       {".continue/a.yaml": fill("[")},
		"YAML: nested blocks":         {".continue/a.yaml": fill("- ")},
		"YAML: many keys":             {".continue/a.yaml": fill("token: abcdefgh\n")},
		"YAML: many documents":        {".continue/a.yaml": fill("---\na\n")},
		"YAML: literal block":         {".continue/a.yaml": "token: |\n" + fill("  abcdefgh\n")},
		"YAML: PEM headers":           {".continue/a.yaml": "token: |\n" + fill("  "+pemHeader+"\n")},
		"YAML: malformed":             {".continue/a.yaml": "}" + fill("a: b\n")},
		"dotenv: many lines":          {".env": fill("A_TOKEN=abcdefgh\n")},
		"dotenv: empty lines":         {".env": fill("\n")},
		"dotenv: open quotes":         {".env": fill("A=\"x\n")},
		"dotenv: alternating quotes":  {".env": fill("A=\"x\nB='x\n")},
		"dotenv: PEM headers":         {".env": fill("A=" + pemHeader + "\n")},
		"dotenv: spaces":              {".env": fill(" ")},
		"dotenv: one value":           {".env": "A_TOKEN=" + fill("a")},
		"dotenv: hashes":              {".env": "A_TOKEN=" + fill(" #")},
		"TOML: one line of pairs":     {".codex/config.toml": fill(`a_token="abcdefgh",`)},
		"TOML: many lines":            {".codex/config.toml": fill("a_token=\"abcdefgh\"\n")},
		"TOML: sections":              {".codex/config.toml": fill("[[a]]\n")},
		"TOML: long section":          {".codex/config.toml": "[" + long + "]\n" + upTo(1<<20, "token=\"abcdefgh\"\n")},
		"TOML: deep section":          {".codex/config.toml": "[" + strings.Repeat("a.", hostileSize/8) + "a]\n" + upTo(1<<20, "token=\"abcdefgh\"\n")},
		"TOML: quotes":                {".codex/config.toml": fill(`"`)},
		"TOML: PEM headers":           {".codex/config.toml": fill(pemHeader + "\n")},
		"TOML: open arguments":        {".codex/config.toml": "[mcp_servers.a]\ncommand='npx'\nargs=[\n" + fill("'x',\n")},
		"TOML: many servers":          {".codex/config.toml": upTo(100_000, "[mcp_servers.a]\ncommand='npx'\nenv.A_TOKEN='"+secret+"'\n")},
		"TOML: long server name":      {".codex/config.toml": "[mcp_servers." + long + "]\n" + upTo(1<<20, "token=\"abcdefgh\"\n")},
		"MCP: one long script":        {".cursor/mcp.json": `{"mcpServers":{"a":{"command":"sh","args":["--token","` + secret + `","-c","npx ` + fill("-p a ") + `"]}}}`},
		"opencode: many entries":      {".opencode/auth.json": `{` + upTo(45_000, `"a":{"type":"api","key":"`+secret+`"},`) + `"b":{}}`},
		"workflow: git commands":      {workflowPath: "on: pull_request_target\njobs: {a: {steps: [{run: \"" + fill("git fetch pull/") + "\"}]}}"},
		"unseen: tokens":              {".env": fill(pat + "\n")},
		"unseen: many words":          {".env": fill("abcdefghij.klmnopqrst ")},
		"unseen: one word":            {".env": fill("a")},
		"unseen: PEM headers, a line": {".env": fill(pemHeader)},
		"unseen: PEM headers":         {".env": fill(pemHeader + "\n")},
		"unseen: zero bytes":          {".env": fill("a\x00b\x00")},
		"unseen: word in a fold":      {".cursor/a.yaml": "a: >\n" + fill("  abcdefghij.klmnopqrst\n")},
		"INI: many lines":             {".aws/credentials": fill("aws_session_token=abcdefgh\n")},
		"INI: sections":               {".aws/credentials": fill("[a]\n")},
		"npmrc: many lines":           {".npmrc": fill("_auth=abcdefgh\n")},
		"netrc: many passwords":       {".netrc": "machine a " + fill("password abcdefgh ")},
		"netrc: many words":           {".netrc": fill("a ")},
		"netrc: open quote":           {".netrc": fill(`machine " password " `)},
		"netrc: long machine":         {".netrc": "machine " + long + " " + upTo(100_000, "password "+pat+" ")},
		"kube: many users":            {".kube/config": "users:\n" + upTo(20_000, "- {name: a, user: {token: "+secret+"}}\n")},
		"kube: many certificates":     {".kube/config": "users:\n" + upTo(15_000, "- {name: a, user: {client-key-data: "+secret+", client-certificate-data: "+strings.Repeat("LS0t", 100)+"}}\n")},
		"workflow: one job, many":     {workflowPath: "on: pull_request_target\njobs: {" + upTo(20_000, "a: {runs-on: x, env: {a: \"${{ secrets.X }}\"}}, ") + "}"},
		"workflow: env and jobs":      {workflowPath: "on: pull_request_target\nenv: {" + upTo(45_000, "a: b, ") + "}\njobs: {" + upTo(30_000, "a: {a: b}, ") + "}"},
		"workflow: many triggers":     {workflowPath: "on: [" + upTo(90_000, "a, ") + "]\njobs: {" + upTo(30_000, "a: {a: b}, ") + "}"},
		"Claude: login fields":        {".claude/.credentials.json": `{"claudeAiOauth":{` + upTo(40_000, `"a":1,`) + upTo(60_000, `"apiKey":"`+secret+`",`) + `"b":1}}`},
		"comments: dotenv":            {".env": fill("# " + pat + "\n")},
		"comments: INI":               {".aws/credentials": fill("; " + pat + "\n")},
		"comments: npmrc":             {".npmrc": fill("# abcdefgh\n")},
		"comments: netrc":             {".netrc": fill("# " + pat + "\n")},
		"comments: TOML":              {".codex/config.toml": fill("# " + pat + "\n")},
		"comments: YAML":              {".continue/a.yaml": fill("# " + pat + "\n")},
		"comments: YAML, empty":       {".continue/a.yaml": fill("#\n")},
		"comments: YAML, apart":       {".continue/a.yaml": fill("# a\n\n")},
		"comments: YAML, after keys":  {".continue/a.yaml": upTo(60_000, "a: 'b' # "+pat+"\n")},
		"comments: YAML, one line":    {".continue/a.yaml": "# " + fill("# ")},
		"comments: YAML, indented":    {".continue/a.yaml": "a:\n" + fill("  # a\n") + "  b: c\n"},
		"comments: YAML, malformed":   {".continue/a.yaml": "}\n" + fill("# "+pat+"\n")},
		"comments: workflow":          {workflowPath: "on: push\n" + fill("# "+pat+"\n")},
		"comments: PEM headers":       {".env": fill("# " + pemHeader + "\n")},
		"YAML: many quoted on a line": {".continue/a.yaml": "[" + upTo(150_000, `"é", `) + "] # " + pat},
		"YAML: many block scalars":    {".continue/a.yaml": upTo(60_000, "a: |\n  b # "+pat+"\n")},
		"workflow: expressions":       {workflowPath: "on: pull_request_target\njobs: {a: {env: {b: \"" + fill("${{ secrets [") + "\"}}}"},
		"workflow: checkouts": {workflowPath: "on: pull_request_target\njobs: {a: {name: \"" + upTo(1_000_000, "#a") + "\", steps: [" +
			upTo(20_000, "{uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1, with: {ref: github.head_ref}}, ") + "]}} # v7"},
		"dotenv: a list":   {".env": "API_KEYS=" + fill("a:1b2c3d4e5f6a7b8c9d0e, ")},
		"json: comments":   {".vscode/mcp.json": "{" + fill("/*\"\"") + "}"},
		"json: commas":     {".gemini/settings.json": "[" + fill(",/**/ ") + "]"},
		"workflow: script": {workflowPath: "on: push\njobs: {a: {b: &x 1}}\nrun: |\n" + fill("  "+pat+"\n")},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, files)
			o := repoOptions(dir)
			o.Home = dir
			res := within(t, func() discover.Result { return scanUnchecked(o) })
			for _, skip := range res.Skipped {
				if skip.Reason == finding.SkipTooLarge {
					t.Error("the file is too large to be read at all")
				}
			}
		})
	}
}

func TestAHostileGitIndexIsFinishedQuickly(t *testing.T) {
	dir := repository(t)
	// A version 4 index: one long name, then entries that each change its last byte.
	index := append([]byte("DIRC"), 0, 0, 0, 4, 0xff, 0xff, 0xff, 0xff)
	entry := func(strip byte, suffix string) {
		index = append(append(append(index, make([]byte, 62)...), strip), suffix+"\x00"...)
	}
	entry(0, strings.Repeat("a", 4000))
	for range 500_000 {
		entry(1, "b")
	}
	if err := os.WriteFile(filepath.Join(dir, ".git", "index"), index, 0o600); err != nil {
		t.Fatal(err)
	}
	within(t, func() discover.Result { return scan(t, repoOptions(dir)) })
}
