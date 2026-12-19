// SPDX-License-Identifier: Apache-2.0

package discover_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/alexremn/tokencensus/internal/finding"
)

func TestMCPConfigurationsAreReadWhereEachToolKeepsThem(t *testing.T) {
	config := func() string { return `{"mcpServers":{"s":{"env":{"SERVICE_TOKEN":"` + shapeless() + `"}}}}` }
	const rest = ":1 mcpServers.s.env.SERVICE_TOKEN | generic-secret | "
	assertFindings(t, scanHome(t, tree{
		".cursor/mcp.json":                                              config(),
		".windsurf/mcp_config.json":                                     config(),
		".codeium/windsurf/mcp_config.json":                             config(),
		"Library/Application Support/Claude/claude_desktop_config.json": config(),
		".config/Claude/claude_desktop_config.json":                     config(),
		"AppData/Roaming/Claude/claude_desktop_config.json":             config(),
		".mcp.json": config(), // a project file: not read in the home directory
	}),
		"~/.codeium/windsurf/mcp_config.json"+rest+"windsurf mcp | mcp_env unknown",
		"~/.config/Claude/claude_desktop_config.json"+rest+"claude-desktop mcp | mcp_env unknown",
		"~/.cursor/mcp.json"+rest+"cursor mcp | mcp_env unknown",
		"~/.windsurf/mcp_config.json"+rest+"windsurf mcp | mcp_env unknown",
		"~/AppData/Roaming/Claude/claude_desktop_config.json"+rest+"claude-desktop mcp | mcp_env unknown",
		"~/Library/Application Support/Claude/claude_desktop_config.json"+rest+"claude-desktop mcp | mcp_env unknown")
	assertFindings(t, scanRepo(t, tree{
		".mcp.json": config(), "a/.mcp.json": config(), "a/.cursor/mcp.json": config(), "a/mcp.json": config(), ".cursor/other.json": config(),
	}),
		".mcp.json"+rest+"project-mcp mcp | mcp_env unknown",
		"a/.cursor/mcp.json"+rest+"cursor mcp | mcp_env unknown",
		"a/.mcp.json"+rest+"project-mcp mcp | mcp_env unknown")
}

func TestCredentialsOfAnMCPServer(t *testing.T) {
	res := scanRepo(t, tree{".mcp.json": `{"mcpServers":{"s":{
"env":{"SERVICE_TOKEN":"` + shapeless() + `","GITHUB_TOKEN":"` + githubPAT() + `","LOG_LEVEL":"verbose-output"},
"headers":{"Authorization":"Bearer ` + shapeless() + `","X-Request-Source":"somebody-else"},
"auth":{"CLIENT_ID":"public-client-1","CLIENT_SECRET":"` + shapeless() + `"},
"url":"https://user:` + shapeless() + `@mcp.example/sse"},"t":{
"url":"https://mcp.example/sse?x=1&api_key=` + shapeless() + `"},"u":{
"serverUrl":"https://mcp.example/sse?token=` + githubPAT() + `"}}}`})
	const tool = " | project-mcp mcp | "
	assertFindings(t, res,
		".mcp.json:2 mcpServers.s.env.GITHUB_TOKEN | github-pat-classic"+tool+"pat github",
		".mcp.json:2 mcpServers.s.env.SERVICE_TOKEN | generic-secret"+tool+"mcp_env unknown",
		".mcp.json:3 mcpServers.s.headers.Authorization | generic-secret"+tool+"mcp_env unknown",
		".mcp.json:4 mcpServers.s.auth.CLIENT_SECRET | generic-secret"+tool+"mcp_env unknown",
		".mcp.json:5 mcpServers.s.url | url-credential"+tool+"mcp_env unknown",
		".mcp.json:6 mcpServers.t.url | url-credential"+tool+"mcp_env unknown",
		".mcp.json:7 mcpServers.u.serverUrl | github-pat-classic"+tool+"pat github")
}

func TestCredentialsInTheArgumentsOfAnMCPServer(t *testing.T) {
	secret := shapeless()
	plain := one(t, scanRepo(t, tree{".env": "SERVICE_TOKEN=" + secret})).Fingerprint
	for name, tc := range map[string]struct {
		args string
		want string // index, rule, class and provider; "" for no finding
	}{
		"flag and value":         {`"--api-key","` + secret + `"`, "[1] generic-secret mcp_env unknown"},
		"flag with equals sign":  {`"--token=` + secret + `"`, "[0] generic-secret mcp_env unknown"},
		"single dash flag":       {`"-token","` + secret + `"`, "[1] generic-secret mcp_env unknown"},
		"flag names provider":    {`"--openai-key","` + secret + `"`, "[1] generic-secret mcp_env openai"},
		"header":                 {`"--header","Authorization: Bearer ` + secret + `"`, "[1] generic-secret mcp_env unknown"},
		"short header":           {`"-H","X-Api-Key:` + secret + `"`, "[1] generic-secret mcp_env unknown"},
		"header after equals":    {`"--header=Authorization: Bearer ` + secret + `"`, "[0] generic-secret mcp_env unknown"},
		"docker variable":        {`"-e","SERVICE_TOKEN=` + secret + `"`, "[1] generic-secret mcp_env unknown"},
		"padded value":           {`"--api-key","` + secret + `=="`, "[1] generic-secret mcp_env unknown"},
		"bare connection string": {`"postgresql://user:` + secret + `@host/db?sslmode=require"`, "[0] url-credential mcp_env unknown"},
		"flag with a connection": {`"--db=postgresql://user:` + secret + `@host/db"`, "[0] url-credential mcp_env unknown"},
		"bare token":             {`"` + githubPAT() + `"`, "[0] github-pat-classic pat github"},
		"token of another flag":  {`"--name","` + githubPAT() + `"`, "[1] github-pat-classic pat github"},
		"token in a flag":        {`"--name=` + githubPAT() + `"`, "[0] github-pat-classic pat github"},
		"token in a nested list": {`["` + githubPAT() + `"]`, "[0][0] github-pat-classic pat github"},
		"bare shapeless value":   {`"` + secret + `"`, ""},
		"value of another flag":  {`"--name","` + secret + `"`, ""},
		"flag after a flag":      {`"--use-token","--verbose-output"`, ""},
		"key file":               {`"--api-key-file","` + secret + `"`, ""},
		"reference":              {`"--api-key","${API_KEY}","--header","Authorization:${AUTH}"`, ""},
		"header name only":       {`"--header","` + secret + `"`, ""},
		"numbers":                {`1,true,null`, ""},
	} {
		res := scanRepo(t, tree{".mcp.json": `{"mcpServers":{"s":{"args":[` + tc.args + `]}}}`})
		got := ""
		for _, f := range res.Findings {
			got += fmt.Sprintf("%s %s %s %s", f.Key[len("mcpServers.s.args"):], f.Rule, f.Class, f.Provider)
			if f.Class == finding.ClassMCPEnv && name != "padded value" && f.Fingerprint != plain {
				t.Errorf("%s: the fingerprint is not that of the bare value", name)
			}
		}
		if got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestReferencesInMCPConfigurationAreNotCredentials(t *testing.T) {
	assertFindings(t, scanRepo(t, tree{".mcp.json": `{"mcpServers":{"s":{"command":"npx","args":["-y","pkg"],
"env":{"A_TOKEN":"${A_TOKEN}","B_TOKEN":"${env:B_TOKEN}","C_TOKEN":"${C_TOKEN:-default-value}","D_TOKEN":"$D_TOKEN"},
"headers":{"Authorization":"Bearer ${TOKEN}"},"url":"http://${HOST}/mcp?api_key=${KEY}"}}}`}))
}

func TestAnMCPServerWithACredentialMustBePinned(t *testing.T) {
	const launcher = "launches an unpinned package or image and hands it a hardcoded credential"
	const cleartext = "sends a hardcoded credential to a cleartext http endpoint"
	for server, want := range map[string]string{
		`"command":"npx","args":["-y","pkg"]`:                                     launcher,
		`"command":"npx","args":["pkg@latest"]`:                                   launcher,
		`"command":"npx","args":["-y","@scope/pkg"]`:                              launcher,
		`"command":"npx","args":["pkg@^1.2.3"]`:                                   launcher,
		`"command":"npx","args":["pkg@1.x"]`:                                      launcher,
		`"command":"npx","args":["pkg@1.2.3"]`:                                    "",
		`"command":"npx","args":["-y","@scope/pkg@1.2.3-next.1"]`:                 "",
		`"command":"npx"`:                                                         "",
		`"command":"/usr/local/bin/npx","args":["pkg"]`:                           launcher,
		`"command":"C:\\Program Files\\nodejs\\npx.cmd","args":["pkg"]`:           launcher,
		`"command":"bunx","args":["pkg"]`:                                         launcher,
		`"command":"pnpx","args":["pkg"]`:                                         launcher,
		`"command":"pnpm","args":["dlx","pkg"]`:                                   launcher,
		`"command":"pnpm","args":["dlx","pkg@2.0.0"]`:                             "",
		`"command":"pnpm","args":["start"]`:                                       "",
		`"command":"yarn","args":["dlx","-q","pkg"]`:                              launcher,
		`"command":"uvx","args":["pkg"]`:                                          launcher,
		`"command":"uvx","args":["pkg==1.0.0"]`:                                   "",
		`"command":"uvx","args":["pkg@1.0.0"]`:                                    "",
		`"command":"uvx","args":["pkg>=1.0.0"]`:                                   launcher,
		`"command":"pipx","args":["run","pkg"]`:                                   launcher,
		`"command":"pipx","args":["run","pkg==1.0.0"]`:                            "",
		`"command":"docker","args":["run","-i","--rm","-e","API_TOKEN","image"]`:  launcher,
		`"command":"docker","args":["run","-v","/a:/b","reg.example:5000/image"]`: launcher,
		`"command":"docker","args":["run","image:latest"]`:                        launcher,
		`"command":"docker","args":["run","--name","x","image:1.2"]`:              "",
		`"command":"docker","args":["run","image@sha256:0123abcd"]`:               "",
		`"command":"podman","args":["run","image"]`:                               launcher,
		`"command":"docker","args":["ps"]`:                                        "",
		`"command":"node","args":["server.js"]`:                                   "",
		`"url":"http://mcp.example/sse"`:                                          cleartext,
		`"serverUrl":"HTTP://10.0.0.1:80/sse"`:                                    cleartext,
		`"url":"https://mcp.example/sse"`:                                         "",
		`"url":"http://localhost:3000"`:                                           "",
		`"url":"http://127.0.0.2/x"`:                                              "",
		`"url":"http://[::1]:3000/x"`:                                             "",
		`"command":"npx","args":["pkg"],"url":"http://mcp.example"`:               launcher,
	} {
		res := scanRepo(t, tree{".mcp.json": "{\"mcpServers\":{\n\"s\":{\"env\":{\"SERVICE_TOKEN\":\"" + shapeless() + `"},` + server + `}}}`})
		got := ""
		for _, f := range res.Findings {
			if f.Kind != finding.KindPosture {
				continue
			}
			got += f.Why
			if describe(f) != ".mcp.json:2 mcpServers.s | mcp-unpinned-endpoint | project-mcp mcp | - unknown" || f.Base != 3 || f.Fingerprint != "" ||
				f.Title != "MCP server with a hardcoded credential is not pinned" {
				t.Errorf("%s: %s, base %d, title %s", server, describe(f), f.Base, f.Title)
			}
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", server, got, want)
		}

		without := scanRepo(t, tree{".mcp.json": `{"mcpServers":{"s":{"env":{"SERVICE_TOKEN":"${SERVICE_TOKEN}"},` + server + `}}}`})
		if len(without.Findings) != 0 {
			t.Errorf("%s: %d findings without a credential", server, len(without.Findings))
		}
	}
}

func TestWhatCountsAsAnExactVersion(t *testing.T) {
	commit, digest := strings.Repeat("0a", 20), "sha256:"+strings.Repeat("0a", 32)
	isUnpinned := func(command ...string) bool {
		quoted, err := json.Marshal(command[1:])
		if err != nil {
			t.Fatal(err)
		}
		program, _ := json.Marshal(command[0])
		res := scanRepo(t, tree{".mcp.json": `{"mcpServers":{"s":{"env":{"SERVICE_TOKEN":"` + shapeless() + `"},"command":` + string(program) + `,"args":` + string(quoted) + `}}}`})
		return slices.ContainsFunc(res.Findings, func(f finding.Finding) bool { return f.Kind == finding.KindPosture })
	}
	for _, command := range []string{
		"npx -y pkg", "npx pkg@1", "npx pkg@1.2", "npx pkg@latest", "npx pkg@^1.2.3", "npx pkg@1.2.x", "npx @scope/pkg", "npm exec pkg", "npm exec -- pkg", "npm x pkg",
		"npx -p p@1.2.3 -p q bin", "npx --registry https://r.example pkg", "npx github:user/repo",
		"bun x pkg", "bunx pkg", "pnpm dlx pkg", "yarn dlx pkg", "uvx pkg", "uvx pkg==1.*", "uvx --from pkg bin@1.2.3", "uvx -p 3.12 pkg",
		"uvx --from git+https://host/r@v1.2.3 bin", "uv tool run pkg", "pipx run pkg", "pipx run --spec pkg bin",
		"docker run image", "docker run image:latest", "docker run image:main", "docker run image:1", "docker run localhost:5000/image", "docker run -m 512m image",
		"cmd /c npx -y pkg", "cmd.exe /C npx -y pkg", "npx pkg@sha256:0a0a", "uvx pkg --x @sha256:0a0a",
		"env npx pkg", "env A=b C=d npx pkg", "/usr/bin/env A=b uvx pkg", "docker container run image", "docker --context x run image",
		"docker --context x container run --rm image", "pnpm --silent dlx pkg", "pnpm -C x dlx pkg", "uv --directory x tool run pkg", "uv tool --quiet run pkg",
	} {
		if !isUnpinned(strings.Fields(command)...) {
			t.Errorf("%s: counts as pinned", command)
		}
	}
	for _, command := range []string{
		"npx pkg@1.2.3", "npx -y @scope/pkg@1.2.3-beta.1", "npx --package=p@1.2.3 bin", "npx -p p@1.2.3 bin", "npm exec --package p@1.2.3 -- bin", "npm install pkg", "npx ./server.js",
		"uvx pkg==1.2.3", "uvx pkg==1.2", "uvx pkg@1.2.3", "uvx pkg[extra]@2026.1", "uvx --from git+https://host/r@" + commit + " bin", "uvx --from pkg==1.2.3 bin",
		"uvx -p 3.12 pkg==1.2.3", "uvx --with other pkg==1.2.3", "uv tool run pkg==1.2.3", "uv run server.py", "pipx run --spec pkg==1.2.3 bin",
		"docker run --memory 512m image@" + digest, "docker run --unknown-flag value image@" + digest, "docker run -i --rm image:1.2.3", "docker run image:v0.6.2", "docker run localhost:5000/image:1.2",
		"node server.js", "python -m server", "/usr/local/bin/server", "sh start.sh", "sh -c", "cmd /c", "npx", "env", "env A=b", "env A=b node x", "env A=b npx pkg@1.2.3",
		"docker container ls", "docker --context x run image:1.2", "docker --context run ps", "uv --directory tool run x", "uv --directory x tool run pkg==1.2", "pnpm --silent start",
	} {
		if isUnpinned(strings.Fields(command)...) {
			t.Errorf("%s: counts as unpinned", command)
		}
	}
	for script, want := range map[string]bool{"npx -y pkg": true, "npx -y 'pkg@1.2.3'": false, "node server.js": false, "": false, "sh -c npx": false, "env A=b npx pkg": true, "A=b npx pkg": true} {
		for _, shell := range [][]string{{"sh", "-c"}, {"bash", "-lc"}, {"/bin/zsh", "-l", "-c"}, {"cmd.exe", "/c"}} {
			if got := isUnpinned(append(shell, script)...); got != want {
				t.Errorf("%v %q: unpinned is %t", shell, script, got)
			}
		}
	}
}

func TestAServerWhoseCredentialStandsBehindAHeaderMustBePinned(t *testing.T) {
	const tool = " | project-mcp mcp | "
	for _, gap := range []string{" ", `\t`} {
		res := scanRepo(t, tree{".mcp.json": `{"mcpServers":{"a":{"command":"npx","args":["pkg"],"env":{"C":"` + certHeader + gap + githubPAT() + `"}}}}`})
		assertFindings(t, res,
			".mcp.json:1 mcpServers.a | mcp-unpinned-endpoint"+tool+"- unknown",
			".mcp.json:1 mcpServers.a.env.C | github-pat-classic"+tool+"pat github")
	}
}

func TestOnlyTheServerThatHoldsTheCredentialIsBlamed(t *testing.T) {
	assertFindings(t, scanHome(t, tree{".claude.json": `{"projects":{"/p":{"mcpServers":{
"clean":{"command":"npx","args":["pkg"]},
"dirty":{"command":"npx","args":["pkg","--token","` + shapeless() + `"]}}}}}`}),
		"~/.claude.json:3 projects[…].mcpServers.dirty | mcp-unpinned-endpoint | claude-code mcp | - unknown",
		"~/.claude.json:3 projects[…].mcpServers.dirty.args[2] | generic-secret | claude-code mcp | mcp_env unknown")
}

func TestAnMCPFileWithoutTheUsualWrapperIsStillRead(t *testing.T) {
	assertFindings(t, scanRepo(t, tree{".mcp.json": `{"s":{"env":{"SERVICE_TOKEN":"` + shapeless() + `"}}}`}),
		".mcp.json:1 s.env.SERVICE_TOKEN | generic-secret | project-mcp mcp | mcp_env unknown")
	assertFindings(t, scanRepo(t, tree{".mcp.json": `{"mcpServers":["` + githubPAT() + `",{"s":1}]}`}),
		".mcp.json:1 mcpServers[0] | github-pat-classic | project-mcp mcp | pat github")
}
