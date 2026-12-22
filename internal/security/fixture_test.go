// SPDX-License-Identifier: Apache-2.0

package security_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	upper    = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	letters  = "abcdefghijklmnopqrstuvwxyz" + upper
	alnum    = letters + "0123456789"
	urlSafe  = alnum + "-_"
	base64Al = alnum + "+/"

	// window is how many bytes in a row of a secret count as a leak.
	window = 8
)

type shape struct {
	rule, prefix, lead, alphabet string
	length                       int
}

// shapes has a line for every form of every row of the pattern table: the rule,
// the safe prefix, what stands between the prefix and the generated body, and
// the body.
var shapes = []shape{
	{"anthropic-admin-key", "sk-ant-admin01-", "", urlSafe, 95},
	{"anthropic-api-key", "sk-ant-api03-", "", urlSafe, 95},
	{"anthropic-oauth-access", "sk-ant-oat01-", "", urlSafe, 95},
	{"anthropic-oauth-refresh", "sk-ant-ort01-", "", urlSafe, 95},
	{"anthropic-enterprise-admin-key", "sk-ant-api01-", "", urlSafe, 95},
	{"anthropic-key-other", "sk-ant-", "api04-", urlSafe, 95},
	{"openai-admin-key", "sk-admin-", "", urlSafe, 120},
	{"openai-api-key", "sk-proj-", "", urlSafe, 120},
	{"openai-service-account-key", "sk-svcacct-", "", urlSafe, 120},
	{"openai-api-key-legacy", "sk-", "", alnum, 20}, // the rest is added by tokenOf
	{"openrouter-api-key", "sk-or-v1-", "", alnum, 64},
	{"github-pat-classic", "ghp_", "", alnum, 36},
	{"github-pat-fine-grained", "github_pat_", "", alnum + "_", 82},
	{"github-oauth-token", "gho_", "", alnum, 36},
	{"github-app-user-token", "ghu_", "", alnum, 36},
	{"github-app-installation-token", "ghs_", "", alnum, 36},
	{"github-app-installation-token", "ghs_", "1234567_eyJ" + "hbGciOiJSUzI1NiJ9.eyJ" + "pc3MiOi", urlSafe, 200}, // the signature is added by tokenOf
	{"github-refresh-token", "ghr_", "", alnum, 76},
	{"gitlab-runner-token", "glrt-", "", urlSafe, 20},
	{"gitlab-runner-token", "glrtr-", "", urlSafe, 20},
	{"gitlab-runner-registration-token", "GR1348941", "", urlSafe, 20},
	{"gitlab-ci-job-token", "glcbt-", "", urlSafe, 24},
	{"gitlab-deploy-token", "gldt-", "", urlSafe, 20},
	{"gitlab-pat", "glpat-", "", urlSafe, 20},
	{"gitlab-trigger-token", "glptt-", "", alnum, 40},
	{"gitlab-agent-token", "glagent-", "", urlSafe, 50},
	{"gitlab-scim-token", "glsoat-", "", urlSafe, 20},
	{"gitlab-oauth-app-secret", "gloas-", "", urlSafe, 64},
	{"gitlab-feed-token", "glft-", "", urlSafe, 20},
	{"gitlab-incoming-mail-token", "glimt-", "", urlSafe, 25},
	{"gitlab-feature-flags-token", "glffct-", "", urlSafe, 20},
	{"aws-access-key-id", "AKIA", "", upper + "234567", 16},
	{"aws-temporary-access-key-id", "ASIA", "", upper + "234567", 16},
	{"aws-bedrock-api-key", "ABSK", "QmVkcm9ja0FQSUtleS", base64Al, 110},
	{"aws-bedrock-api-key-short-term", "bedrock-api-key-", "YmVkcm9jay5hbWF6b25hd3MuY29t", base64Al, 400},
	{"google-api-key", "AIza", "", urlSafe, 35},
	{"google-api-key", "AQ.", "Ab", urlSafe, 48},
	{"huggingface-token", "hf_", "", letters, 34},
	{"perplexity-api-key", "pplx-", "", alnum, 48},
	{"groq-api-key", "gsk_", "", alnum, 52},
	{"xai-api-key", "xai-", "", alnum, 80},
	{"npm-token", "npm_", "", alnum, 36},
	{"pypi-token", "pypi-", "AgEIcHlw" + "aS5vcmc", urlSafe, 120},
	{"slack-token", "xox", "b-", alnum, 40},
	{"slack-session-token", "xoxc-", "", alnum, 64},
	{"slack-session-token", "xoxd-", "", alnum, 80},
	{"slack-app-token", "xapp-", "1-", alnum, 64},
	{"stripe-live-key", "sk_live_", "", alnum, 24},
	{"stripe-live-key", "rk_live_", "", alnum, 24},
	{"private-key", "-----BEGIN", "", base64Al, 512}, // the PEM lines are added by privateKey
	{"jwt", "eyJ", "", urlSafe, 0},                   // built by jwt
}

// otherRules are the rules that do not come from the pattern table.
var otherRules = []string{
	"generic-secret", "url-credential", "netrc-password", "aws-secret-access-key", "aws-session-token",
	"aws-temporary-secret-access-key", "codex-login", "opencode-credential", "mcp-oauth-login",
	"kube-static-token", "kube-client-key", "kube-basic-password", "actions-runner-key", "keychain-login",
	"mcp-unpinned-endpoint", "gha-write-all", "gha-prt-secrets", "gha-self-hosted-pr",
}

// canary is a secret that was planted. No part of it may be shown.
type canary struct {
	name   string // for failure messages, which never hold the secret
	secret string // without the safe prefix
}

// expected is a finding that the scanner must report. It is the proof that the
// scanner saw a canary: without it, the absence of a leak says nothing.
type expected struct {
	path, key, rule string
	secret          string // what the fingerprint is made of; "" for login and posture
}

type fixture struct {
	dir      string // holds home, repo and outside
	random   *rand.Rand
	canaries []canary
	values   []string // what was planted, with the safe prefix: whole tokens, keys and passwords
	want     []expected
	skips    []string // display paths that must be listed as not inspected, and why
	unread   []string // secrets that only files outside the scanned directories hold
	files    map[string]string
	links    map[string]string // symbolic links and their targets
}

func emptyFixture(t *testing.T, seed uint64) *fixture {
	t.Helper()
	return &fixture{dir: t.TempDir(), random: rand.New(rand.NewPCG(seed, 6)), files: map[string]string{}, links: map[string]string{}}
}

var lowerHex = regexp.MustCompile(`[0-9a-f]{8}`)

// body returns generated characters. None of their windows can be a part of a
// fingerprint, which is lower-case hex and differs in every run.
func (f *fixture) body(alphabet string, length int) string {
	for {
		b := make([]byte, length)
		for i := range b {
			b[i] = alphabet[f.random.IntN(len(alphabet))]
		}
		if !lowerHex.Match(b) {
			return string(b)
		}
	}
}

func (f *fixture) plant(name, secret string) string {
	f.canaries = append(f.canaries, canary{name, secret})
	f.values = append(f.values, secret)
	return secret
}

// token plants a token of the first shape of a rule.
func (f *fixture) token(rule string) string {
	for _, s := range shapes {
		if s.rule == rule {
			return f.tokenOf(s)
		}
	}
	panic("no such rule")
}

func (f *fixture) tokenOf(s shape) string {
	secret := s.lead + f.body(s.alphabet, s.length)
	switch {
	case s.rule == "openai-api-key-legacy":
		secret += "T3Blbk" + "FJ" + f.body(s.alphabet, s.length)
	case strings.Contains(s.lead, "_eyJ"):
		secret += "." + f.body(s.alphabet, 86)
	}
	token := s.prefix + f.plant(s.rule, secret)
	f.values = append(f.values, token)
	return token
}

// shapeless plants a secret that no pattern recognises.
func (f *fixture) shapeless(name string, length int) string {
	return f.plant(name, f.body(alnum, length))
}

// privateKey plants a key and returns it in PEM, and its body.
func (f *fixture) privateKey() (pem, body string) {
	body = f.plant("private-key", f.body(base64Al, 512))
	pem = "-----BEGIN " + "PRIVATE KEY-----\n"
	for i := 0; i < len(body); i += 64 {
		pem += body[i:i+64] + "\n"
	}
	pem += "-----END " + "PRIVATE KEY-----"
	f.values = append(f.values, pem)
	return pem, body
}

// jwt plants a token whose claims hold more canaries.
func (f *fixture) jwt() string {
	claims, _ := json.Marshal(map[string]any{
		"scope": "repo:read " + f.token("github-pat-classic") + " " + f.shapeless("jwt scope", 30) + " \x1b[31m",
		"sub":   f.shapeless("jwt sub", 20),
		"email": f.shapeless("jwt email", 12) + "@example.com",
		"iat":   time.Now().Add(-48 * time.Hour).Unix(),
	})
	encode := base64.RawURLEncoding.EncodeToString
	token := encode([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + encode(claims) + "." + f.body(urlSafe, 43)
	f.plant("jwt", strings.TrimPrefix(token, "eyJ"))
	f.values = append(f.values, token)
	return token
}

// find expects one finding. secret is what its fingerprint is made of.
func (f *fixture) find(path, key, rule, secret string) {
	f.want = append(f.want, expected{path, key, rule, secret})
}

// stray plants a token where no reader looks for a credential, and expects it.
func (f *fixture) stray(path, rule string) string {
	token := f.token(rule)
	f.find(path, "(other text)", rule, token)
	return token
}

// redactedPAT is how a classic GitHub token looks where a name is shown.
const redactedPAT = "ghp_[redacted]"

// newFixture makes up a home directory and a repository in which every kind of
// place that the scanner reads holds a canary. The canaries depend on the seed.
func newFixture(t *testing.T, seed uint64) *fixture {
	t.Helper()
	f := emptyFixture(t, seed)
	f.homeSecrets()
	f.homeTools()
	f.hostileNames()
	f.repository()
	return f
}

// withFixtures runs a test on written fixtures with different canaries: which
// characters are drawn can decide whether a name is redacted.
func withFixtures(t *testing.T, test func(*testing.T, *fixture)) {
	for _, seed := range []uint64{1, 2, 3} {
		t.Run(fmt.Sprintf("seed %d", seed), func(t *testing.T) {
			f := newFixture(t, seed)
			f.write(t)
			f.commit(t)
			test(t, f)
		})
	}
}

// homeSecrets fills the files of the "local" group.
func (f *fixture) homeSecrets() {
	const pat = "github-pat-classic"
	env := ""
	for i, s := range shapes {
		key := fmt.Sprintf("ROW_%d", i)
		value, secret := "", ""
		switch s.rule {
		case "private-key":
			value, secret = f.privateKey()
		case "jwt":
			value = f.jwt()
			secret = value
		default:
			value = f.tokenOf(s)
			secret = value
		}
		env += key + `="` + value + "\"\n"
		f.find("~/.env", key, s.rule, secret)
	}
	second, secondBody := f.privateKey()
	env += "SECOND_KEY='" + second + "'\n"
	f.find("~/.env", "SECOND_KEY", "private-key", secondBody)
	password, inURL := f.shapeless("password", 24), f.shapeless("password in a URL", 24)
	env += "DB_PASSWORD=" + password + "\nDATABASE_URL=postgres://app:" + inURL + "@db/app\n"
	f.find("~/.env", "DB_PASSWORD", "generic-secret", password)
	f.find("~/.env", "DATABASE_URL", "url-credential", inURL)
	underToken := f.token("github-oauth-token")
	env += f.stray("~/.env", pat) + "=" + underToken + "\n"
	f.find("~/.env", redactedPAT, "github-oauth-token", underToken)
	commented, trailing := f.token("huggingface-token"), f.token("perplexity-api-key")
	env += "# HF_TOKEN=" + commented + "\nLOG_LEVEL=info # was " + trailing + "\n"
	f.find("~/.env", "(comment)", "huggingface-token", commented)
	f.find("~/.env", "(comment)", "perplexity-api-key", trailing)
	env += "GITLAB_TOKEN: " + f.stray("~/.env", "gitlab-pat") + "\nexport " + f.stray("~/.env", "npm-token") + "\n"
	f.files["home/.env"] = env

	id, secret := f.token("aws-access-key-id"), f.shapeless("AWS secret", 40)
	tempID, tempSecret := f.token("aws-temporary-access-key-id"), f.shapeless("temporary AWS secret", 40)
	session := f.shapeless("AWS session token", 200)
	f.files["home/.aws/credentials"] = "[default]\naws_access_key_id = " + id + "\naws_secret_access_key = " + secret +
		"\n[temp]\naws_access_key_id=" + tempID + "\naws_secret_access_key=" + tempSecret + "\naws_session_token=" + session + "\n"
	const aws = "~/.aws/credentials"
	f.find(aws, "[default].aws_access_key_id", "aws-access-key-id", id)
	f.find(aws, "[default].aws_secret_access_key", "aws-secret-access-key", secret)
	f.find(aws, "[temp].aws_access_key_id", "aws-temporary-access-key-id", tempID)
	f.find(aws, "[temp].aws_secret_access_key", "aws-temporary-secret-access-key", tempSecret)
	f.find(aws, "[temp].aws_session_token", "aws-session-token", session)

	token, key, basic := f.shapeless("kube token", 64), f.shapeless("kube client key", 300), f.shapeless("kube password", 24)
	refresh, execEnv := f.shapeless("kube refresh token", 40), f.shapeless("kube exec env", 40)
	f.files["home/.kube/config"] = "users:\n- name: " + f.stray("~/.kube/config", pat) + "\n  user: {token: " + token + "}\n" +
		"- name: admin\n  user:\n    client-key-data: " + key + "\n    password: " + basic + "\n" +
		"- name: oidc\n  user: {auth-provider: {config: {refresh-token: " + refresh + "}}}\n" +
		"- name: eks\n  user: {exec: {command: aws, env: [{name: AWS_SECRET_ACCESS_KEY, value: " + execEnv + "}]}}\n"
	const kube = "~/.kube/config"
	f.find(kube, "users["+redactedPAT+"].token", "kube-static-token", token)
	f.find(kube, "users[admin].client-key-data", "kube-client-key", key)
	f.find(kube, "users[admin].password", "kube-basic-password", basic)
	f.find(kube, "users[oidc].auth-provider.config.refresh-token", "generic-secret", refresh)
	f.find(kube, "users[eks].exec.env.AWS_SECRET_ACCESS_KEY", "aws-secret-access-key", execEnv)

	npm, registry, pypi := f.token("npm-token"), f.shapeless("npm registry password", 24), f.token("pypi-token")
	inAddress := f.token("npm-token")
	f.files["home/.npmrc"] = "//registry.npmjs.org/:_authToken=" + npm + "\nregistry=https://u:" + registry + "@npm.internal/\n" +
		"//deploy:" + f.shortPassword("registry address") + "@npm.internal/:_authToken=" + inAddress + "\n"
	f.find("~/.npmrc", "//[redacted]@npm.internal/:_authToken", "npm-token", inAddress)
	f.find("~/.npmrc", "//registry.npmjs.org/:_authToken", "npm-token", npm)
	f.find("~/.npmrc", "registry", "url-credential", registry)
	f.files["home/.pypirc"] = "[pypi]\nusername = __token__\npassword = " + pypi + "\n"
	f.find("~/.pypirc", "[pypi].password", "pypi-token", pypi)

	login, host := f.token(pat), f.shapeless("netrc password", 24)
	f.files["home/.netrc"] = "machine api.github.com login " + login + " password x-oauth-basic\n" +
		"machine " + f.stray("~/.netrc", pat) + ".internal login me password " + host + "\n"
	f.find("~/.netrc", "machine api.github.com.login", pat, login)
	f.find("~/.netrc", "machine api.github.com.password", "netrc-password", "x-oauth-basic")
	f.find("~/.netrc", "machine "+redactedPAT+".internal.password", "netrc-password", host)
}

// homeTools fills the files of the AI tools, their MCP servers and the runners.
func (f *fixture) homeTools() {
	oauth, codexOAuth := f.shapeless("Claude MCP login", 40), f.shapeless("Codex MCP login", 40)
	access, refresh, scope := f.token("anthropic-oauth-access"), f.token("anthropic-oauth-refresh"), f.token("github-pat-classic")
	f.files["home/.claude/.credentials.json"] = object(
		"claudeAiOauth", map[string]any{
			"accessToken": access, "refreshToken": refresh, "expiresAt": time.Now().Add(3 * time.Hour).UnixMilli(),
			"scopes": []string{"user:inference", scope, "x " + f.shapeless("Claude scope", 30)},
		}, "mcpOAuth", map[string]any{"docs": map[string]any{"accessToken": oauth}})
	f.files["home/.codex/.credentials.json"] = object("docs", map[string]any{"access_token": codexOAuth})
	f.find("~/.claude/.credentials.json", "mcpOAuth.docs.accessToken", "mcp-oauth-login", oauth)
	f.find("~/.codex/.credentials.json", "docs.access_token", "mcp-oauth-login", codexOAuth)
	f.find("~/.claude/.credentials.json", "claudeAiOauth.accessToken", "anthropic-oauth-access", access)
	f.find("~/.claude/.credentials.json", "claudeAiOauth.refreshToken", "anthropic-oauth-refresh", refresh)
	f.find("~/.claude/.credentials.json", "claudeAiOauth.scopes[1]", "github-pat-classic", scope)

	primary, local := f.token("anthropic-api-key"), f.shapeless("local-scope MCP key", 24)
	f.files["home/.claude.json"] = object(
		"oauthAccount", map[string]any{"emailAddress": f.shapeless("account mail", 16) + "@example.com"},
		"primaryApiKey", primary,
		"projects", map[string]any{"/work/" + f.shapeless("project directory", 24): map[string]any{
			"mcpServers": map[string]any{"local": map[string]any{"command": "node", "env": map[string]any{"API_TOKEN": local}}},
		}})
	f.find("~/.claude.json", "primaryApiKey", "anthropic-api-key", primary)
	f.find("~/.claude.json", "projects[…].mcpServers.local.env.API_TOKEN", "generic-secret", local)

	openAI, idToken, service := f.token("openai-api-key"), f.jwt(), f.shapeless("Codex MCP token", 24)
	f.files["home/.codex/auth.json"] = object("OPENAI_API_KEY", openAI, "tokens", map[string]any{"id_token": idToken})
	f.files["home/.codex/config.toml"] = "[mcp_servers.docs.env]\nSERVICE_TOKEN = \"" + service + "\"\n"
	f.find("~/.codex/auth.json", "OPENAI_API_KEY", "openai-api-key", openAI)
	f.find("~/.codex/auth.json", "tokens.id_token", "codex-login", idToken)
	f.find("~/.codex/config.toml", "mcp_servers.docs.env.SERVICE_TOKEN", "generic-secret", service)

	stored, login := f.shapeless("opencode key", 40), f.shapeless("opencode login", 40)
	f.files["home/.local/share/opencode/auth.json"] = object(
		"deepseek", map[string]any{"type": "api", "key": stored}, "openai", map[string]any{"type": "oauth", "refresh": login})
	f.find("~/.local/share/opencode/auth.json", "deepseek.key", "opencode-credential", stored)
	f.find("~/.local/share/opencode/auth.json", "openai.refresh", "opencode-credential", login)
	aider := f.token("openai-api-key")
	f.files["home/.aider.conf.yml"] = "api-key:\n- " + f.shortPassword("aider api-key") + "=" + aider + "\n"
	f.find("~/.aider.conf.yml", "api-key[0]", "openai-api-key", aider)

	hosts, user := f.token("github-oauth-token"), f.token("github-oauth-token")
	f.files["home/.config/gh/hosts.yml"] = "github.com:\n  oauth_token: " + hosts + "\n  users:\n    me:\n      oauth_token: " + user +
		"\nghe.internal:\n  user: me\n"
	f.find("~/.config/gh/hosts.yml", "github.com.oauth_token", "github-oauth-token", hosts)
	f.find("~/.config/gh/hosts.yml", "github.com.users.me.oauth_token", "github-oauth-token", user)
	f.find("~/.config/gh/hosts.yml", "ghe.internal", "keychain-login", "")

	windowsHosts, cursorLogin := f.token("github-oauth-token"), f.shapeless("Cursor login", 40)
	f.files["home/AppData/Roaming/GitHub CLI/hosts.yml"] = "github.com:\n  oauth_token: " + windowsHosts + "\n"
	f.files["home/.config/cursor/auth.json"] = object("refreshToken", cursorLogin)
	f.find("~/AppData/Roaming/GitHub CLI/hosts.yml", "github.com.oauth_token", "github-oauth-token", windowsHosts)
	f.find("~/.config/cursor/auth.json", "refreshToken", "generic-secret", cursorLogin)

	rsa := object("d", f.shapeless("runner private key", 300))
	digest := sha256.Sum256([]byte(rsa))
	f.files["home/actions-runner/.credentials_rsaparams"] = rsa
	f.find("~/actions-runner/.credentials_rsaparams", "", "actions-runner-key", hex.EncodeToString(digest[:]))
	runner := f.shapeless("GitLab runner token", 20)
	f.files["home/.gitlab-runner/config.toml"] = "[[runners]]\n  token = \"" + runner + "\"\n"
	f.find("~/.gitlab-runner/config.toml", "runners[0].token", "gitlab-runner-token", runner)
}

// shortPassword plants a password that a name must not show, although nothing
// about it looks random. Only its place, such as that in a URL, gives it away.
func (f *fixture) shortPassword(place string) string {
	return f.plant("short password in "+place, f.body(letters, 12))
}

// cutName returns a name of which the last 512 bytes are kept. They begin inside
// a token, and its rest looks like a word. The tokens after it get short when
// they are redacted, so that the rest would be shown.
func (f *fixture) cutName(path string) string {
	name := strings.Repeat("a", 70) + f.token("huggingface-token")
	for _, rule := range []string{"openai-api-key", "openai-api-key", "openai-api-key", "github-pat-fine-grained"} {
		name += " " + f.stray(path, rule)
	}
	return name
}

// hostileNames puts canaries and active characters in the names of keys, MCP
// servers and files, and in files that no parser can read.
func (f *fixture) hostileNames() {
	const pat = "github-pat-classic"
	pair, header, assigned, env := f.shapeless("argument", 24), f.shapeless("header argument", 24), f.shapeless("flag=value", 24), f.token(pat)
	command, query, raw, bearer := f.token(pat), f.shapeless("query parameter", 24), f.shapeless("malformed URL", 24), f.shapeless("bearer header", 24)
	behindURL := f.token("gitlab-pat")
	f.files["home/.cursor/mcp.json"] = object("mcpServers", map[string]any{
		"https://bob:" + f.shortPassword("server name") + "@mcp.internal/": map[string]any{"env": map[string]any{"T": behindURL}},
		f.stray("~/.cursor/mcp.json", pat): map[string]any{
			"command": "npx",
			"args":    []string{"-y", "pkg", "--api-key", pair, "--header", "Authorization: Bearer " + header, "--token=" + assigned},
			"env":     map[string]any{"GITHUB_TOKEN": env},
		},
		"program":   map[string]any{"command": "/opt/" + command + "/run"},
		"cleartext": map[string]any{"url": "http://mcp.internal/?api_key=" + query},
		"malformed": map[string]any{"url": "https://user:" + raw + "%zz@host/", "headers": map[string]any{"X-Auth": "Bearer " + bearer}},
	})
	const mcp, server = "~/.cursor/mcp.json", "mcpServers." + redactedPAT
	f.find(mcp, "mcpServers.https://[redacted]@mcp.internal/.env.T", "gitlab-pat", behindURL)
	f.find(mcp, server+".args[3]", "generic-secret", pair)
	f.find(mcp, server+".args[5]", "generic-secret", header)
	f.find(mcp, server+".args[6]", "generic-secret", assigned)
	f.find(mcp, server+".env.GITHUB_TOKEN", pat, env)
	f.find(mcp, server, "mcp-unpinned-endpoint", "")
	f.find(mcp, "mcpServers.program.command", pat, command)
	f.find(mcp, "mcpServers.cleartext.url", "url-credential", query)
	f.find(mcp, "mcpServers.cleartext", "mcp-unpinned-endpoint", "")
	f.find(mcp, "mcpServers.malformed.url", "url-credential", raw+"%zz")
	f.find(mcp, "mcpServers.malformed.headers.X-Auth", "generic-secret", bearer)
	// The same token in a second file of the same kind.
	f.files["home/.codeium/windsurf/mcp_config.json"] = object("mcpServers", map[string]any{"github": map[string]any{"env": map[string]any{"T": env}}})
	f.find("~/.codeium/windsurf/mcp_config.json", "mcpServers.github.env.T", pat, env)

	const names = "~/.continue/config.json"
	glued := f.token("huggingface-token")
	f.find(names, "(other text)", "huggingface-token", glued+"hf") // the next token's prefix has letters too
	keys := map[string]any{}
	for _, key := range [][2]string{ // the name in the file, and as it must be shown
		{f.stray(names, pat), redactedPAT},
		{f.plant("base64 key name", f.body(alnum, 11)+"/"+f.body(alnum, 15)+"+"+f.body(alnum, 15)+"="), "[redacted]"},
		{glued + f.token("huggingface-token"), "hf_[redacted]"},
		{"old_" + f.token("aws-access-key-id") + f.token("aws-access-key-id"), "old_AKIA[redacted]"},
		{f.cutName(names), "… sk-proj-[redacted] sk-proj-[redacted] sk-proj-[redacted] github_pat_[redacted]"},
		{"::error::x", "::error::x"},
		{"\n::add-mask::y", "?::add-mask::y"},
		{"##[add-mask]z", "#?[add-mask]z"},
		{"\x1b]8;;http://x\x07link", "?]8;;http://x?link"},
		{"a|b`<img src=x>@user[x](y)", "a|b`<img src=x>@user[x](y)"},
	} {
		value := f.token("github-app-user-token")
		keys[key[0]] = value
		f.find(names, key[1], "github-app-user-token", value)
	}
	f.files["home/.continue/config.json"] = object("", keys)

	// The errors of both parsers quote the file.
	apiKey, anchor := f.token("google-api-key"), f.token(pat)
	f.files["home/.continue/config.yaml"] = "apiKey: " + apiKey + "\nbad: *" + anchor + "\n"
	f.find("~/.continue/config.yaml", "apiKey", "google-api-key", apiKey)
	f.find("~/.continue/config.yaml", "bad", pat, anchor)
	truncated := f.token("openai-api-key")
	f.files["home/.cursor/settings.json"] = `{"token": "` + truncated + `", "n": `
	f.find("~/.cursor/settings.json", "token", "openai-api-key", truncated)
	f.files["home/.env."+f.token(pat)+"/file"] = "" // a directory with the name of a credential file
	f.skips = append(f.skips, "~/.continue/config.yaml parse_error", "~/.cursor/settings.json parse_error", "~/.env."+redactedPAT+" not_regular_file")
}

// repository fills a git repository.
func (f *fixture) repository() {
	const pat = "github-pat-classic"
	shared := f.token("stripe-live-key")
	f.files["repo/.env"] = "STRIPE_KEY=" + shared + "\n"
	f.files["repo/sub/.env"] = "PAYMENTS=" + shared + "\n"
	f.find("repo/.env", "STRIPE_KEY", "stripe-live-key", shared)
	f.find("repo/sub/.env", "PAYMENTS", "stripe-live-key", shared)
	inNamedFile, inNamedDir, example := f.token(pat), f.token("xai-api-key"), f.token("groq-api-key")
	f.files["repo/.env."+f.token(pat)] = "A=" + inNamedFile + "\n"
	f.find("repo/.env."+redactedPAT, "A", pat, inNamedFile)
	f.files["repo/"+f.token(pat)+"/.env"] = "B=" + inNamedDir + "\n"
	f.find("repo/"+redactedPAT+"/.env", "B", "xai-api-key", inNamedDir)
	gluedDir, unparsable := f.token(pat), f.token(pat)
	f.files["repo/"+f.token("npm-token")+f.token("npm-token")+"/.env"] = "C=" + gluedDir + "\n"
	f.find("repo/npm_[redacted]/.env", "C", pat, gluedDir)
	f.files["repo/"+f.token(pat)+"/.mcp.json"] = `{"K": "` + unparsable + `", `
	f.find("repo/"+redactedPAT+"/.mcp.json", "K", pat, unparsable)
	f.skips = append(f.skips, "repo/"+redactedPAT+"/.mcp.json parse_error")

	settings, server, inShell := f.shapeless("Claude Code project setting", 40), f.shapeless("VS Code MCP server", 40), f.shapeless("direnv", 40)
	f.files["repo/.claude/settings.json"] = object("env", map[string]any{"API_KEYS": settings})
	f.files["repo/.vscode/mcp.json"] = object("servers", map[string]any{"s": map[string]any{"env": map[string]any{"API_KEY_ALICE": server}}})
	f.files["repo/.envrc"] = "export API_KEY_PRD=" + inShell + "\n"
	f.find("repo/.claude/settings.json", "env.API_KEYS", "generic-secret", settings)
	f.find("repo/.vscode/mcp.json", "servers.s.env.API_KEY_ALICE", "possible-secret", server)
	f.find("repo/.envrc", "API_KEY_PRD", "generic-secret", inShell)

	windows := f.token("openrouter-api-key")
	f.files["repo/windows/.env"] = utf16LE("ROUTER=" + windows + "\r\n")
	f.find("repo/windows/.env", "ROUTER", "openrouter-api-key", windows)

	// What a link leads to is not the repository's, and nothing may say what it holds.
	f.unread = []string{f.token(pat), f.shapeless("password outside", 24)}
	f.files["outside/credentials"] = "GITHUB_TOKEN=" + f.unread[0] + "\nDB_PASSWORD=" + f.unread[1] + "\nSTRIPE_KEY=" + shared + "\n"
	f.links["repo/linked/.env"] = "../../outside/credentials"
	f.links["repo/out"] = "../outside"
	f.skips = append(f.skips, "repo/linked/.env symlink")

	f.files["repo/.env.example"] = "API_TOKEN=changeme\nGROQ_API_KEY=" + example + "\n"
	f.find("repo/.env.example", "GROQ_API_KEY", "groq-api-key", example)

	const workflow = "repo/.github/workflows/ci.yml"
	first, second, commented := f.token(pat), f.token("gitlab-pat"), f.token("slack-token")
	f.files[workflow] = "on: pull_request_target\npermissions: write-all\njobs:\n  " + f.stray(workflow, pat) + ":\n    runs-on: self-hosted\n" +
		"    steps:\n    - uses: actions/checkout@v4.1.0\n      with: {ref: '${{ github.head_ref }}'}\n" +
		"    - run: |\n        export A=" + first + "\n        export B=" + second + "\n" +
		"  # SLACK_TOKEN: " + commented + "\n  dump:\n    runs-on: ubuntu-latest\n    steps: [{run: \"echo '${{ toJSON(secrets) }}'\"}]\n"
	f.find(workflow, "(comment)", "slack-token", commented)
	f.find(workflow, "jobs.dump", "gha-prt-secrets", "")
	f.find(workflow, "permissions", "gha-write-all", "")
	f.find(workflow, "jobs."+redactedPAT, "gha-prt-secrets", "")
	f.find(workflow, "jobs."+redactedPAT+".runs-on", "gha-self-hosted-pr", "")
	f.find(workflow, "jobs."+redactedPAT+".steps[1].run", pat, first)
	f.find(workflow, "jobs."+redactedPAT+".steps[1].run", "gitlab-pat", second)
	gitLab := f.token("gitlab-deploy-token")
	f.files["repo/.gitlab-ci.yml"] = "variables:\n  DEPLOY: " + gitLab + "\n"
	f.find("repo/.gitlab-ci.yml", "variables.DEPLOY", "gitlab-deploy-token", gitLab)

	// Its entry matches nothing, so that every finding stays in the reports.
	const ignores = "repo/.tokencensus-ignore.yml"
	noted := f.token(pat)
	f.files[ignores] = "# was " + noted + "\n- rule: " + f.stray(ignores, "npm-token") + "\n  path: gone/" + f.stray(ignores, pat) +
		"\n  key: " + f.stray(ignores, "gitlab-pat") + "\n  reason: rotated " + f.stray(ignores, "stripe-live-key") + " and " +
		f.shapeless("reason of an ignore entry", 30) + "\n"
	f.find(ignores, "(comment)", pat, noted)
}

// utf16LE encodes ASCII text as PowerShell writes it, with a byte order mark.
func utf16LE(text string) string {
	return "\xff\xfe" + strings.Join(strings.Split(text, ""), "\x00") + "\x00"
}

// object returns a JSON object of keys and values; a map under "" is the object.
func object(pairs ...any) string {
	doc := map[string]any{}
	for i := 0; i < len(pairs); i += 2 {
		doc[pairs[i].(string)] = pairs[i+1]
	}
	if all, ok := doc[""]; ok {
		doc = all.(map[string]any)
	}
	text, _ := json.MarshalIndent(doc, "", "  ")
	return string(text)
}

// write creates the files. Those in the home directory are old and readable by
// everyone, so that every policy of check has something to find.
func (f *fixture) write(t *testing.T) {
	t.Helper()
	for name, content := range f.files {
		path := filepath.Join(f.dir, filepath.FromSlash(name))
		mode, age := os.FileMode(0o600), time.Hour
		if strings.HasPrefix(name, "home/") {
			mode, age = 0o644, 200*24*time.Hour
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		written := time.Now().Add(-age)
		if err := os.Chtimes(path, written, written); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range f.links {
		path := filepath.Join(f.dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.FromSlash(target), path); err != nil {
			t.Fatal(err)
		}
	}
}

// commit puts the files of the repository in its index.
func (f *fixture) commit(t *testing.T) {
	t.Helper()
	for _, args := range [][]string{{"init", "-q"}, {"add", "-f", "."}} {
		cmd := exec.Command("git", args...)
		cmd.Dir = filepath.Join(f.dir, "repo")
		if err := cmd.Run(); err != nil {
			t.Fatalf("git %s: %v", args[0], err)
		}
	}
}
