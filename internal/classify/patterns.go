// SPDX-License-Identifier: Apache-2.0

package classify

import (
	"regexp"
	"strings"

	"github.com/alexremn/tokencensus/internal/finding"
)

const (
	providerUnknown    = "unknown"
	ruleAnthropicOther = "anthropic-key-other"
	ruleGoogleAPIKey   = "google-api-key"
	rulePrivateKey     = "private-key"
	ruleJWT            = "jwt"
	ruleInstallation   = "github-app-installation-token"
)

// pattern describes one token shape. All strings are constants: nothing shown
// to the user is ever cut out of a value.
type pattern struct {
	rule, title, provider string
	class                 finding.Class
	prefix                string
	marker                string         // literal every match starts with; "" when there is none
	re                    *regexp.Regexp // finds the token in a value
	redact                *regexp.Regexp // finds it in text that is shown, where it can be glued to other text
	tail                  *regexp.Regexp // what can be the rest of it, or of another token, up to a separator
	base                  int
	why                   string
}

// row builds a pattern; its arguments are in the column order of the table.
func row(rule, title, provider string, class finding.Class, prefix, expr string, base int, why string) pattern {
	// Redaction ignores word boundaries: in "-tghp_..." or "old_ghp_..." the
	// token is glued to other text and must still go. Base64 can be URL-encoded.
	redact := strings.NewReplacer(`\b`, "", `0-9+/`, `0-9%+/`).Replace(expr)
	tail := `[A-Za-z0-9_-]*`
	switch {
	case rule == ruleInstallation:
		redact = `ghs_([A-Za-z0-9]{36,}|[A-Za-z0-9.]+_eyJ)` // also one that is cut
		tail = `[A-Za-z0-9._-]*`
	case rule == ruleJWT || prefix == "AQ." || provider == "gitlab":
		tail += `(\.[A-Za-z0-9_-]+)*` // parts that are joined by dots
	case strings.Contains(redact, "%"):
		tail = `[A-Za-z0-9%+/=_-]*`
	case rule == rulePrivateKey:
		tail = `(?s:.*)` // expr matches the header only; the secret follows it
	}
	redactRE := regexp.MustCompile(redact)
	marker, _ := redactRE.LiteralPrefix()
	return pattern{
		rule: rule, title: title, provider: provider, class: class, prefix: prefix,
		marker: marker, re: regexp.MustCompile(expr), redact: redactRE, tail: regexp.MustCompile(`^` + tail),
		base: base, why: why,
	}
}

// patterns is the pattern table. Text that one row matched is not seen by the
// next ones, so anthropic-key-other must stay after the other Anthropic rows.
// Lengths are minimums, because vendors lengthen tokens.
var patterns = []pattern{
	row("anthropic-admin-key", "Anthropic Admin API key", "anthropic", finding.ClassAPIKey, "sk-ant-admin01-",
		`\bsk-ant-admin01-[A-Za-z0-9_-]{20,}`, 4, "organisation admin key"),
	row("anthropic-api-key", "Anthropic API key", "anthropic", finding.ClassAPIKey, "sk-ant-api03-",
		`\bsk-ant-api03-[A-Za-z0-9_-]{20,}`, 3, "static API key"),
	row("anthropic-oauth-access", "Claude OAuth access token", "anthropic", finding.ClassOAuthToken, "sk-ant-oat01-",
		`\bsk-ant-oat01-[A-Za-z0-9_-]{20,}`, 3, "OAuth access token of a Claude account"),
	row("anthropic-oauth-refresh", "Claude OAuth refresh token", "anthropic", finding.ClassOAuthToken, "sk-ant-ort01-",
		`\bsk-ant-ort01-[A-Za-z0-9_-]{20,}`, 3, "refresh token: mints new access tokens"),
	row("anthropic-enterprise-admin-key", "Anthropic Enterprise Admin API key", "anthropic", finding.ClassAPIKey, "sk-ant-api01-",
		`\bsk-ant-api01-[A-Za-z0-9_-]{20,}`, 4, "Enterprise Admin API key of a claude.ai organization"),
	row(ruleAnthropicOther, "Anthropic credential (unrecognised type)", "anthropic", finding.ClassAPIKey, "sk-ant-",
		`\bsk-ant-[a-z0-9]+-[A-Za-z0-9_-]{20,}`, 3, "Anthropic credential of a type this version does not know"),
	row("openai-admin-key", "OpenAI admin key", "openai", finding.ClassAPIKey, "sk-admin-",
		`\bsk-admin-[A-Za-z0-9_-]{20,}`, 4, "organisation admin key"),
	row("openai-api-key", "OpenAI API key", "openai", finding.ClassAPIKey, "sk-proj-",
		`\bsk-proj-[A-Za-z0-9_-]{20,}`, 3, "static API key"),
	row("openai-service-account-key", "OpenAI service account key", "openai", finding.ClassAPIKey, "sk-svcacct-",
		`\bsk-svcacct-[A-Za-z0-9_-]{20,}`, 3, "static API key"),
	row("openai-api-key-legacy", "OpenAI API key (legacy)", "openai", finding.ClassAPIKey, "sk-",
		`\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b`, 3, "static API key"),
	row("openrouter-api-key", "OpenRouter API key", "openrouter", finding.ClassAPIKey, "sk-or-v1-",
		`\bsk-or-v1-[A-Za-z0-9]{32,}`, 3, "static API key"),
	row("github-pat-classic", "GitHub personal access token (classic)", "github", finding.ClassPAT, "ghp_",
		`\bghp_[A-Za-z0-9]{36,}`, 4, "classic PAT: broad scopes, no expiry unless set"),
	row("github-pat-fine-grained", "GitHub fine-grained personal access token", "github", finding.ClassPAT, "github_pat_",
		`\bgithub_pat_[A-Za-z0-9_]{36,}`, 2, "fine-grained PAT: limited to chosen repositories and permissions"),
	row("github-oauth-token", "GitHub OAuth access token", "github", finding.ClassOAuthToken, "gho_",
		`\bgho_[A-Za-z0-9]{36,}`, 3, "OAuth app token: does not expire on a schedule"),
	row("github-app-user-token", "GitHub App user access token", "github", finding.ClassOAuthToken, "ghu_",
		`\bghu_[A-Za-z0-9]{36,}`, 2, "GitHub App user token: eight hours unless the app turned expiry off"),
	// Opaque, or stateless since 2026: ghs_APPID_JWT, with a "." only in its JWT.
	row(ruleInstallation, "GitHub App installation token", "github", finding.ClassOAuthToken, "ghs_",
		`\bghs_([A-Za-z0-9]{36,}|[A-Za-z0-9.]+_eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})`, 1, "installation token: one hour, or the length of its job for a workflow's GITHUB_TOKEN"),
	row("github-refresh-token", "GitHub App refresh token", "github", finding.ClassOAuthToken, "ghr_",
		`\bghr_[A-Za-z0-9]{36,}`, 3, "refresh token: mints new access tokens"),
	row("gitlab-runner-token", "GitLab runner authentication token", "gitlab", finding.ClassRunnerToken, "glrt-",
		`\bglrt-[A-Za-z0-9_-]{20,}(\.[A-Za-z0-9_-]+)*`, 4, "a runner token receives every job's secrets"),
	row("gitlab-runner-token", "GitLab runner authentication token", "gitlab", finding.ClassRunnerToken, "glrtr-",
		`\bglrtr-[A-Za-z0-9_-]{20,}(\.[A-Za-z0-9_-]+)*`, 4, "a runner token receives every job's secrets"),
	row("gitlab-runner-registration-token", "GitLab runner registration token", "gitlab", finding.ClassRunnerToken, "GR1348941",
		`\bGR1348941[A-Za-z0-9_-]{20,}`, 4, "registers new runners"),
	row("gitlab-ci-job-token", "GitLab CI/CD job token", "gitlab", finding.ClassRunnerToken, "glcbt-",
		`\bglcbt-[A-Za-z0-9_-]{20,}(\.[A-Za-z0-9_-]+)*`, 1, "valid for one job"),
	row("gitlab-deploy-token", "GitLab deploy token", "gitlab", finding.ClassPAT, "gldt-",
		`\bgldt-[A-Za-z0-9_-]{20,}`, 3, "static deploy token"),
	row("gitlab-pat", "GitLab access token", "gitlab", finding.ClassPAT, "glpat-",
		`\bglpat-[A-Za-z0-9_.-]{20,}`, 4, "personal, project or group token; scope unknown offline"),
	row("gitlab-trigger-token", "GitLab pipeline trigger token", "gitlab", finding.ClassPAT, "glptt-",
		`\bglptt-[A-Za-z0-9_-]{20,}`, 3, "starts pipelines of its project"),
	row("gitlab-agent-token", "GitLab agent for Kubernetes token", "gitlab", finding.ClassPAT, "glagent-",
		`\bglagent-[A-Za-z0-9_-]{20,}`, 4, "connects as the agent of a Kubernetes cluster"),
	row("gitlab-scim-token", "GitLab SCIM token", "gitlab", finding.ClassPAT, "glsoat-",
		`\bglsoat-[A-Za-z0-9_-]{20,}`, 4, "manages the members of a group"),
	row("gitlab-oauth-app-secret", "GitLab OAuth application secret", "gitlab", finding.ClassAPIKey, "gloas-",
		`\bgloas-[A-Za-z0-9_-]{20,}`, 3, "secret of an OAuth application"),
	row("gitlab-feed-token", "GitLab feed token", "gitlab", finding.ClassPAT, "glft-",
		`\bglft-[A-Za-z0-9_-]{20,}`, 2, "reads the feeds and calendars of its user; does not expire"),
	row("gitlab-incoming-mail-token", "GitLab incoming email token", "gitlab", finding.ClassPAT, "glimt-",
		`\bglimt-[A-Za-z0-9_-]{20,}`, 2, "creates issues and merge requests as its user; does not expire"),
	row("gitlab-feature-flags-token", "GitLab feature flags client token", "gitlab", finding.ClassPAT, "glffct-",
		`\bglffct-[A-Za-z0-9_-]{20,}`, 2, "reads the feature flags of its project"),
	row("aws-access-key-id", "AWS access key ID (long-term)", "aws", finding.ClassCloudKey, "AKIA",
		`\bAKIA[A-Z2-7]{16}\b`, 2, "identifier of a long-term key; the secret is the paired secret access key"),
	row("aws-temporary-access-key-id", "AWS access key ID (temporary)", "aws", finding.ClassCloudKey, "ASIA",
		`\bASIA[A-Z2-7]{16}\b`, 1, "identifier of temporary STS credentials"),
	// Both forms of a Bedrock key begin with a constant in base64: "BedrockAPIKey-" and "bedrock.amazonaws.com".
	row("aws-bedrock-api-key", "Amazon Bedrock API key (long-term)", "aws", finding.ClassAPIKey, "ABSK",
		`\bABSKQmVkcm9ja0FQSUtleS[A-Za-z0-9+/]{80,}={0,2}`, 3, "long-term key of an IAM user; lives until the date set for it, if any"),
	row("aws-bedrock-api-key-short-term", "Amazon Bedrock API key (short-term)", "aws", finding.ClassAPIKey, "bedrock-api-key-",
		`\bbedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t[A-Za-z0-9+/_-]{20,}={0,2}`, 1, "short-term key: twelve hours at most"),
	row(ruleGoogleAPIKey, "Google API key", "google", finding.ClassAPIKey, "AIza",
		`\bAIza[A-Za-z0-9_-]{35}`, 3, "static API key (Gemini, Maps, ...)"),
	// What Google AI Studio makes since May 2026.
	row(ruleGoogleAPIKey, "Google API key", "google", finding.ClassAPIKey, "AQ.",
		`\bAQ\.Ab[A-Za-z0-9_-]{40,}`, 3, "authorization key: acts as a service account of a Google Cloud project"),
	row("huggingface-token", "Hugging Face access token", "huggingface", finding.ClassAPIKey, "hf_",
		`\bhf_[A-Za-z]{34,}`, 3, "static access token"),
	row("perplexity-api-key", "Perplexity API key", "perplexity", finding.ClassAPIKey, "pplx-",
		`\bpplx-[A-Za-z0-9]{48,}`, 3, "static API key"),
	row("groq-api-key", "Groq API key", "groq", finding.ClassAPIKey, "gsk_",
		`\bgsk_[A-Za-z0-9]{40,}`, 3, "static API key"),
	row("xai-api-key", "xAI API key", "xai", finding.ClassAPIKey, "xai-",
		`\bxai-[A-Za-z0-9]{40,}`, 3, "static API key"),
	row("npm-token", "npm access token", "npm", finding.ClassPAT, "npm_",
		`\bnpm_[A-Za-z0-9]{36,}`, 4, "can publish packages"),
	row("pypi-token", "PyPI upload token", "pypi", finding.ClassPAT, "pypi-",
		`\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}`, 4, "can publish packages"),
	row("slack-token", "Slack token", "slack", finding.ClassAPIKey, "xox",
		`\bxox[abeoprs]-[0-9A-Za-z-]{20,}`, 3, "workspace token"),
	// The web client's token and the cookie that goes with it, which is often URL-encoded.
	row("slack-session-token", "Slack browser session token", "slack", finding.ClassOAuthToken, "xoxc-",
		`\bxoxc-[0-9A-Za-z-]{20,}`, 3, "session of a signed-in user, together with the xoxd cookie"),
	row("slack-session-token", "Slack browser session cookie", "slack", finding.ClassOAuthToken, "xoxd-",
		`\bxoxd-[0-9A-Za-z%+/_-]{20,}={0,2}`, 3, "cookie of a signed-in user: acts as that user"),
	row("slack-app-token", "Slack app-level token", "slack", finding.ClassAPIKey, "xapp-",
		`\bxapp-[0-9]-[0-9A-Za-z-]{20,}`, 3, "app-level token: does not expire by default"),
	row("stripe-live-key", "Stripe live key", "stripe", finding.ClassAPIKey, "sk_live_",
		`\bsk_live_[A-Za-z0-9]{20,}`, 4, "live payment key"),
	row("stripe-live-key", "Stripe live key", "stripe", finding.ClassAPIKey, "rk_live_",
		`\brk_live_[A-Za-z0-9]{20,}`, 4, "live payment key"),
	row(rulePrivateKey, "Private key (PEM)", providerUnknown, finding.ClassAPIKey, "-----BEGIN",
		`-----BEGIN [A-Z0-9 ]{0,30}PRIVATE KEY-----`, 4, "private key material"),
	row(ruleJWT, "JSON Web Token", providerUnknown, finding.ClassOAuthToken, "eyJ",
		`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`, 2, "bearer token (JWT)"),
}

// findPattern returns the pattern with the highest base, the first in table
// order on a tie, that matches a real token in value, and the secret: the match, or the body of a private key, of
// which the match is only the header. Without a real token, placeholder reports
// whether something with the shape of one was found. keyWords are the words of
// the value's key name.
func findPattern(value string, keyWords []string) (p pattern, secret string, ok, placeholder bool) {
	for _, row := range patterns {
		if !strings.Contains(value, row.marker) {
			continue // much faster than the regex, whose \b rules out a prefix search
		}
		var found string
		isReal := false
		if row.rule == rulePrivateKey {
			var isDummy bool
			found, isReal, isDummy = findPrivateKey(row, value)
			placeholder = placeholder || isDummy
		} else {
			// A match is blanked out, so that a later row cannot match the same
			// text again and a real token next to a placeholder is still found.
			value = row.re.ReplaceAllStringFunc(value, func(match string) string {
				if !isReal {
					found, isReal = match, !isPlaceholderMatch(row, match) && !isPublicByDesign(row, match, keyWords)
					placeholder = placeholder || !isReal
				}
				return " "
			})
		}
		if isReal && (!ok || row.base > p.base) {
			p, secret, ok = row, found, true
		}
	}
	return p, secret, ok, placeholder && !ok
}

// minDistinctInMatch separates random token bodies from runs like "xxxx".
const minDistinctInMatch = 6

// sampleJWT is how the claims of the token on jwt.io start:
// {"sub":"1234567890","name":"John Doe"
const sampleJWT = ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lI"

func isPlaceholderMatch(p pattern, match string) bool {
	if p.rule == ruleJWT && strings.Contains(match, sampleJWT) {
		return true
	}
	body := match[len(p.prefix):]
	if p.rule == ruleAnthropicOther {
		// The match still holds the unknown type: "api04-xxxx" is as empty as "xxxx".
		if _, rest, _ := strings.Cut(body, "-"); isPlaceholderBody(rest) {
			return true
		}
	}
	if p.provider == "gitlab" {
		body, _, _ = strings.Cut(body, ".") // "<token>.example" is a real one before other text
	}
	return isPlaceholderBody(body)
}

func isPlaceholderBody(body string) bool {
	return distinctBytes(body) < minDistinctInMatch || saysPlaceholder(body)
}

// minPEMBody is the length of the shortest private key in PEM (Ed25519, PKCS #8).
const minPEMBody = 64

// pemLayout removes what a file adds to a key: line breaks, also as escapes in
// a quoted string, indentation and quotes.
var pemLayout = strings.NewReplacer(`\n`, "", `\r`, "", "\n", "", "\r", "", " ", "", "\t", "", `"`, "", "'", "")

var (
	upperCase = regexp.MustCompile(`[A-Z]`)
	lowerCase = regexp.MustCompile(`[a-z]`)
	variable  = regexp.MustCompile(`\{\{[A-Za-z0-9_.|-]*\}\}|\$\{\w*\}`)
	keyPiece  = regexp.MustCompile(`[A-Za-z0-9+/=]{16,}`) // a line of a key, or a part of it
)

// fillsIn reports whether a body without its layout is a template or a script
// that puts a key in its place: it refers to a variable, and its long pieces are
// shorter than a key together or are all names and paths, where one character in
// eight or fewer is upper case. A line of a key has many letters of both cases.
func fillsIn(body string) bool {
	if !strings.Contains(body, "$") && !strings.Contains(body, "{{") {
		return false
	}
	total, isRandom := 0, false
	for _, piece := range keyPiece.FindAllString(variable.ReplaceAllString(body, " "), -1) {
		total += len(piece)
		both := min(len(upperCase.FindAllString(piece, -1)), len(lowerCase.FindAllString(piece, -1)))
		isRandom = isRandom || both*8 > len(piece)
	}
	return total < minPEMBody || !isRandom
}

// findPrivateKey returns the body of the first private key in value that is not
// a placeholder. The body is empty when the value holds only the header, and the
// same for one key however the file wraps it. A body ends at the next "-----",
// so all bodies together are no longer than the value and the cost is linear.
func findPrivateKey(p pattern, value string) (body string, ok, placeholder bool) {
	for _, header := range p.re.FindAllStringIndex(value, -1) {
		body, _, _ := strings.Cut(value[header[1]:], "-----")
		body = pemLayout.Replace(body)
		if body == "" || len(body) >= minPEMBody && distinctBytes(body) >= minDistinctInMatch &&
			!strings.Contains(strings.ToLower(body), "example") && !fillsIn(body) {
			return body, true, false
		}
		placeholder = true
	}
	return "", false, placeholder
}

// Providers returns every provider a credential can be attributed to, sorted.
func Providers() []string {
	return []string{
		"anthropic", "aws", "github", "gitlab", "google", "groq", "huggingface", "kubernetes", "npm",
		"openai", "openrouter", "perplexity", "pypi", "slack", "stripe", providerUnknown, "xai",
	}
}
