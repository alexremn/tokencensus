// SPDX-License-Identifier: Apache-2.0

package score_test

import (
	"strings"
	"testing"

	"github.com/alexremn/tokencensus/internal/finding"
)

// Every rule that a scanner can report, where it can be found, and the cases in
// which the tool, the group or the class decides.
func TestEveryFindingGetsTheInstructionThatIsTrueForIt(t *testing.T) {
	const (
		claudeConsole   = "Delete the key on the API keys page of the Claude Console, create a new one, update this file."
		anthropicOther  = "Revoke this Anthropic credential where it was created, then replace it here."
		enterpriseAdmin = "Delete the key in claude.ai under Organization settings > API or, for a key of a parent organization, on the API keys page of admin.claude.com; create a new one, update this file."
		claudeKeychain  = "The token is in the OS keychain and was not inspected. If this machine was exposed: run `claude auth logout` (or `/logout` at the Claude Code prompt), then log in again."
		claudeLogin     = "The login that Claude Code stored (`.credentials.json`): run `claude auth logout` (or `/logout` at the Claude Code prompt), then log in again. A token from `claude setup-token` kept in a settings file: create a new one, replace it and delete this one; no command is documented that revokes the old token."
		claudeToken     = "If the `ant` CLI issued this token, `ant auth logout` revokes it on the server. Otherwise create a new token (`claude setup-token`, or log in again in the tool that stored it), replace it wherever it is used and delete it here; no command is documented that revokes a `claude setup-token` token, so if it was exposed, ask Anthropic support to end it."
		opencode        = "Revoke the key or login at the provider this entry names, then run `opencode auth logout` and `opencode auth login`."
		codex           = "Run `codex logout`, then `codex login`."
		openAI          = "Revoke the key in the OpenAI dashboard (API keys or Admin keys), create a new one, update this file."
		githubPAT       = "Delete the token at GitHub Settings > Developer settings > Personal access tokens; review the security log; issue a fine-grained replacement."
		ghKeychain      = "The token is in the OS keyring and was not inspected. If this machine was exposed, revoke the token on its host: a `gh` login under Settings > Applications > Authorized OAuth Apps > GitHub CLI, a pasted personal access token under Settings > Developer settings > Personal access tokens. Then run `gh auth login`."
		ghLogin         = "Run `gh auth logout` and `gh auth login` for this host, and revoke the old token on that host: a `gh` login under Settings > Applications > Authorized OAuth Apps > GitHub CLI, a pasted personal access token under Developer settings. Logging out alone does not revoke it."
		githubOAuth     = "Revoke the app's authorisation under GitHub Settings > Applications > Authorized OAuth Apps, then sign in again in the tool that stored the token."
		githubApp       = "Revoke the app's authorisation under GitHub Settings > Applications > Authorized GitHub Apps, then sign in again in the app. A user token ends after eight hours unless the app turned expiry off; a refresh token lasts six months."
		installation    = "It ends one hour after it was issued, or with its job (24 hours at most) if it is a workflow's GITHUB_TOKEN. If it may still be valid, revoke it with `DELETE /installation/token`, authenticated with the token itself; then find out how it reached this file."
		actionsRunner   = "Remove the runner in the repository or organisation settings, then re-register it; prefer ephemeral runners."
		gitlabPAT       = "Revoke the token under Access Tokens of the user, project or group it belongs to; create a replacement with minimal scopes."
		gitlabDeploy    = "Revoke the deploy token in the project's or group's Settings > Repository > Deploy tokens; create a new one."
		gitlabRunner    = "Reset the runner's token, or delete and re-register the runner; a registration token is reset in the CI/CD settings of its project or group."
		gitlabJob       = "The token ends with its job. If the job is still running, cancel it; then find out how the token reached this file."
		awsKeyID        = "Create a new access key, deploy it, set the old key Inactive (`aws iam update-access-key --status Inactive`), check CloudTrail for its use, delete it."
		awsSecret       = "If AWS issued it, rotate the access key it belongs to: create a new key, set the old one Inactive (`aws iam update-access-key --status Inactive`), check CloudTrail, delete it. If it belongs to an S3-compatible service, rotate it there. If a session token stands next to it, it is temporary: follow the advice for the session token."
		awsTemporary    = "AWS ends temporary credentials within 36 hours; another S3-compatible service may keep them longer. If they may still be valid, revoke the active sessions of the role they belong to (IAM > Roles > Revoke sessions); for a user's session token, attach a deny policy on `aws:TokenIssueTime`."
		npm             = "`npm token revoke <id>` (the id is in `npm token list`); create a granular token; check recent publishes."
		pypi            = "Delete the token in PyPI account settings; create a project-scoped token; check recent releases."
		google          = "Delete or regenerate the key in the Google Cloud console (APIs & Services > Credentials), or in Google AI Studio if it was made there; restrict the new key."
		bedrock         = "Deactivate the key in the Amazon Bedrock console (API keys > Actions), create a new one or move to short-term keys, check CloudTrail for its use, delete it."
		bedrockShort    = "It ends twelve hours after it was made at the latest. If it may still be valid, end the session that made it, or attach a policy that denies `bedrock:CallWithBearerToken`; then find out how it reached this file."
		gitlabOther     = "Reset or revoke the token in GitLab, in the settings of the user, project, group or application it belongs to; update this file."
		slackSession    = "Sign out of every Slack session of this user, the current one included: one of them is the session that this token belongs to. Then sign in again."
		slackApp        = "Revoke the token in the app's settings (Basic Information > App-Level Tokens), generate a new one, update this file."
		stripe          = "Roll the key in the Stripe dashboard (Developers > API keys)."
		slack           = "Revoke the token (`auth.revoke`, or the app's settings) and reinstall the app."
		inURL           = "Change the password or token embedded in this URL at the service it belongs to; keep it out of the URL."
		kubePassword    = "Change this user's password where the cluster's front end checks it; Kubernetes itself has had no password login since 1.19. Move to an exec credential plugin."
		mcpLogin        = "This belongs to an OAuth login stored for an MCP server: revoke the authorisation at the service the server talks to, remove the stored login in the tool and authenticate again. If it is a client secret you registered, rotate it at that service."
		privateKey      = "Generate a new key pair, replace the public key or certificate wherever it is trusted, then delete this key. If a service issued it (a cloud service account, a GitHub App), create the new key there and delete the old one there."
		anthropicAdmin  = "Delete the key on the Admin keys page of the Claude Console, create a new one, update this file. It can manage the whole organization: review recent changes to members and keys."
		mcpKey          = "Rotate the key at the service this MCP server talks to; replace the literal with an environment reference."
		kube            = "Rotate the service-account token or client certificate (a client certificate cannot be revoked individually: remove its RBAC bindings or rotate the CA); move to an exec credential plugin."
		byDefault       = "Rotate this credential at the service that issued it and update this file."
		writeAll        = "Replace `write-all` with the scopes the job needs; set `permissions: {}` at the top level."
		targetJob       = "Do not check out or run pull-request code in a `pull_request_target` job; split into an unprivileged `pull_request` job and a privileged `workflow_run` job."
		selfHosted      = "Do not run pull-request workflows on persistent self-hosted runners; use ephemeral runners and require approval for outside contributors."
		unpinned        = "Pin the package or image to an exact version or digest, or use https; then rotate the credential it received."
	)
	const (
		ai     = finding.GroupAICLI
		mcp    = finding.GroupMCP
		local  = finding.GroupLocal
		ci     = finding.GroupCI
		apiKey = finding.ClassAPIKey
		oauth  = finding.ClassOAuthToken
		pat    = finding.ClassPAT
		mcpEnv = finding.ClassMCPEnv
		cloud  = finding.ClassCloudKey
		static = finding.ClassKubeStatic
		job    = finding.ClassRunnerToken
	)
	for _, tc := range []struct {
		rule, tool string
		group      finding.Group
		class      finding.Class
		want       string
	}{
		// Known shapes.
		{"anthropic-admin-key", "dotenv", local, apiKey, anthropicAdmin},
		{"anthropic-api-key", "claude-code", ai, apiKey, claudeConsole},
		{"anthropic-api-key", "cursor", mcp, apiKey, claudeConsole},
		{"anthropic-enterprise-admin-key", "dotenv", local, apiKey, enterpriseAdmin},
		{"anthropic-enterprise-admin-key", "cursor", mcp, apiKey, enterpriseAdmin},
		{"anthropic-key-other", "dotenv", local, apiKey, anthropicOther},
		{"anthropic-oauth-access", "claude-code", ai, oauth, claudeLogin},
		{"anthropic-oauth-refresh", "claude-code", ai, oauth, claudeLogin},
		{"anthropic-oauth-access", "claude-code", mcp, oauth, claudeToken},
		{"anthropic-oauth-access", "opencode", ai, oauth, claudeToken},
		{"anthropic-oauth-refresh", "opencode", ai, oauth, claudeToken},
		{"anthropic-oauth-access", "dotenv", local, oauth, claudeToken},
		{"anthropic-oauth-access", "github-actions", ci, oauth, claudeToken},
		{"openai-admin-key", "dotenv", local, apiKey, openAI},
		{"openai-api-key", "codex", ai, apiKey, openAI},
		{"openai-api-key", "codex", mcp, apiKey, openAI},
		{"openai-service-account-key", "dotenv", local, apiKey, openAI},
		{"openai-api-key-legacy", "dotenv", local, apiKey, openAI},
		{"openrouter-api-key", "dotenv", local, apiKey, byDefault},
		{"github-pat-classic", "gh", ai, pat, githubPAT},
		{"github-pat-fine-grained", "cursor", mcp, pat, githubPAT},
		{"github-oauth-token", "gh", ai, oauth, ghLogin},
		{"github-oauth-token", "codex", ai, oauth, githubOAuth},
		{"github-oauth-token", "dotenv", local, oauth, githubOAuth},
		{"github-app-user-token", "dotenv", local, oauth, githubApp},
		{"github-app-user-token", "codex", mcp, oauth, githubApp},
		{"github-refresh-token", "dotenv", local, oauth, githubApp},
		{"github-app-installation-token", "github-actions", ci, oauth, installation},
		{"gitlab-pat", "dotenv", local, pat, gitlabPAT},
		{"gitlab-deploy-token", "dotenv", local, pat, gitlabDeploy},
		{"gitlab-runner-token", "gitlab-runner", ci, job, gitlabRunner},
		{"gitlab-runner-registration-token", "gitlab-ci", ci, job, gitlabRunner},
		{"gitlab-ci-job-token", "gitlab-ci", ci, job, gitlabJob},
		{"aws-access-key-id", "aws-cli", local, cloud, awsKeyID},
		{"aws-temporary-access-key-id", "aws-cli", local, cloud, awsTemporary},
		{"google-api-key", "dotenv", local, apiKey, google},
		{"huggingface-token", "dotenv", local, apiKey, byDefault},
		{"perplexity-api-key", "dotenv", local, apiKey, byDefault},
		{"groq-api-key", "dotenv", local, apiKey, byDefault},
		{"groq-api-key", "cursor", mcp, apiKey, mcpKey},
		{"xai-api-key", "dotenv", local, apiKey, byDefault},
		{"npm-token", "npm", local, pat, npm},
		{"pypi-token", "pypi", local, pat, pypi},
		{"slack-token", "dotenv", local, apiKey, slack},
		{"slack-session-token", "dotenv", local, oauth, slackSession},
		{"slack-app-token", "cursor", mcp, apiKey, slackApp},
		{"gitlab-trigger-token", "gitlab-ci", ci, pat, gitlabOther},
		{"gitlab-agent-token", "dotenv", local, pat, gitlabOther},
		{"gitlab-scim-token", "dotenv", local, pat, gitlabOther},
		{"gitlab-oauth-app-secret", "dotenv", local, apiKey, gitlabOther},
		{"gitlab-feed-token", "dotenv", local, pat, gitlabOther},
		{"gitlab-incoming-mail-token", "dotenv", local, pat, gitlabOther},
		{"gitlab-feature-flags-token", "dotenv", local, pat, gitlabOther},
		{"aws-bedrock-api-key", "dotenv", local, apiKey, bedrock},
		{"aws-bedrock-api-key-short-term", "dotenv", local, apiKey, bedrockShort},
		{"stripe-live-key", "dotenv", local, apiKey, stripe},
		{"private-key", "dotenv", local, apiKey, privateKey},
		{"private-key", "codex", mcp, apiKey, privateKey},
		{"jwt", "dotenv", local, oauth, byDefault},
		{"jwt", "codex", mcp, oauth, mcpKey},

		// Rules of one place or one key name.
		{"generic-secret", "dotenv", local, apiKey, byDefault},
		{"generic-secret", "claude-code", ai, oauth, byDefault},
		{"generic-secret", "codex", ai, apiKey, byDefault},
		{"generic-secret", "actions-runner", ci, job, byDefault},
		{"generic-secret", "gitlab-runner", ci, apiKey, byDefault},
		{"generic-secret", "cursor", mcp, mcpEnv, mcpKey},
		{"generic-secret", "claude-code", mcp, oauth, mcpKey},
		{"generic-secret", "gh", ai, oauth, ghLogin},
		{"url-credential", "dotenv", local, apiKey, inURL},
		{"url-credential", "codex", mcp, mcpEnv, inURL},
		{"netrc-password", "netrc", local, apiKey, byDefault},
		{"opencode-credential", "opencode", ai, apiKey, opencode},
		{"codex-login", "codex", ai, oauth, codex},
		{"mcp-oauth-login", "claude-code", mcp, oauth, mcpLogin},
		{"aws-secret-access-key", "aws-cli", local, cloud, awsSecret},
		{"aws-session-token", "aws-cli", local, cloud, awsTemporary},
		{"aws-temporary-secret-access-key", "aws-cli", local, cloud, awsTemporary},
		{"kube-static-token", "kubectl", local, static, kube},
		{"kube-client-key", "kubectl", local, static, kube},
		{"kube-basic-password", "kubectl", local, static, kubePassword},
		{"actions-runner-key", "actions-runner", ci, job, actionsRunner},

		// The hosts file of gh can hold other things than a login, in comments too.
		{"github-app-installation-token", "gh", ai, oauth, installation},
		{"aws-access-key-id", "gh", ai, cloud, awsKeyID},
		{"jwt", "gh", ai, oauth, byDefault},

		// Logins and configurations.
		{"keychain-login", "claude-code", ai, oauth, claudeKeychain},
		{"keychain-login", "gh", ai, oauth, ghKeychain},
		{"mcp-unpinned-endpoint", "cursor", mcp, "", unpinned},
		{"gha-write-all", "github-actions", ci, "", writeAll},
		{"gha-write-all-prt", "github-actions", ci, "", writeAll},
		{"gha-prt-secrets", "github-actions", ci, "", targetJob},
		{"gha-prt-checkout", "github-actions", ci, "", targetJob},
		{"gha-self-hosted-pr", "github-actions", ci, "", selfHosted},
		{"gha-self-hosted-prt", "github-actions", ci, "", selfHosted},
		{"gha-custom-runner-pr", "github-actions", ci, "", selfHosted},
		{"gha-custom-runner-prt", "github-actions", ci, "", selfHosted},
	} {
		got := actionFor(t, tc.rule, tc.tool, "unknown", tc.group, tc.class)

		if got != tc.want {
			t.Errorf("%s of %s (%s, %s): action %q, want %q", tc.rule, tc.tool, tc.group, tc.class, got, tc.want)
		}
		if strings.Contains(got, "expire on their own") {
			t.Errorf("%s: the action claims an expiry that the credential may not have", tc.rule)
		}
		if strings.Contains(got, "claude auth logout") && tc.tool != "claude-code" {
			t.Errorf("%s of %s: the action logs out of Claude Code, which does not hold this credential", tc.rule, tc.tool)
		}
	}
}

// A provider can come from a key name: SLACK_SIGNING_SECRET is no Slack token.
func TestTheProviderNeverDecidesTheInstruction(t *testing.T) {
	want := actionFor(t, "generic-secret", "dotenv", "unknown", finding.GroupLocal, finding.ClassAPIKey)
	for _, provider := range []string{"aws", "slack", "npm", "pypi", "anthropic", "openai", "github", "gitlab", "google", "stripe"} {
		for _, class := range []finding.Class{finding.ClassAPIKey, finding.ClassOAuthToken, finding.ClassPAT} {
			if got := actionFor(t, "generic-secret", "dotenv", provider, finding.GroupLocal, class); got != want {
				t.Errorf("shapeless %s of %s: action %q, want the default", class, provider, got)
			}
		}
	}
}

func actionFor(t *testing.T, ruleID, tool, provider string, group finding.Group, class finding.Class) string {
	t.Helper()
	return triage(t, "all", 0, credential(func(f *finding.Finding) {
		f.Rule, f.Tool, f.Provider, f.Group, f.Class = ruleID, tool, provider, group, class
	})).Steps[0].Action
}
