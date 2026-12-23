// SPDX-License-Identifier: Apache-2.0

package score

import (
	"slices"

	"github.com/alexremn/tokencensus/internal/finding"
)

const (
	mcpKeyAction  = "Rotate the key at the service this MCP server talks to; replace the literal with an environment reference."
	defaultAction = "Rotate this credential at the service that issued it and update this file."
)

// rotation holds the checklist instructions. An empty field matches anything
// and the first match decides. No row names a provider: a provider can come
// from a key name, which proves nothing about who issued the credential.
var rotation = []struct {
	rules  []string
	tool   string
	group  finding.Group
	class  finding.Class
	notMCP bool // the login is the tool's own, not one it uses for an MCP server
	action string
}{
	{rules: []string{"anthropic-api-key"},
		action: "Delete the key on the API keys page of the Claude Console, create a new one, update this file."},
	{rules: []string{"anthropic-admin-key"},
		action: "Delete the key on the Admin keys page of the Claude Console, create a new one, update this file. It can manage the whole organization: review recent changes to members and keys."},
	{rules: []string{"anthropic-enterprise-admin-key"},
		action: "Delete the key in claude.ai under Organization settings > API or, for a key of a parent organization, on the API keys page of admin.claude.com; create a new one, update this file."},
	{rules: []string{"anthropic-key-other"},
		action: "Revoke this Anthropic credential where it was created, then replace it here."},
	{rules: []string{"keychain-login"}, tool: "claude-code",
		action: "The token is in the OS keychain and was not inspected. If this machine was exposed: run `claude auth logout` (or `/logout` at the Claude Code prompt), then log in again."},
	{rules: []string{"anthropic-oauth-access", "anthropic-oauth-refresh"}, tool: "claude-code", notMCP: true,
		action: "The login that Claude Code stored (`.credentials.json`): run `claude auth logout` (or `/logout` at the Claude Code prompt), then log in again. A token from `claude setup-token` kept in a settings file: create a new one, replace it and delete this one; no command is documented that revokes the old token."},
	{rules: []string{"anthropic-oauth-access", "anthropic-oauth-refresh"},
		action: "If the `ant` CLI issued this token, `ant auth logout` revokes it on the server. Otherwise create a new token (`claude setup-token`, or log in again in the tool that stored it), replace it wherever it is used and delete it here; no command is documented that revokes a `claude setup-token` token, so if it was exposed, ask Anthropic support to end it."},
	{rules: []string{"opencode-credential"},
		action: "Revoke the key or login at the provider this entry names, then run `opencode auth logout` and `opencode auth login`."},
	{rules: []string{"codex-login"},
		action: "Run `codex logout`, then `codex login`."},
	{rules: []string{"openai-api-key", "openai-service-account-key", "openai-api-key-legacy", "openai-admin-key"},
		action: "Revoke the key in the OpenAI dashboard (API keys or Admin keys), create a new one, update this file."},
	{rules: []string{"github-pat-classic", "github-pat-fine-grained"},
		action: "Delete the token at GitHub Settings > Developer settings > Personal access tokens; review the security log; issue a fine-grained replacement."},
	{rules: []string{"keychain-login"}, tool: "gh",
		action: "The token is in the OS keyring and was not inspected. If this machine was exposed, revoke the token on its host: a `gh` login under Settings > Applications > Authorized OAuth Apps > GitHub CLI, a pasted personal access token under Settings > Developer settings > Personal access tokens. Then run `gh auth login`."},
	// Only a login: a comment in gh's hosts file can hold any other known token.
	{rules: []string{"github-oauth-token", "generic-secret"}, tool: "gh",
		action: "Run `gh auth logout` and `gh auth login` for this host, and revoke the old token on that host: a `gh` login under Settings > Applications > Authorized OAuth Apps > GitHub CLI, a pasted personal access token under Developer settings. Logging out alone does not revoke it."},
	{rules: []string{"github-oauth-token"},
		action: "Revoke the app's authorisation under GitHub Settings > Applications > Authorized OAuth Apps, then sign in again in the tool that stored the token."},
	{rules: []string{"github-app-user-token", "github-refresh-token"},
		action: "Revoke the app's authorisation under GitHub Settings > Applications > Authorized GitHub Apps, then sign in again in the app. A user token ends after eight hours unless the app turned expiry off; a refresh token lasts six months."},
	{rules: []string{"github-app-installation-token"},
		action: "It ends one hour after it was issued, or with its job (24 hours at most) if it is a workflow's GITHUB_TOKEN. If it may still be valid, revoke it with `DELETE /installation/token`, authenticated with the token itself; then find out how it reached this file."},
	{rules: []string{"actions-runner-key"},
		action: "Remove the runner in the repository or organisation settings, then re-register it; prefer ephemeral runners."},
	{rules: []string{"gitlab-pat"},
		action: "Revoke the token under Access Tokens of the user, project or group it belongs to; create a replacement with minimal scopes."},
	{rules: []string{"gitlab-deploy-token"},
		action: "Revoke the deploy token in the project's or group's Settings > Repository > Deploy tokens; create a new one."},
	{rules: []string{"gitlab-runner-token", "gitlab-runner-registration-token"},
		action: "Reset the runner's token, or delete and re-register the runner; a registration token is reset in the CI/CD settings of its project or group."},
	{rules: []string{"gitlab-ci-job-token"},
		action: "The token ends with its job. If the job is still running, cancel it; then find out how the token reached this file."},
	{rules: []string{"aws-access-key-id"},
		action: "Create a new access key, deploy it, set the old key Inactive (`aws iam update-access-key --status Inactive`), check CloudTrail for its use, delete it."},
	{rules: []string{"aws-secret-access-key"},
		action: "If AWS issued it, rotate the access key it belongs to: create a new key, set the old one Inactive (`aws iam update-access-key --status Inactive`), check CloudTrail, delete it. If it belongs to an S3-compatible service, rotate it there. If a session token stands next to it, it is temporary: follow the advice for the session token."},
	{rules: []string{"aws-session-token", "aws-temporary-access-key-id", "aws-temporary-secret-access-key"},
		action: "AWS ends temporary credentials within 36 hours; another S3-compatible service may keep them longer. If they may still be valid, revoke the active sessions of the role they belong to (IAM > Roles > Revoke sessions); for a user's session token, attach a deny policy on `aws:TokenIssueTime`."},
	{rules: []string{"npm-token"},
		action: "`npm token revoke <id>` (the id is in `npm token list`); create a granular token; check recent publishes."},
	{rules: []string{"pypi-token"},
		action: "Delete the token in PyPI account settings; create a project-scoped token; check recent releases."},
	{rules: []string{"google-api-key"},
		action: "Delete or regenerate the key in the Google Cloud console (APIs & Services > Credentials), or in Google AI Studio if it was made there; restrict the new key."},
	{rules: []string{"aws-bedrock-api-key"},
		action: "Deactivate the key in the Amazon Bedrock console (API keys > Actions), create a new one or move to short-term keys, check CloudTrail for its use, delete it."},
	{rules: []string{"aws-bedrock-api-key-short-term"},
		action: "It ends twelve hours after it was made at the latest. If it may still be valid, end the session that made it, or attach a policy that denies `bedrock:CallWithBearerToken`; then find out how it reached this file."},
	{rules: []string{"gitlab-trigger-token", "gitlab-agent-token", "gitlab-scim-token", "gitlab-oauth-app-secret",
		"gitlab-feed-token", "gitlab-incoming-mail-token", "gitlab-feature-flags-token"},
		action: "Reset or revoke the token in GitLab, in the settings of the user, project, group or application it belongs to; update this file."},
	{rules: []string{"stripe-live-key"},
		action: "Roll the key in the Stripe dashboard (Developers > API keys)."},
	{rules: []string{"slack-token"},
		action: "Revoke the token (`auth.revoke`, or the app's settings) and reinstall the app."},
	{rules: []string{"slack-session-token"},
		action: "Sign out of every Slack session of this user, the current one included: one of them is the session that this token belongs to. Then sign in again."},
	{rules: []string{"slack-app-token"},
		action: "Revoke the token in the app's settings (Basic Information > App-Level Tokens), generate a new one, update this file."},
	{rules: []string{"url-credential"},
		action: "Change the password or token embedded in this URL at the service it belongs to; keep it out of the URL."},
	{rules: []string{"kube-basic-password"},
		action: "Change this user's password where the cluster's front end checks it; Kubernetes itself has had no password login since 1.19. Move to an exec credential plugin."},
	{rules: []string{"mcp-oauth-login"},
		action: "This belongs to an OAuth login stored for an MCP server: revoke the authorisation at the service the server talks to, remove the stored login in the tool and authenticate again. If it is a client secret you registered, rotate it at that service."},
	{rules: []string{"gha-write-all", "gha-write-all-prt"},
		action: "Replace `write-all` with the scopes the job needs; set `permissions: {}` at the top level."},
	{rules: []string{"gha-prt-secrets", "gha-prt-checkout"},
		action: "Do not check out or run pull-request code in a `pull_request_target` job; split into an unprivileged `pull_request` job and a privileged `workflow_run` job."},
	{rules: []string{"gha-self-hosted-pr", "gha-self-hosted-prt", "gha-custom-runner-pr", "gha-custom-runner-prt"},
		action: "Do not run pull-request workflows on persistent self-hosted runners; use ephemeral runners and require approval for outside contributors."},
	{rules: []string{"mcp-unpinned-endpoint"},
		action: "Pin the package or image to an exact version or digest, or use https; then rotate the credential it received."},
	{rules: []string{"private-key"},
		action: "Generate a new key pair, replace the public key or certificate wherever it is trusted, then delete this key. If a service issued it (a cloud service account, a GitHub App), create the new key there and delete the old one there."},
	{group: finding.GroupMCP, action: mcpKeyAction},
	{class: finding.ClassKubeStatic,
		action: "Rotate the service-account token or client certificate (a client certificate cannot be revoked individually: remove its RBAC bindings or rotate the CA); move to an exec credential plugin."},
	{class: finding.ClassMCPEnv, action: mcpKeyAction},
}

// actionFor returns the rotation instruction for f.
func actionFor(f finding.Finding) string {
	for _, r := range rotation {
		if (r.rules == nil || slices.Contains(r.rules, f.Rule)) &&
			(r.tool == "" || r.tool == f.Tool) &&
			(r.group == "" || r.group == f.Group) &&
			(r.class == "" || r.class == f.Class) &&
			(!r.notMCP || f.Group != finding.GroupMCP) {
			return r.action
		}
	}
	return defaultAction
}
