// SPDX-License-Identifier: Apache-2.0

package discover_test

import (
	"strconv"
	"strings"
	"testing"
)

// Since v7, and in the last minor version of v2 to v6, actions/checkout refuses
// the code of a fork: https://github.blog/changelog/2026-06-18-safer-pull_request_target-defaults-for-github-actions-checkout/
func TestACheckoutThatRefusesForksIsNotACheckoutOfThePullRequest(t *testing.T) {
	const (
		head = "on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n"
		sha  = "3d3c42e5aac5ba805825da76410c181273ba90b1"
		fork = "ref: \"${{ github.event.pull_request.head.sha }}\""
		repo = "repository: \"${{ github.event.pull_request.head.repo.full_name }}\""

		exposed, critical = "3 jobs.a gha-prt-secrets 3", "3 jobs.a gha-prt-checkout 5"
	)
	step := func(version, with string) string {
		return head + "    steps:\n    - uses: actions/checkout@" + version + "\n      with: {" + with + "}\n"
	}
	cases := map[string]workflowCase{}
	for _, version := range []string{
		"v2", "v3", "v4", "v5", "v6", "v7", "v8", "v2.8.0", "v3.7.0", "v4.4.0", "v5.1.0", "v6.1.0", "v7.0.0", "v7.0.1", "v10.0.0", "main",
		sha + " # v7.0.1", sha + " # v4.4.0", sha + " # tag=v6.1.0", sha + " # v7", sha + " # actions/checkout@v7.0.1", sha + " # v7.0.1 - do not touch",
	} {
		cases["refused by "+version] = workflowCase{step(version, fork), ""}
	}
	for _, version := range []string{
		"v1", "v1.2.0", "v2.7.0", "v3.6.0", "v4.1.0", "v4.3.1", "v5.0.0", "v6.0.2", "some-branch", "v7-fork",
		sha, sha + " # v4.1.0", sha + " # v4", sha + " # pinned",
		sha + " # TODO: upgrade to v7", sha + " # last release before v7.0.0", sha + " # not v7.0.1", // the comment does not say that the commit is a guarded one
	} {
		cases["not refused by "+version] = workflowCase{step(version, fork), critical}
	}
	for name, with := range map[string]string{
		"a boolean": "true", "a string": "\"True\"", "an expression": "\"${{ inputs.unsafe }}\"", "space": "\"true \"", "an alias": "*yes",
	} {
		cases["opted out with "+name] = workflowCase{
			strings.Replace(step("v7", fork+", allow-unsafe-pr-checkout: "+with), "    steps:", "    continue-on-error: &yes true\n    steps:", 1), critical,
		}
	}
	cases["a comment sign in a string"] = workflowCase{
		head + "    steps: [{uses: actions/checkout@" + sha + ", name: \"fix # v7.0.1\", with: {" + fork + "}}]\n", critical,
	}
	cases["the comment of all steps"] = workflowCase{head + "    steps: [{uses: actions/checkout@" + sha + ", with: {" + fork + "}}] # v7.0.1\n", critical}
	cases["the ref is an alias"] = workflowCase{
		strings.Replace(step("v4.1.0", "ref: *head"), "    steps:", "    env: {X: &head \"${{ github.head_ref }}\"}\n    steps:", 1), critical,
	}
	// The YAML parser counts these as line breaks, and no editor shows them.
	for _, char := range []string{"\u0085", "\u2028", "\u2029"} {
		odd := "# x" + strings.Repeat(char, 40) + "\n"
		cases["odd line breaks "+strconv.QuoteToASCII(char)] = workflowCase{odd + step(sha+" # v7.0.1", fork), ""}
		if got := posture(t, odd+step(sha, fork)); len(got) != 1 || !strings.HasSuffix(got[0], " 5") {
			t.Errorf("%+q: %v", char, got)
		}
	}
	twice := head + "    steps:\n    - uses: &co actions/checkout@" + sha + " # VERSION\n    - uses: *co\n      with: {" + fork + "}\n"
	cases["an alias of a refused one"] = workflowCase{strings.Replace(twice, "VERSION", "v7.0.1", 1), ""}
	cases["an alias of one that is not refused"] = workflowCase{strings.Replace(twice, "VERSION", "v4.1.0", 1), critical}
	cases["opted out in other letters"] = workflowCase{step("v7", fork+", Allow-Unsafe-PR-Checkout: true"), critical}
	cases["ref in other letters"] = workflowCase{step("v4.1.0", strings.Replace(fork, "ref", "Ref", 1)), critical}
	cases["not opted out"] = workflowCase{step("v7", fork+", allow-unsafe-pr-checkout: false"), ""}
	cases["only the repository of the fork"] = workflowCase{step("v4.1.0", repo), critical}
	cases["only the repository of the fork, refused"] = workflowCase{step("v7", repo), ""}
	cases["only the repository of the fork, opted out"] = workflowCase{step("v7", repo+", allow-unsafe-pr-checkout: true"), critical}
	cases["another repository"] = workflowCase{step("v4.1.0", "repository: acme/tools"), ""}
	cases["refused, with a secret"] = workflowCase{
		strings.Replace(step("v7", fork), "    steps:", "    env: {X: \"${{ secrets.Y }}\"}\n    steps:", 1), exposed,
	}
	cases["refused, then fetched"] = workflowCase{step("v7", fork) + "    - run: gh pr checkout 1\n", critical}
	// The refusal looks at the event. On another one only a ref without a field of the pull request leads to its code.
	for _, event := range []string{"issue_comment", "workflow_dispatch", "repository_dispatch", "workflow_call"} {
		on := "on: [pull_request_target, " + event + "]"
		cases["not refused on "+event] = workflowCase{
			strings.Replace(step("v7", "ref: \"refs/pull/${{ github.event.issue.number || inputs.pr }}/merge\""), "on: pull_request_target", on, 1), critical,
		}
		for field, ref := range map[string]string{
			"head.sha": fork, "pull_request.number": "ref: \"refs/pull/${{ github.event.pull_request.number }}/merge\"", "number": "ref: \"refs/pull/${{github.event.number}}/head\"",
		} {
			cases["empty on "+event+": "+field] = workflowCase{strings.Replace(step("v7", ref), "on: pull_request_target", on, 1), ""}
		}
	}
	// It compares the repository with that of the fork. The author can have another one, with a branch of the same name.
	for name, repository := range map[string]string{
		"head.repo.owner": "${{ github.event.pull_request.head.repo.owner.login }}/app", "user": "${{ github.event.pull_request.user.login }}/app",
		"a longer name": "${{ github.event.pull_request.head.repo.owner.login }}/${{ github.event.pull_request.head.repo.name }}-tools",
		"an output":     "${{ steps.pr.outputs.repository }}", "a function": "${{ format('{0}/app', github.event.pull_request.head.user.login) }}",
		"a choice": "${{ inputs.fork || github.repository }}",
	} {
		cases["a repository by "+name] = workflowCase{step("v7", "repository: \""+repository+"\", ref: \"${{ github.head_ref }}\""), critical}
		cases["a repository by "+name+" with a branch or a refused ref"] = workflowCase{
			step("v7", "repository: \""+repository+"\", ref: \"${{ github.head_ref || github.event.pull_request.head.sha }}\""), critical,
		}
		cases["a repository by "+name+" with a refused ref or none"] = workflowCase{
			step("v7", "repository: \""+repository+"\", ref: \"${{ github.event.pull_request.head.sha || github.sha }}\""), "",
		}
		cases["a repository by "+name+" with a refused ref"] = workflowCase{step("v7", "repository: \""+repository+"\", "+fork), ""}
	}
	const pull = "github.event.pull_request."
	for _, repository := range []string{
		"${{ github.repository }}", "${{ " + pull + "base.repo.full_name }}", "${{ github.event.repository.full_name }}", "${{ github.repository_owner }}/tools", "acme/tools", "acme/${{ matrix.repository }}",
		"${{ " + pull + "head.repo.full_name || github.repository }}", "${{ " + pull + "head.repo.owner.login }}/${{ " + pull + "head.repo.name }}",
	} {
		cases["not another repository: "+repository] = workflowCase{step("v7", "repository: \""+repository+"\", ref: \"${{ github.head_ref }}\""), ""}
	}
	cases["the repository of the fork and its branch"] = workflowCase{step("v7", repo+", ref: \"${{ github.head_ref }}\""), ""}
	cases["opted out with a long alias"] = workflowCase{
		strings.Replace(step("v7", fork+", allow-unsafe-pr-checkout: *yes"), "    steps:", "    name: &yes \"${{ true "+strings.Repeat(" ", 300)+"}}\"\n    steps:", 1), critical,
	}
	cases["a second trigger without a pull request"] = workflowCase{
		strings.Replace(step("v7", fork), "on: pull_request_target", "on: [pull_request_target, push]", 1), "",
	}
	checkWorkflows(t, cases)
}
