package cluster

// ci_test.go holds the module's CI workflow to building, testing and scanning through block-kit's Go template, failing a pull request that adds a poll, and running the Kyverno policy tests and the k3s proofs before a release.

import (
	"fmt"
	"maps"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mitstack-eu/k3s-cluster-kit/testutil"
)

const (
	kyvernoCLIURL    = "https://github.com/kyverno/kyverno/releases/download/v1.19.1/kyverno-cli_v1.19.1_linux_x86_64.tar.gz"
	kyvernoCLISHA256 = "b38228f367fc0fdc2b08f4c83ea50ac5f16c60ff8d62d76a66157c33c47b70ae"
	checkoutPin      = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
	workflowPath     = "../.github/workflows/ci.yml"
	pollingCheckJob  = "polling-check"
	pollingCheckRun  = `go tool checkpolls -base "$BASE_SHA"`
	pollingCheckTool = "tool github.com/mitstack-eu/block-kit/cmd/checkpolls"
	hostedRunner     = "ubuntu-24.04"
	// goTemplate is block-kit's Go template at release v0.93.0, named by the commit that tag names.
	goTemplate     = "mitstack-eu/block-kit/.github/workflows/ci-go.yml@cc4923709dbf20f534e324a2edfa6878a22fcf71"
	goTemplateJob  = "go"
	securityJob    = "security"
	tagPushCommand = `git push origin "refs/tags/$TAG"`
	// securityVerdict is the security job's one line, which prints every result when one is not success.
	securityVerdict = `jq -e 'all(.[]; .result == "success")' <<<"$NEEDS" > /dev/null || { jq . <<<"$NEEDS"; exit 1; }`
)

func ciJob(t *testing.T, name string) map[string]any {
	t.Helper()
	job, ok := testutil.CIJobs(t, workflowPath)[name].(map[string]any)
	testutil.FatalIf(t, !ok, "the CI workflow has no job %s", name)
	return job
}

func ciSteps(t *testing.T, name string) []map[string]any {
	t.Helper()
	raw, _ := ciJob(t, name)["steps"].([]any)
	testutil.FatalIf(t, len(raw) == 0, "%s steps = %#v, want a list", name, raw)
	steps := make([]map[string]any, len(raw))
	for i, s := range raw {
		steps[i] = s.(map[string]any)
	}
	return steps
}

func TestCI_GoJobBuildsTestsAndScansThroughBlockKitsGoTemplateAtItsReleaseCommitWithTheRaceDetector(t *testing.T) {
	job := ciJob(t, goTemplateJob)

	with, _ := job["with"].(map[string]any)

	testutil.AssertPaths(t, "the go job", job, map[string]any{
		"uses":                 goTemplate,
		"permissions.contents": "read",
		"permissions.packages": "write",
		"permissions.id-token": "write",
	})
	testutil.FailIf(t, with["images"] != "[]", "the go job builds images %#v, want '[]', since the node agent's image is built by the k3s block", with["images"])
	testutil.FailIf(t, with["race"] != true, "the go job runs the tests with race = %#v, want true", with["race"])
	for name := range testutil.CIJobs(t, workflowPath) {
		if name == goTemplateJob {
			continue
		}
		_, runs := testutil.JobUsesAndRuns(t, name, ciJob(t, name))
		for _, run := range runs {
			testutil.FailIf(t, strings.Contains(run, "go vet") || strings.Contains(run, "go test"), "the %s job runs %q, a second copy of what the Go template runs", name, run)
		}
	}
}

func TestCI_SecurityJobFailsUnlessEveryJobAPullRequestRunsSucceeded(t *testing.T) {
	job := ciJob(t, securityJob)
	steps := ciSteps(t, securityJob)

	var needs []string
	raw, _ := job["needs"].([]any)
	for _, n := range raw {
		needs = append(needs, fmt.Sprint(n))
	}
	var want []string
	for name := range testutil.CIJobs(t, workflowPath) {
		if name != securityJob && name != "release" {
			want = append(want, name)
		}
	}
	permissions, _ := job["permissions"].(map[string]any)
	_, continues := job["continue-on-error"]

	testutil.FailIf(t, job["name"] != securityJob, "the security job is named %#v, want security, the check main requires", job["name"])
	testutil.FailIf(t, !slices.Equal(slices.Sorted(slices.Values(needs)), slices.Sorted(slices.Values(want))), "the security job needs %v, want every job but itself and release, %v, since main requires security alone", needs, slices.Sorted(slices.Values(want)))
	testutil.FailIf(t, job["if"] != "always()", "the security job runs if %#v, want always(), so a failed job still reports", job["if"])
	testutil.FailIf(t, permissions == nil || len(permissions) != 0, "the security job's permissions = %#v, want {}", job["permissions"])
	testutil.FailIf(t, continues, "the security job sets continue-on-error, so a failed job leaves the required check green")
	testutil.FatalIf(t, len(steps) != 1, "the security job has %d steps, want the one that judges every result", len(steps))
	testutil.AssertPaths(t, "the security job's step", steps[0], map[string]any{
		"env.NEEDS": "${{ toJSON(needs) }}",
		"run":       securityVerdict,
	})
}

func TestCI_SecurityVerdictPassesOnlyWhenEveryNeededJobSucceeded(t *testing.T) {
	cases := map[string]struct {
		needs string
		pass  bool
	}{
		"all succeeded":   {`{"go":{"result":"success"},"localpv-lvm":{"result":"success"}}`, true},
		"one failed":      {`{"go":{"result":"success"},"localpv-lvm":{"result":"failure"}}`, false},
		"one skipped":     {`{"go":{"result":"skipped"},"localpv-lvm":{"result":"success"}}`, false},
		"one cancelled":   {`{"go":{"result":"cancelled"},"localpv-lvm":{"result":"success"}}`, false},
		"not JSON at all": {`not json`, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command("bash", "-e", "-c", securityVerdict)
			cmd.Env = append(os.Environ(), "NEEDS="+c.needs)
			out, err := cmd.CombinedOutput()
			testutil.FailIf(t, (err == nil) != c.pass, "the verdict on %s exited %v, want pass=%v:\n%s", c.needs, err, c.pass, out)
		})
	}
}

func TestCI_PollingCheckJobFailsAPullRequestThatAddsAFixedSleepOrAPollingIntervalAgainstItsBaseCommit(t *testing.T) {
	steps := ciSteps(t, pollingCheckJob)

	at := slices.IndexFunc(steps, func(s map[string]any) bool { return s["run"] == pollingCheckRun })

	testutil.FatalIf(t, at < 0, "the %s job runs no `%s`, so a pull request that adds a fixed sleep or a polling interval passes", pollingCheckJob, pollingCheckRun)
	check := steps[at]
	env, _ := check["env"].(map[string]any)
	_, continues := check["continue-on-error"]
	checkout, _ := steps[0]["with"].(map[string]any)
	testutil.FailIf(t, check["if"] != "github.event_name == 'pull_request'", "the polling check runs if %#v, want on a pull request alone", check["if"])
	testutil.FailIf(t, env["BASE_SHA"] != "${{ github.event.pull_request.base.sha }}", "the polling check compares with BASE_SHA = %#v, want the pull request's base commit", env["BASE_SHA"])
	testutil.FailIf(t, check["working-directory"] != "ci", "the polling check runs from %#v, want the ci module, whose go.mod names its block-kit release", check["working-directory"])
	testutil.FailIf(t, continues, "the polling check sets continue-on-error, so a failure leaves the job green")
	testutil.FailIf(t, checkout["fetch-depth"] != 0, "the %s job checks out fetch-depth %#v, want 0, so the base commit the check compares with is present", pollingCheckJob, checkout["fetch-depth"])
}

func TestCI_ThePollingCheckRunsAtTheReleaseTheCIModuleRequires(t *testing.T) {
	ciMod, err := os.ReadFile("../ci/go.mod")
	testutil.FatalIf(t, err != nil, "reading the ci module's go.mod: %v", err)
	kitMod, err := os.ReadFile("../go.mod")
	testutil.FatalIf(t, err != nil, "reading the kit's go.mod: %v", err)
	var kit [3]int
	_, _ = fmt.Sscanf(string(regexp.MustCompile(`mitstack-eu/block-kit v\S+`).Find(ciMod)), "mitstack-eu/block-kit v%d.%d.%d", &kit[0], &kit[1], &kit[2])

	testutil.FailIf(t, !strings.Contains(string(ciMod), pollingCheckTool), "ci/go.mod declares no `%s`", pollingCheckTool)
	testutil.FailIf(t, slices.Compare(kit[:], []int{0, 49, 1}) < 0, "ci/go.mod requires block-kit v%d.%d.%d, want v0.49.1 or later, the first release that holds checkpolls", kit[0], kit[1], kit[2])
	testutil.FailIf(t, strings.Contains(string(kitMod), pollingCheckTool), "the kit's own go.mod declares the checkpolls tool, so the block-kit release that fixes the tools image in the user data would follow the check")
}

func TestCI_EveryJobRunsOnGitHubsHostedUbuntuRunner(t *testing.T) {
	runnerList := `["` + hostedRunner + `"]`
	for name, job := range testutil.CIJobs(t, workflowPath) {
		fields, _ := job.(map[string]any)
		if _, calls := fields["uses"]; calls {
			with, _ := fields["with"].(map[string]any)
			for _, input := range []string{"runs-on", "credential-runs-on"} {
				testutil.FailIf(t, with[input] != runnerList, "%s passes %s = %#v, want %s, so every template job runs where the other jobs do", name, input, with[input], runnerList)
			}
			continue
		}
		testutil.FailIf(t, fields["runs-on"] != hostedRunner, "%s runs-on = %#v, want %s, GitHub's free hosted runner at the Ubuntu release the k3s block's servers run", name, fields["runs-on"], hostedRunner)
	}
}

func TestCI_KyvernoTestJobChecksOutThePinnedActionAndRunsTheCLIAtV1191AfterCheckingItsDigest(t *testing.T) {
	uses, runs := testutil.JobUsesAndRuns(t, "kyverno-test", ciJob(t, "kyverno-test"))
	script := strings.Join(runs, "\n")

	testutil.FailIf(t, len(uses) != 1 || !strings.HasPrefix(uses[0], checkoutPin), "kyverno-test uses %q, want exactly %s, pinned as the operator kit's publish-block workflow pins it", uses, checkoutPin)
	testutil.FailIf(t, !strings.Contains(script, kyvernoCLIURL), "kyverno-test downloads no %s", kyvernoCLIURL)
	testutil.FailIf(t, !strings.Contains(script, kyvernoCLISHA256) || !strings.Contains(script, "sha256sum"), "kyverno-test does not check the download against sha256 %s", kyvernoCLISHA256)
	testutil.FailIf(t, !strings.Contains(script, "kyverno test admission/tests"), "kyverno-test never runs `kyverno test admission/tests`")
	testutil.FailIf(t, strings.Index(script, "sha256sum") > strings.Index(script, "kyverno test admission/tests"), "kyverno-test runs the CLI before it checks the download's sha256")
}

// k3sProofs are the jobs that prove on a running k3s node what the seed and the user data's bytes do, and the script each runs.
var k3sProofs = map[string]string{
	"localpv-lvm":      "sudo scripts/ci/localpv-lvm-proof.sh",
	"openbao-boot":     "sudo scripts/ci/openbao-boot-proof.sh",
	"node-agent-reads": "sudo scripts/ci/node-agent-proof.sh",
}

func TestCI_EachK3sProofJobRunsItsProofAsRoot(t *testing.T) {
	for name, script := range k3sProofs {
		t.Run(name, func(t *testing.T) {
			job, ok := testutil.CIJobs(t, workflowPath)[name].(map[string]any)
			testutil.FatalIf(t, !ok, "the CI workflow has no job %s", name)

			uses, runs := testutil.JobUsesAndRuns(t, name, job)

			testutil.FailIf(t, len(uses) != 1 || !strings.HasPrefix(uses[0], checkoutPin), "%s uses %q, want exactly %s", name, uses, checkoutPin)
			testutil.FailIf(t, !slices.Contains(runs, script), "%s runs %q, want `%s`, since the proof installs k3s", name, runs, script)
		})
	}
}

func TestCI_ReleaseWaitsForTheSecurityCheckThePolicyTestsAndEachK3sProof(t *testing.T) {
	release := ciJob(t, "release")
	var needs []string
	for _, n := range release["needs"].([]any) {
		needs = append(needs, n.(string))
	}

	for _, name := range append([]string{securityJob, "kyverno-test"}, slices.Sorted(maps.Keys(k3sProofs))...) {
		testutil.FailIf(t, !slices.Contains(needs, name), "release needs %v, want %s among them, so no tag names a commit that failed it", needs, name)
	}
	testutil.FailIf(t, release["if"] != "github.event_name == 'push' && github.ref == 'refs/heads/main'", "release runs if %v, want on a push to main alone", release["if"])
}

func TestCI_ReleasePushesItsTagWithTheJobsTokenInItsOwnStepAndKeepsNoneInTheCheckout(t *testing.T) {
	steps := ciSteps(t, "release")

	checkout, _ := steps[0]["with"].(map[string]any)
	push := slices.IndexFunc(steps, func(s map[string]any) bool { r, _ := s["run"].(string); return strings.Contains(r, tagPushCommand) })

	testutil.FailIf(t, checkout["persist-credentials"] != false, "the release job's checkout sets persist-credentials %#v, want false, so no token sits in the clone", checkout["persist-credentials"])
	testutil.FailIf(t, checkout["fetch-depth"] != 0, "the release job checks out fetch-depth %#v, want 0, so an existing tag is found", checkout["fetch-depth"])
	testutil.FatalIf(t, push < 0, "the release job runs no `%s`", tagPushCommand)
	for i, s := range steps {
		env, _ := s["env"].(map[string]any)
		token, holds := env["GH_TOKEN"]
		if i == push {
			testutil.FailIf(t, token != "${{ github.token }}", "the tag's push step sets GH_TOKEN = %#v, want the job's own token", token)
			testutil.FailIf(t, !strings.Contains(s["run"].(string), "gh auth setup-git --hostname github.com"), "the tag's push step never lets git read its credential from gh")
			continue
		}
		testutil.FailIf(t, holds, "release step %d holds GH_TOKEN, want the tag's push step alone to hold it", i)
	}
}
