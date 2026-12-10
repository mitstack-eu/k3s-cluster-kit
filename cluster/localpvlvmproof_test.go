package cluster

// localpvlvmproof_test.go pins the LocalPV-LVM proof's checks of the driver's pods and of a pod's write through a bound claim.

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitstack-eu/k3s-cluster-kit/testutil"
)

const (
	lvmProofScript    = "scripts/ci/localpv-lvm-proof.sh"
	lvmNodePodLine    = "openebs-lvm-node lvm-localpv-node-7x2kq Running 0 0"
	lvmControllerLine = "openebs-lvm-controller lvm-localpv-controller-5d9c8-abcde Running 0 0 0 0 0"
)

// runLVMProofCheck sources the proof, which then runs none of its steps, and calls one of its checks with k3s faked.
func runLVMProofCheck(t *testing.T, k3s testutil.FakeTool, call string) testutil.EnrolRun {
	t.Helper()
	run := testutil.EnrolRun{Tmp: t.TempDir()}
	return testutil.RunProgram(t, "the LocalPV-LVM proof's "+call, []string{"bash", "-c", `source "$0" && ` + call, lvmProofScript},
		30*time.Second, run, nil, "", []testutil.ScriptRunOption{withPathPrefix(filepath.Dir(k3s.Path))})
}

func TestLocalPVLVMProof_PassesOnlyWhenTheNodeAndControllerPodsRunWithNoRestart(t *testing.T) {
	for _, c := range []struct {
		name, pods, fails string
	}{
		{"both run with no restart", lvmNodePodLine + "\n" + lvmControllerLine + "\n", ""},
		{"a container restarted", lvmNodePodLine + "\n" + strings.Replace(lvmControllerLine, "0 0 0 0 0", "0 0 2 0 0", 1) + "\n", "pod lvm-localpv-controller-5d9c8-abcde restarted 2 times, want none"},
		{"the node pod is not Running", strings.Replace(lvmNodePodLine, "Running", "Pending", 1) + "\n" + lvmControllerLine + "\n", "pod lvm-localpv-node-7x2kq is Pending, want Running"},
		{"no controller pod", lvmNodePodLine + "\n", "no openebs-lvm-controller pod runs"},
		{"no pod at all", "", "no openebs-lvm-node pod runs"},
	} {
		t.Run(c.name, func(t *testing.T) {
			k3s := testutil.NewFakeTool(t, "k3s", c.pods, "", 0)
			run := runLVMProofCheck(t, k3s, "lvm_pods_running")
			listed := slices.ContainsFunc(k3s.Runs(t), func(args []string) bool {
				return slices.Equal(args[:min(len(args), 7)], []string{"kubectl", "-n", "kube-system", "get", "pods", "-l", "role=openebs-lvm"})
			})
			testutil.FailIf(t, !listed, "the check never listed the pods labelled role=openebs-lvm in kube-system; k3s ran %q", k3s.Runs(t))
			testutil.AssertNamesAll(t, "the check's output:\n"+run.Output()+"\n", run.Output(), strings.TrimSpace(c.pods))
			if c.fails == "" {
				testutil.FailIf(t, run.Err != nil || !strings.Contains(run.Stdout, "localpv-lvm-proof: PASS: every LocalPV-LVM pod is Running with no restart"), "the check failed on running pods (%v):\n%s", run.Err, run.Output())
				return
			}
			testutil.FailIf(t, run.Err == nil || !strings.Contains(run.Stderr, "localpv-lvm-proof: FAIL: "+c.fails), "the check where %s = %v, want it to fail saying %q:\n%s", c.name, run.Err, c.fails, run.Output())
		})
	}
}

func TestLocalPVLVMProof_PassesOnlyWhenThePodReadsBackWhatItWroteToItsVolume(t *testing.T) {
	const wrote = "written by pod fits to volume pvc-1f2e"
	for _, c := range []struct {
		name, readBack, fails string
		writeExit             int
	}{
		{"it reads back what it wrote", wrote + "\n", "", 0},
		{"it reads back something else", "left over\n", "pod fits read back 'left over', want '" + wrote + "'", 0},
		{"the write fails", wrote + "\n", "pod fits could not write to its volume", 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			k3s := testutil.NewFakeTool(t, "k3s", "", "", 0,
				testutil.ToolAnswer{Glob: `*" cat /data/proof"`, Stdout: c.readBack},
				testutil.ToolAnswer{Glob: `*" -- sh -c "*`, Exit: c.writeExit, Stderr: "sh: can't create /data/proof\n"})
			run := runLVMProofCheck(t, k3s, "write_and_read fits pvc-1f2e")
			didWrite := slices.ContainsFunc(k3s.Runs(t), func(args []string) bool {
				return slices.Equal(args[:min(len(args), 6)], []string{"kubectl", "-n", "default", "exec", "fits", "--"}) && args[len(args)-1] == wrote
			})
			testutil.FailIf(t, !didWrite, "the check never had pod fits write %q; k3s ran %q", wrote, k3s.Runs(t))
			if c.fails == "" {
				testutil.FailIf(t, run.Err != nil || !strings.Contains(run.Stdout, "localpv-lvm-proof: PASS: pod fits wrote '"+wrote+"' to /data and read it back"), "the check failed on a matching read (%v):\n%s", run.Err, run.Output())
				return
			}
			testutil.FailIf(t, run.Err == nil || !strings.Contains(run.Stderr, "localpv-lvm-proof: FAIL: "+c.fails), "the check where %s = %v, want it to fail saying %q:\n%s", c.name, run.Err, c.fails, run.Output())
		})
	}
}
