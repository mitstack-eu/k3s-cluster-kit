package cluster

import (
	"flag"
	"os"
	"path"
	"path/filepath"
	"testing"

	"github.com/mitstack-eu/k3s-cluster-kit/testutil"
)

// goldenUserDataInputs' hosts-platform recording is also what scripts/ci/openbao-boot-proof.sh boots.
var goldenUserDataInputs = map[string]func() UserDataInputs{
	"fixture":        fixtureRenderInputs,
	"longest":        longestRenderInputs,
	"hosts-platform": hostsPlatformRenderInputs,
}

func goldenUserDataPath(name string) string {
	return filepath.Join("testdata", "golden", "userdata-"+name+".yaml")
}

func goldenSeedDir() string { return filepath.Join("testdata", "golden", "seed") }

var recordGolden = flag.Bool("record", false, "write the rendered bytes over the recordings in testdata/golden/ instead of comparing them")

func assertGolden(t *testing.T, what, got, file string) {
	t.Helper()
	if *recordGolden {
		err := os.WriteFile(file, []byte(got), 0o600)
		testutil.FatalIf(t, err != nil, "recording %s: %v", file, err)
		return
	}
	testutil.AssertSameBytes(t, what, got, testutil.TestRepoFile(t, file))
}

// renderGoldenSeed leaves out the cluster-bases copies, which their git tree at the release pins instead.
func renderGoldenSeed(t *testing.T) map[string]string {
	t.Helper()
	return testutil.WithoutClusterBases(renderGoldenSeedWithClusterBases(t))
}

func renderGoldenSeedWithClusterBases(t *testing.T) map[string]string {
	t.Helper()
	seed, err := RenderSeed(PinnedVersions, testutil.FixtureIngressIPv4, testutil.FixtureRepoURL)
	testutil.FatalIf(t, err != nil, "RenderSeed: %v", err)
	return seed
}

func TestGolden_UserDataIsByteIdenticalToTheRecordedBytes(t *testing.T) {
	for name, inputs := range goldenUserDataInputs {
		t.Run(name, func(t *testing.T) {
			got := renderOK(t, inputs())
			assertGolden(t, "the user data", got, goldenUserDataPath(name))
		})
	}
}

func TestGolden_SeedIsByteIdenticalToTheRecordedBytes(t *testing.T) {
	seed := renderGoldenSeed(t)
	recorded, err := os.ReadDir(goldenSeedDir())
	testutil.FatalIf(t, err != nil, "listing the recorded seed: %v", err)
	testutil.FailIf(t, !*recordGolden && len(recorded) != len(seed), "the seed has %d files, the recording has %d", len(seed), len(recorded))
	for file, got := range seed {
		t.Run(file, func(t *testing.T) {
			assertGolden(t, file, got, filepath.Join(goldenSeedDir(), path.Base(file)))
		})
	}
}
