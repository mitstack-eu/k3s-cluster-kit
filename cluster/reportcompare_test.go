package cluster

// The in-cluster report carries every field path the host report of release 3.0.0 carried, over the same fakes.

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/mitstack-eu/k3s-cluster-kit/testutil"
)

// fieldPaths lists every path into a JSON value, with [] for any list element.
func fieldPaths(prefix string, v any, into map[string]bool) {
	into[prefix] = true
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			fieldPaths(prefix+"."+k, child, into)
		}
	case []any:
		for _, child := range x {
			fieldPaths(prefix+"[]", child, into)
		}
	}
}

func TestReportScript_CarriesEveryFieldPathOfTheHostReport(t *testing.T) {
	var report any
	testutil.FatalIf(t, json.Unmarshal(newReportRig(t).send().req.Body, &report) != nil, "the report's body is not JSON")
	carried := map[string]bool{}
	fieldPaths("", report, carried)

	recorded := strings.Fields(testutil.TestRepoFile(t, "testdata/want/host-report-paths.txt"))
	missing := slices.DeleteFunc(recorded, func(path string) bool { return carried[path] })
	testutil.FailIf(t, len(missing) > 0, "the in-cluster report lacks %d field paths the host report carried: %v", len(missing), missing)
}
