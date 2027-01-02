package cluster

// The state watcher's seed file runs one pod whose account reads no Secret and changes nothing, whose egress is DNS, the API server and the platform, and which knows each of the cluster's own Applications.

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mitstack-eu/k3s-cluster-kit/testutil"
)

const (
	stateWatcherAccount = "mitstack-state-watcher"
	stateWatcherModule  = "scripts/nodeagent/statewatcher"
	stateWatcherProgram = "github.com/mitstack-eu/talos-cluster-kit/cmd/state-watcher"
)

func stateWatcherDocs(t *testing.T, origin string) []map[string]any {
	t.Helper()
	files, err := RenderStateWatcher(StateWatcherInputs{PlatformOrigin: origin, SubscriptionID: testutil.FixtureSubID, Resource: "example.cluster"})
	testutil.FatalIf(t, err != nil, "RenderStateWatcher: %v", err)
	if origin == PlatformOrigin {
		assertGolden(t, seedStateWatcherFile, files[seedStateWatcherFile], filepath.Join("testdata", "golden", "state-watcher.yaml"))
	}
	return testutil.YamlDocs(t, seedStateWatcherFile, files[seedStateWatcherFile])
}

func onlyKind(t *testing.T, docs []map[string]any, kind string) map[string]any {
	at := slices.IndexFunc(docs, func(doc map[string]any) bool { return doc["kind"] == kind })
	testutil.FatalIf(t, at < 0, "no object is of kind %s", kind)
	return docs[at]
}

func TestGolden_TheStateWatchersPodRunsItsModulesProgramFromTheImageAndBreaksNoAdmissionPolicy(t *testing.T) {
	watcher, agent := onlyKind(t, stateWatcherDocs(t, PlatformOrigin), "Deployment"), onlyKind(t, nodeAgentDocs(t), "Deployment")
	testutil.FailIf(t, syncWave(t, "the watcher", watcher) != syncWave(t, "the node agent", agent), "a watcher that cannot start holds the node agent back, or starts before the admission policies")
	pod := podOf(t, seedStateWatcherFile, watcher)
	testutil.AssertNamesAll(t, "the node agent's Dockerfile", testutil.TestRepoFile(t, "scripts/nodeagent/Dockerfile"), "COPY "+stateWatcherModule+"/go.mod ",
		"-o /state-watcher "+stateWatcherProgram, "COPY --from=state-watcher /state-watcher /opt/mitstack/"+pod.containers[0]["command"].([]any)[0].(string))
	for _, policy := range admissionValidatingPolicies {
		testutil.FailIf(t, !admissionChecks[policy](pod), "the watcher's pod breaks %s, so the cluster refuses it", policy)
	}
}

func TestStateWatcher_ItsAccountMayListAndWatchWhatItJudgesAndMintItsOwnTokenAndNothingElse(t *testing.T) {
	everywhere := []string{"[batch] [cronjobs jobs] [] [list watch]", "[apps] [deployments statefulsets daemonsets] [] [list watch]",
		"[] [pods nodes namespaces services serviceaccounts persistentvolumeclaims resourcequotas limitranges] [] [list watch]",
		"[networking.k8s.io] [ingresses networkpolicies] [] [list watch]", "[rbac.authorization.k8s.io] [roles rolebindings] [] [list watch]",
		"[argoproj.io] [applications appprojects] [] [list watch]", "[external-secrets.io] [externalsecrets] [] [list watch]",
		"[postgresql.cnpg.io] [clusters databases databaseroles] [] [list watch]", "[barmancloud.cnpg.io] [objectstores] [] [list watch]"}
	for namespace, own := range map[string][]string{
		"mitstack-node": {"[] [serviceaccounts/token] [" + stateWatcherAccount + "] [create]"},
		"argocd":        nil, "kube-system": nil, "app-shop": nil,
	} {
		var got []string
		for _, rule := range grantedRules(t, stateWatcherDocs(t, PlatformOrigin), stateWatcherAccount, namespace) {
			got = append(got, fmt.Sprintf("%v %v %v %v", rule.APIGroups, rule.Resources, rule.ResourceNames, rule.Verbs))
		}
		want := slices.Sorted(slices.Values(append(own, everywhere...)))
		testutil.FailIf(t, !slices.Equal(slices.Sorted(slices.Values(got)), want), "in namespace %s the watcher may %q, want exactly %q", namespace, got, want)
	}
}

func TestStateWatcher_ItsNetworkPolicyNamesThePlatformsHostAndPortAndTheAgentsWidePolicyLeavesItsPodOut(t *testing.T) {
	docs := stateWatcherDocs(t, "https://api.platform.example:8443")
	egress := testutil.Dig(onlyKind(t, docs, "CiliumNetworkPolicy"), "spec", "egress").([]any)
	want := map[string]any{"toFQDNs": []any{map[string]any{"matchName": "api.platform.example"}}, "toPorts": []any{map[string]any{"ports": []any{map[string]any{"port": "8443", "protocol": "TCP"}}}}}
	testutil.AssertValues(t, "the watcher's last egress rule", egress[len(egress)-1].(map[string]any), want)
	watcher := podOf(t, seedStateWatcherFile, onlyKind(t, docs, "Deployment")).labels["app.kubernetes.io/name"].(string)
	for _, name := range []string{watcher, "mitstack-node-agent"} {
		pod := endpoint("mitstack-node", nil, map[string]string{"app.kubernetes.io/name": name})
		own := pod.selectedBy(t, testutil.Dig(onlyKind(t, docs, "CiliumNetworkPolicy"), "spec", "endpointSelector"))
		wide := pod.selectedBy(t, testutil.Dig(onlyKind(t, nodeAgentDocs(t), "CiliumNetworkPolicy"), "spec", "endpointSelector"))
		testutil.FailIf(t, own != (name == watcher) || wide == own, "%s is under the watcher's policy: %t, and under the agent's: %t", name, own, wide)
	}
}

func TestStateWatcher_KnowsEachArgoCDApplicationOfTheClustersOwn(t *testing.T) {
	seed, err := RenderDedicatedSeed(PinnedVersions, testutil.FixtureIngressIPv4, testutil.FixtureRepoURL)
	testutil.FatalIf(t, err != nil || HostsPlatformSeed(seed, testutil.FixtureIngressIPv4) != nil, "rendering the largest seed: %v", err)
	own, docs := map[string]bool{}, slices.Concat(slices.Collect(maps.Values(testutil.BootDocs(t, testutil.ParseUserData(t, renderOK(t, hostsPlatformRenderInputs())))))...)
	for file, content := range seed {
		if strings.HasSuffix(file, ".yaml") {
			docs = append(docs, testutil.YamlDocs(t, file, content)...)
		}
	}
	for _, doc := range docs {
		if doc["kind"] == "Application" {
			own[fmt.Sprint(testutil.Dig(doc, "metadata", "namespace"), "/", testutil.Dig(doc, "metadata", "name"))] = true
		}
	}
	want := strings.ReplaceAll(strings.Join(slices.Sorted(maps.Keys(own)), ","), "argocd/", "")
	testutil.AssertNamesAll(t, "the state watcher", testutil.MustJSON(stateWatcherDocs(t, PlatformOrigin)), `{"name":"CLUSTER_APPLICATIONS","value":"`+want+`"}`)
}

func TestRenderStateWatcher_RefusesAValueOutOfShapeByItsFieldAndNeverRepeatsIt(t *testing.T) {
	for _, c := range []struct{ field, origin, subscription, resource string }{
		{"PlatformOrigin", "http://sentinel.example", "sub", "cluster"},
		{"PlatformOrigin", "https://sentinel.example/v1", "sub", "cluster"},
		{"PlatformOrigin", "https://203.0.113.10", "sub", "cluster"},
		{"SubscriptionID", PlatformOrigin, "sub\nsentinel", "cluster"},
		{"Resource", PlatformOrigin, "sub", `cluster" sentinel`},
	} {
		_, err := RenderStateWatcher(StateWatcherInputs{PlatformOrigin: c.origin, SubscriptionID: c.subscription, Resource: c.resource})
		testutil.FailIf(t, err == nil || !strings.Contains(err.Error(), c.field) || strings.Contains(err.Error(), "sentinel"), "RenderStateWatcher(%+v) = %v, want %s refused by name alone", c, err, c.field)
	}
}
