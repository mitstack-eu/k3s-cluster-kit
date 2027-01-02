package cluster

// The state watcher tells the platform each change of state a k3s API server shows it, under an account that reads no Secret and changes nothing.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitstack-eu/k3s-cluster-kit/testutil"
)

const (
	k3sTestImage       = "rancher/k3s:v1.34.1-k3s1@sha256:5e0707cfd1239b358ef73f3254bc3eadc027dd30cd5ec6ca41e29e47652a1b8c"
	watcherReportToken = "report-token-of-this-check"
	customType         = `{apiVersion: apiextensions.k8s.io/v1, kind: CustomResourceDefinition, metadata: {name: %[4]s.%[1]s},
 spec: {group: %[1]s, scope: Namespaced, names: {kind: %[3]s, plural: %[4]s},
  versions: [{name: %[2]s, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]}}
---
`
	watchedCluster = `{apiVersion: v1, kind: List, items: [
{apiVersion: v1, kind: Namespace, metadata: {name: argocd}}, {apiVersion: v1, kind: Namespace, metadata: {name: mitstack-node}},
{apiVersion: v1, kind: Namespace, metadata: {name: app, labels: &app {mitstack.dev/subscription: sub-app}}},
{apiVersion: v1, kind: ResourceQuota, metadata: {name: room, namespace: app, labels: *app}, spec: {hard: {cpu: "2"}}},
{apiVersion: networking.k8s.io/v1, kind: Ingress, metadata: {name: web, namespace: app, labels: *app},
 spec: {ingressClassName: traefik, rules: [{host: app.example.com, http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: web, port: {number: 80}}}}]}}]}},
{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: data, namespace: app}, spec: {accessModes: [ReadWriteOnce], resources: {requests: {storage: 1Gi}}}},
{apiVersion: postgresql.cnpg.io/v1, kind: Cluster, metadata: {name: shared, namespace: app, labels: *app}, status: {phase: Cluster in healthy state, instances: 2, readyInstances: 1}},
{apiVersion: postgresql.cnpg.io/v1, kind: Database, metadata: {name: shop, namespace: app}, status: {applied: true}},
{apiVersion: postgresql.cnpg.io/v1, kind: DatabaseRole, metadata: {name: shop, namespace: app}, status: {applied: false, message: the role has no password}},
{apiVersion: barmancloud.cnpg.io/v1, kind: ObjectStore, metadata: {name: backups, namespace: app}},
{apiVersion: v1, kind: Secret, metadata: {name: login, namespace: app}}, {apiVersion: v1, kind: ServiceAccount, metadata: {name: default, namespace: app}},
{apiVersion: apps/v1, kind: Deployment, metadata: {name: web, namespace: app, labels: &web {mitstack.dev/subscription: sub-app, mitstack.dev/resource: web}},
 spec: {selector: {matchLabels: *web}, template: {metadata: {labels: *web}, spec: &pod {nodeName: node-a, containers: [{name: app, image: example.com/app}]}}}},
{apiVersion: apps/v1, kind: Deployment, metadata: {name: blog, namespace: app, labels: &blog {mitstack.dev/subscription: sub-blog, mitstack.dev/resource: blog}},
 spec: {selector: {matchLabels: *blog}, template: {metadata: {labels: *blog}, spec: *pod}}},
{apiVersion: v1, kind: Pod, metadata: {name: web-1, namespace: app, labels: {mitstack.dev/subscription: sub-app, mitstack.dev/resource: web, pod-template-hash: abc},
 ownerReferences: [{apiVersion: apps/v1, kind: ReplicaSet, name: web-abc, uid: web-abc, controller: true}]}, spec: *pod},
{apiVersion: batch/v1, kind: CronJob, metadata: {name: nightly, namespace: app, labels: &nightly {mitstack.dev/subscription: sub-app, mitstack.dev/resource: nightly}},
 spec: {schedule: 0 2 * * *, jobTemplate: {metadata: {labels: *nightly}, spec: {template: {spec: {restartPolicy: Never, containers: [{name: run, image: example.com/run}]}}}}}},
{apiVersion: argoproj.io/v1alpha1, kind: Application, metadata: {name: cert-manager, namespace: argocd}, status: {sync: {status: Synced, revision: v1.19.2}, health: {status: Healthy}, operationState: {phase: Succeeded}}},
{apiVersion: v1, kind: Node, metadata: {name: node-a}, spec: {taints: [{key: role, value: database, effect: NoSchedule}]},
 status: {allocatable: {cpu: "4", memory: 8Gi}, nodeInfo: {kubeletVersion: v1.34.1+k3s1, kubeProxyVersion: "", machineID: "", systemUUID: "", bootID: "", kernelVersion: "", osImage: "", containerRuntimeVersion: "", operatingSystem: linux, architecture: amd64}, conditions: &ready [{type: Ready, status: "True"}]}},
{apiVersion: v1, kind: Node, metadata: {name: node-b}, status: {conditions: *ready}}, {apiVersion: v1, kind: Node, metadata: {name: node-c}, status: {conditions: *ready}}]}`
)

type stateMessage struct{ Subscription, Resource, State, Reason string }

type stateFact struct {
	Name  string
	Value any
	At    time.Time
}

type stateRequest struct {
	Complete      bool
	Messages      []stateMessage
	Facts         []stateFact
	KeySet        any
	JWKSProof     string
	token, digest string
	proof         map[string]any
}

func readStateRequest(t *testing.T, r *http.Request) stateRequest {
	body, err := io.ReadAll(r.Body)
	got := stateRequest{token: r.Header.Get("Authorization"), digest: "report-sha256:" + testutil.SHA256Hex(string(body))}
	testutil.FailIf(t, err != nil || json.Unmarshal(body, &got) != nil, "the watcher posted %q (%v), want a JSON object", body, err)
	got.proof = claimsOf(t, r.Header.Get("Mitstack-Report-Proof"))
	return got
}

func claimsOf(t *testing.T, token string) map[string]any {
	var claims map[string]any
	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(token+"..", ".")[1])
	testutil.FailIf(t, err != nil || json.Unmarshal(raw, &claims) != nil, "the proof's claims read %q (%v), want a JSON object", raw, err)
	return claims
}

func mustRun(t *testing.T, stdin, program string, args ...string) string {
	t.Helper()
	cmd := exec.Command(program, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	testutil.FatalIf(t, err != nil, "%s %v: %v\n%s", program, args, err, out)
	return strings.TrimSpace(string(out))
}

// watchedAPIServer is a k3s API server without controllers or a kubelet, so a status holds what the test wrote, beside the platform's stand-in and the watcher.
type watchedAPIServer struct {
	server, watcher, origin string
	// taken holds each request with states or without facts, and stated each one with facts.
	taken, stated chan stateRequest
	facts         map[string]stateFact
}

func (s *watchedAPIServer) kubectl(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	return mustRun(t, stdin, "docker", append([]string{"exec", "-i", s.server, "kubectl"}, args...)...)
}

func (s *watchedAPIServer) setStatus(t *testing.T, object string, status map[string]any) {
	t.Helper()
	s.kubectl(t, "", "patch", object, "-n", "app", "--subresource=status", "--type", "merge", "-p", testutil.MustJSON(map[string]any{"status": status}))
}

func (s *watchedAPIServer) setReady(t *testing.T, app string, pods int) {
	s.setStatus(t, "deployment/"+app, map[string]any{"observedGeneration": 1, "replicas": 1, "updatedReplicas": 1, "readyReplicas": pods, "availableReplicas": pods})
}

func condition(kind, status, reason string, since time.Time) map[string]any {
	return map[string]any{"type": kind, "status": status, "reason": reason, "lastTransitionTime": since.UTC().Format(time.RFC3339)}
}

func (s *watchedAPIServer) next(t *testing.T) stateRequest {
	select {
	case got := <-s.taken:
		slices.SortFunc(got.Messages, func(a, b stateMessage) int { return strings.Compare(a.Resource, b.Resource) })
		return got
	case <-time.After(time.Minute):
		t.Fatalf("the watcher sent nothing in a minute, printing:\n%s", mustRun(t, "", "docker", "logs", s.watcher))
		return stateRequest{}
	}
}

// factsUntil takes the facts the watcher states until their newest values hold.
func (s *watchedAPIServer) factsUntil(t *testing.T, what string, hold func() bool) {
	t.Helper()
	for late := time.After(time.Minute); !hold(); {
		select {
		case got := <-s.stated:
			for _, fact := range got.Facts {
				s.facts[fact.Name] = fact
			}
		case <-late:
			t.Fatalf("%s did not reach the platform in a minute, which holds the facts %s, and the watcher printed:\n%s", what, testutil.MustJSON(s.facts), mustRun(t, "", "docker", "logs", s.watcher))
		}
	}
}

func startWatchedAPIServer(t *testing.T) *watchedAPIServer {
	s := &watchedAPIServer{taken: make(chan stateRequest, 64), stated: make(chan stateRequest, 1024), facts: map[string]stateFact{}}
	platform, platformCA := testutil.StartQuietTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := readStateRequest(t, r)
		if len(got.Facts) > 0 {
			s.stated <- got
		}
		if got.Complete || len(got.Messages) > 0 || len(got.Facts) == 0 {
			s.taken <- got
		}
		_, _ = io.WriteString(w, `{"refused":[]}`)
	}), nil)
	s.origin = strings.Replace(platform.URL, "127.0.0.1", "example.com", 1)

	run := []string{"run", "-d", "-q", "--label", "mitstack.test=k3s-cluster-kit-state-watcher"}
	s.server = mustRun(t, "", "docker", append(slices.Clone(run), "--privileged", "-p", "127.0.0.1::6443", k3sTestImage, "server", "--disable-agent",
		"--disable-controller-manager", "--disable-scheduler", "--disable-cloud-controller", "--disable-network-policy", "--disable-helm-controller",
		"--disable-kube-proxy", "--disable=traefik,metrics-server,coredns,local-storage,servicelb,runtimes")...)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", "-v", s.server, s.watcher).Run() })
	mustRun(t, "", "timeout", "120", "bash", "-c", `grep -q -m1 'k3s is up and running' <(docker logs -f "$0" 2>&1)`, s.server)
	types := ""
	for _, own := range [][]any{{"argoproj.io", "v1alpha1", "Application", "applications"}, {"argoproj.io", "v1alpha1", "AppProject", "appprojects"},
		{"cert-manager.io", "v1", "Certificate", "certificates"}, {"external-secrets.io", "v1", "ExternalSecret", "externalsecrets"},
		{"postgresql.cnpg.io", "v1", "Cluster", "clusters"}, {"postgresql.cnpg.io", "v1", "Database", "databases"},
		{"postgresql.cnpg.io", "v1", "DatabaseRole", "databaseroles"}, {"barmancloud.cnpg.io", "v1", "ObjectStore", "objectstores"}} {
		types += fmt.Sprintf(customType, own...)
	}
	s.kubectl(t, types, "apply", "-f", "-")
	s.kubectl(t, "", "wait", "--for=condition=Established", "crd", "--all", "--timeout=60s")
	s.kubectl(t, watchedCluster, "apply", "-f", "-")
	docs := stateWatcherDocs(t, s.origin)
	for _, doc := range docs {
		if doc["kind"] != "CiliumNetworkPolicy" {
			s.kubectl(t, testutil.MustJSON(doc), "apply", "-f", "-")
		}
	}
	s.setReady(t, "web", 1)
	s.setReady(t, "blog", 1)

	dir := t.TempDir()
	mustRun(t, "", "env", "CGO_ENABLED=0", "go", "build", "-C", stateWatcherModule, "-trimpath", "-o", filepath.Join(dir, "state-watcher"), stateWatcherProgram)
	testutil.WriteIn(t, dir, "platform-ca", testutil.TestRepoFile(t, platformCA), 0o644)
	testutil.WriteIn(t, dir, "report-token", watcherReportToken, 0o644)
	testutil.WriteIn(t, dir, "account-token", s.kubectl(t, "", "create", "token", stateWatcherAccount, "-n", "mitstack-node", "--duration", "1h"), 0o644)
	testutil.WriteIn(t, dir, "server-ca", mustRun(t, "", "docker", "exec", s.server, "cat", "/var/lib/rancher/k3s/server/tls/server-ca.crt"), 0o644)
	view := podOf(t, seedStateWatcherFile, onlyKind(t, docs, "Deployment"))
	const account = "/var/run/secrets/kubernetes.io/serviceaccount"
	run = append(run, "--network", "host", "--add-host", "example.com:127.0.0.1", "--read-only", "--cap-drop", "ALL", "--tmpfs", "/tmp:mode=1777",
		"--memory", strings.TrimSuffix(testutil.Dig(view.containers[0], "resources", "limits", "memory").(string), "i"), "--user", fmt.Sprint(testutil.Dig(view.pod, "securityContext", "runAsUser")), "-e", "SSL_CERT_FILE=/platform-ca", "-v", dir+"/platform-ca:/platform-ca:ro",
		"-v", dir+"/state-watcher:/bin/state-watcher:ro", "-v", dir+"/report-token:/var/run/mitstack/token:ro", "-v", dir+"/account-token:"+account+"/token:ro",
		"-v", dir+"/server-ca:"+account+"/ca.crt:ro", "-e", "KUBERNETES_SERVICE_HOST=127.0.0.1",
		"-e", "KUBERNETES_SERVICE_PORT="+strings.TrimPrefix(mustRun(t, "", "docker", "port", s.server, "6443/tcp"), "127.0.0.1:"))
	for _, e := range view.containers[0]["env"].([]any) {
		run = append(run, "-e", fmt.Sprintf("%v=%v", testutil.Dig(e, "name"), testutil.Dig(e, "value")))
	}
	s.watcher = mustRun(t, "", "docker", append(run, "--entrypoint", view.containers[0]["command"].([]any)[0].(string), k3sTestImage)...)
	return s
}

// agrees is whether a fact holds each member that the report holds, with the same value.
func agrees(report, fact any) bool {
	switch said := report.(type) {
	case map[string]any:
		for name, value := range said {
			if !agrees(value, testutil.Dig(fact, name)) {
				return false
			}
		}
		return true
	case []any:
		stated, _ := fact.([]any)
		return slices.EqualFunc(said, stated, agrees)
	}
	return report == fact
}

func TestStateWatcher_EachFactABlockReadsReachesThePlatformWithTheReportsValue(t *testing.T) {
	s := startWatchedAPIServer(t)
	names := []string{"nodes", "ingresses", "subscription-objects", "subscription-objects/sub-app", "applied-objects", "applied-objects/cert-manager",
		"pods", "pods/app", "storage-claims", "storage-claims/app", "databases", "databases/app", "backup-windows/app"}
	s.factsUntil(t, "each fact", func() bool {
		return !slices.ContainsFunc(names, func(name string) bool { return s.facts[name].Value == nil })
	})
	for _, name := range []string{"gateways", "runners", "etcd-members", "ingress-answers"} {
		_, stated := s.facts[name]
		testutil.FailIf(t, stated, "the watcher states %s, which nothing on a k3s cluster reads", name)
	}

	var report map[string]any
	body := newReportRig(t, func(r *reportRig) {
		r.k3sPath = testutil.WriteIn(t, t.TempDir(), "k3s", "#!/bin/sh\nexec docker exec -i "+s.server+" \"$@\"\n", 0o755)
	}).send().req.Body
	testutil.FatalIf(t, json.Unmarshal(body, &report) != nil, "the report is no JSON object: %s", body)
	listed := func(path ...string) []any {
		entries, _ := testutil.Dig(report, path...).([]any)
		testutil.FatalIf(t, len(entries) == 0, "the report lists nothing under %v: %s", path, testutil.MustJSON(testutil.Dig(report, path...)))
		return entries
	}
	byKindAndName := func(entries []any) []any {
		return slices.SortedFunc(slices.Values(entries), func(a, b any) int { return strings.Compare(testutil.MustJSON(a), testutil.MustJSON(b)) })
	}
	nodes := listed("kubernetes", "nodes")
	for _, node := range nodes {
		node := node.(map[string]any)
		node["ready"] = node["ready"] == "True"
		// No reader takes these two, so the fact leaves them out.
		delete(node, "providerID")
		delete(node, "capacity")
	}
	application := listed("applications")[0]
	objects := slices.DeleteFunc(listed("subscriptionResources"), func(object any) bool {
		return testutil.Dig(object, "subscription") != "sub-app" || testutil.Dig(object, "kind") == "pod"
	})
	for name, want := range map[string]any{
		"nodes": nodes, "databases/app": listed("cloudNativePG"), "subscription-objects/sub-app": byKindAndName(objects),
		"applied-objects/cert-manager": map[string]any{"name": testutil.Dig(application, "name"), "sync": testutil.Dig(application, "syncStatus"), "revision": testutil.Dig(application, "syncRevision"),
			"health": testutil.Dig(application, "healthStatus"), "operation": map[string]any{"phase": testutil.Dig(application, "operationPhase")}},
	} {
		got := s.facts[name].Value
		if resources, ok := testutil.Dig(got, "subscriptionResources").([]any); ok {
			got = byKindAndName(resources)
		}
		testutil.FailIf(t, !agrees(want, got), "%s states %s, and the report says %s", name, testutil.MustJSON(got), testutil.MustJSON(want))
	}
	opening := s.next(t)
	testutil.FailIf(t, opening.KeySet == nil || !agrees(report["jwks"], opening.KeySet), "the watcher sent the key set %v, and the report says %v", opening.KeySet, report["jwks"])
	audience := fmt.Sprint(claimsOf(t, opening.JWKSProof)["aud"])
	testutil.FailIf(t, !strings.HasPrefix(audience, "["+s.origin+" jwks-sha256:"), "the key set's proof is for %s, want the platform and that key set alone", audience)

	t.Run("a node that joins adds its room", func(t *testing.T) {
		room := map[string]any{"cpu": "16", "memory": "32Gi"}
		joined := time.Now().Truncate(time.Second)
		s.kubectl(t, testutil.MustJSON(map[string]any{"apiVersion": "v1", "kind": "Node", "metadata": map[string]any{"name": "node-d"}, "status": map[string]any{"allocatable": room}}), "create", "-f", "-")

		s.factsUntil(t, "the new node's allocatable", func() bool {
			nodes, _ := s.facts["nodes"].Value.([]any)
			return len(nodes) == 4 && testutil.MustJSON(testutil.Dig(nodes[3], "allocatable")) == testutil.MustJSON(room)
		})
		testutil.FailIf(t, s.facts["nodes"].At.Before(joined), "the nodes were read at %s, before the node joined at %s", s.facts["nodes"].At, joined)
	})
	t.Run("a backup that ends states its time", func(t *testing.T) {
		const ended = "2027-01-01T02:00:41Z"
		s.kubectl(t, "", "patch", "objectstore/backups", "-n", "app", "--type", "merge", "-p", `{"status":{"serverRecoveryWindow":{"shared":{"lastSuccessfulBackupTime":"`+ended+`"}}}}`)

		s.factsUntil(t, "the time of the backup", func() bool {
			stores, _ := s.facts["backup-windows/app"].Value.([]any)
			return len(stores) == 1 && testutil.Dig(stores[0], "recoveryWindows", "shared", "lastSuccessfulBackupTime") == ended
		})
	})
}

func TestStateWatcher_EachLossOnTheClusterSendsItsOwnStateAlone(t *testing.T) {
	s := startWatchedAPIServer(t)
	cluster, web, nightly := stateMessage{testutil.FixtureSubID, "example.cluster", "ok", ""}, stateMessage{"sub-app", "web", "ok", ""}, stateMessage{"sub-app", "nightly", "ok", ""}
	application := []string{"patch", "application/cert-manager", "-n", "argocd", "--type", "merge", "-p"}
	setHealth := func(health string) {
		s.kubectl(t, "", append(application, `{"status":{"health":{"status":"`+health+`"}}}`)...)
	}
	// A node counts as lost only if its readiness changed over a minute after it joined.
	setNode := func(ready string, after time.Duration) {
		s.setStatus(t, "node/node-c", map[string]any{"conditions": []any{condition("Ready", ready, "", time.Now().Add(after))}})
	}

	opening := s.next(t)
	want := []stateMessage{{"sub-blog", "blog", "ok", ""}, cluster, nightly, web}
	testutil.FailIf(t, !opening.Complete || !slices.Equal(opening.Messages, want), "the watcher opened with %+v, want the complete list %+v", opening, want)

	for _, c := range []struct {
		name          string
		of            stateMessage
		state, reason string
		lose, regain  func()
	}{
		{"a deployment loses its last ready pod", web, "down", "No pod of web is ready", func() { s.setReady(t, "web", 0) }, func() { s.setReady(t, "web", 1) }},
		{"an Application is degraded", cluster, "degraded", "The Argo CD application cert-manager is Degraded", func() { setHealth("Degraded") }, func() { setHealth("Healthy") }},
		{"a node is lost", cluster, "degraded", "1 of 3 nodes is not ready: node-c", func() { setNode("Unknown", 5*time.Minute) }, func() { setNode("True", 6*time.Minute) }},
		{"a scheduled job fails", nightly, "degraded", "The last run of nightly failed (BackoffLimitExceeded)", func() {
			s.kubectl(t, "", "create", "job", "failed", "--from=cronjob/nightly", "-n", "app")
			target, failed := condition("FailureTarget", "True", "", time.Now()), condition("Failed", "True", "BackoffLimitExceeded", time.Now())
			s.setStatus(t, "job/failed", map[string]any{"startTime": failed["lastTransitionTime"], "conditions": []any{target, failed}})
		}, func() { s.kubectl(t, "", "delete", "job/failed", "-n", "app") }},
		{"a pod restarts", web, "down", "No pod of web is ready: the app container exited with code 3", func() {
			s.setStatus(t, "pod/web-1", map[string]any{"phase": "Running", "containerStatuses": []any{map[string]any{"name": "app", "image": "example.com/app", "imageID": "",
				"ready": false, "restartCount": 0, "state": map[string]any{"terminated": map[string]any{"exitCode": 3}}}}})
			s.setReady(t, "web", 0)
		}, func() { s.setReady(t, "web", 1) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.lose()
			lost := s.next(t)
			c.regain()
			back := s.next(t)

			loss := stateMessage{c.of.Subscription, c.of.Resource, c.state, c.reason}
			testutil.FailIf(t, len(lost.Messages) != 1 || lost.Messages[0] != loss, "the loss sent %+v, want %+v alone", lost.Messages, loss)
			testutil.FailIf(t, len(back.Messages) != 1 || back.Messages[0] != c.of, "the return sent %+v, want %+v alone", back.Messages, c.of)
			testutil.FailIf(t, lost.token != "Bearer "+watcherReportToken, "the loss came without the report token")
			testutil.AssertPaths(t, "the loss's proof", lost.proof, map[string]any{"sub": "system:serviceaccount:mitstack-node:" + stateWatcherAccount, "aud": []any{s.origin, lost.digest}})
		})
	}

	for name, request := range map[string][]string{
		"reading a Secret":                  {"get", "secrets", "-n", "app"},
		"reading a ConfigMap":               {"get", "configmaps", "-n", "mitstack-node"},
		"restarting an app":                 {"rollout", "restart", "deployment/web", "-n", "app"},
		"minting another account's token":   {"create", "token", "default", "-n", "app"},
		"minting a token of the API server": {"create", "token", stateWatcherAccount, "-n", "mitstack-node", "--audience", "https://kubernetes.default.svc"},
		"minting a token of any request":    {"create", "token", stateWatcherAccount, "-n", "mitstack-node", "--audience", s.origin},
		"minting a request's token for an hour": {"create", "token", stateWatcherAccount, "-n", "mitstack-node", "--duration", "1h",
			"--audience", s.origin, "--audience", "report-sha256:" + testutil.SHA256Hex("")},
	} {
		out, err := exec.Command("docker", append([]string{"exec", s.server, "kubectl", "--as", "system:serviceaccount:mitstack-node:" + stateWatcherAccount}, request...)...).CombinedOutput()
		testutil.FailIf(t, err == nil || !strings.Contains(string(out), "forbidden"), "%s is not forbidden to the watcher's account (%v):\n%s", name, err, out)
	}
}
