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
	applicationType    = `{apiVersion: apiextensions.k8s.io/v1, kind: CustomResourceDefinition, metadata: {name: applications.argoproj.io},
 spec: {group: argoproj.io, scope: Namespaced, names: {kind: Application, plural: applications, singular: application},
  versions: [{name: v1alpha1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]}}`
	watchedCluster = `{apiVersion: v1, kind: List, items: [
{apiVersion: v1, kind: Namespace, metadata: {name: argocd}}, {apiVersion: v1, kind: Namespace, metadata: {name: mitstack-node}}, {apiVersion: v1, kind: Namespace, metadata: {name: app}},
{apiVersion: v1, kind: Secret, metadata: {name: login, namespace: app}}, {apiVersion: v1, kind: ServiceAccount, metadata: {name: default, namespace: app}},
{apiVersion: apps/v1, kind: Deployment, metadata: {name: web, namespace: app, labels: &web {mitstack.dev/subscription: sub-app, mitstack.dev/resource: web}},
 spec: {selector: {matchLabels: *web}, template: {metadata: {labels: *web}, spec: &pod {nodeName: node-a, containers: [{name: app, image: example.com/app}]}}}},
{apiVersion: apps/v1, kind: Deployment, metadata: {name: blog, namespace: app, labels: &blog {mitstack.dev/subscription: sub-blog, mitstack.dev/resource: blog}},
 spec: {selector: {matchLabels: *blog}, template: {metadata: {labels: *blog}, spec: *pod}}},
{apiVersion: v1, kind: Pod, metadata: {name: web-1, namespace: app, labels: {mitstack.dev/subscription: sub-app, mitstack.dev/resource: web, pod-template-hash: abc},
 ownerReferences: [{apiVersion: apps/v1, kind: ReplicaSet, name: web-abc, uid: web-abc, controller: true}]}, spec: *pod},
{apiVersion: batch/v1, kind: CronJob, metadata: {name: nightly, namespace: app, labels: &nightly {mitstack.dev/subscription: sub-app, mitstack.dev/resource: nightly}},
 spec: {schedule: 0 2 * * *, jobTemplate: {metadata: {labels: *nightly}, spec: {template: {spec: {restartPolicy: Never, containers: [{name: run, image: example.com/run}]}}}}}},
{apiVersion: argoproj.io/v1alpha1, kind: Application, metadata: {name: cert-manager, namespace: argocd}, status: {sync: {status: Synced}, health: {status: Healthy}}},
{apiVersion: v1, kind: Node, metadata: {name: node-a}, status: &ready {conditions: [{type: Ready, status: "True"}]}},
{apiVersion: v1, kind: Node, metadata: {name: node-b}, status: *ready}, {apiVersion: v1, kind: Node, metadata: {name: node-c}, status: *ready}]}`
)

type stateMessage struct{ Subscription, Resource, State, Reason string }

type stateRequest struct {
	Complete      bool
	Messages      []stateMessage
	token, digest string
	proof         map[string]any
}

func readStateRequest(t *testing.T, r *http.Request) stateRequest {
	body, err := io.ReadAll(r.Body)
	got := stateRequest{token: r.Header.Get("Authorization"), digest: "report-sha256:" + testutil.SHA256Hex(string(body))}
	testutil.FailIf(t, err != nil || json.Unmarshal(body, &got) != nil, "the watcher posted %q (%v), want a JSON object", body, err)
	claims, err := base64.RawURLEncoding.DecodeString(strings.Split(r.Header.Get("Mitstack-Report-Proof")+"..", ".")[1])
	testutil.FailIf(t, err != nil || json.Unmarshal(claims, &got.proof) != nil, "the proof's claims read %q (%v), want a JSON object", claims, err)
	return got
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
	taken                   chan stateRequest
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

func startWatchedAPIServer(t *testing.T) *watchedAPIServer {
	s := &watchedAPIServer{taken: make(chan stateRequest, 64)}
	platform, platformCA := testutil.StartQuietTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.taken <- readStateRequest(t, r)
		_, _ = io.WriteString(w, `{"refused":[]}`)
	}), nil)
	s.origin = strings.Replace(platform.URL, "127.0.0.1", "example.com", 1)

	run := []string{"run", "-d", "-q", "--label", "mitstack.test=k3s-cluster-kit-state-watcher"}
	s.server = mustRun(t, "", "docker", append(slices.Clone(run), "--privileged", "-p", "127.0.0.1::6443", k3sTestImage, "server", "--disable-agent",
		"--disable-controller-manager", "--disable-scheduler", "--disable-cloud-controller", "--disable-network-policy", "--disable-helm-controller",
		"--disable-kube-proxy", "--disable=traefik,metrics-server,coredns,local-storage,servicelb,runtimes")...)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", "-v", s.server, s.watcher).Run() })
	mustRun(t, "", "timeout", "120", "bash", "-c", `grep -q -m1 'k3s is up and running' <(docker logs -f "$0" 2>&1)`, s.server)
	s.kubectl(t, applicationType, "apply", "-f", "-")
	s.kubectl(t, "", "wait", "--for=condition=Established", "crd/applications.argoproj.io", "--timeout=60s")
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
	run = append(run, "--network", "host", "--add-host", "example.com:127.0.0.1", "--read-only", "--cap-drop", "ALL", "--tmpfs", "/tmp:mode=1777", "--memory", "256m",
		"--user", fmt.Sprint(testutil.Dig(view.pod, "securityContext", "runAsUser")), "-e", "SSL_CERT_FILE=/platform-ca", "-v", dir+"/platform-ca:/platform-ca:ro",
		"-v", dir+"/state-watcher:/bin/state-watcher:ro", "-v", dir+"/report-token:/var/run/mitstack/token:ro", "-v", dir+"/account-token:"+account+"/token:ro",
		"-v", dir+"/server-ca:"+account+"/ca.crt:ro", "-e", "KUBERNETES_SERVICE_HOST=127.0.0.1",
		"-e", "KUBERNETES_SERVICE_PORT="+strings.TrimPrefix(mustRun(t, "", "docker", "port", s.server, "6443/tcp"), "127.0.0.1:"))
	for _, e := range view.containers[0]["env"].([]any) {
		run = append(run, "-e", fmt.Sprintf("%v=%v", testutil.Dig(e, "name"), testutil.Dig(e, "value")))
	}
	s.watcher = mustRun(t, "", "docker", append(run, "--entrypoint", view.containers[0]["command"].([]any)[0].(string), k3sTestImage)...)
	return s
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
