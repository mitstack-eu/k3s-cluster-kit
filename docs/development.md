# Developing the cluster module

This page is for anyone changing k3s-cluster-kit: where the node's scripts
live, how each test suite runs them, and what CI proves on a real k3s node
before a release is tagged. Every path below is relative to the `cluster/`
package directory, where the tests and the proofs run.

Back to [the README](../README.md).

## Where the node scripts live

Every script the user data writes is a file in `scripts/`, and `scripts.go`
loads each one with `go:embed`. You can read and lint a script as the shell
it is. The node runs what the file holds, without its full-line comments and
blank lines, which `stripCommentAndBlankLines` in `render.go` drops to keep
the user data small. Hetzner refuses user data of 32 KiB or more, and
`CheckUserDataSize` is that check. `RenderUserData` leaves it to the block,
which runs it where a document goes to Hetzner, since a dedicated server's
document reaches the server another way.

The user data also writes block-kit's copy helper, the `tools.CopyScript`
the module imports, as `/usr/local/sbin/mitstack-copy-tool`. The installer
runs it to copy k3s from `registry.rancher.com/rancher/k3s-upgrade` and
`install.sh` from block-kit's tools image. A new node has no container
runtime yet, so the helper reads each file by digest over the registry's
HTTP API.

`golden_test.go` renders the user data and the seed for fixed inputs, and
compares them byte for byte with the recordings in `testdata/golden/`. The
seed is the set of files a block writes into a new cluster repository. An
edit to a file either one carries, such as the enrol script or
`node-agent.yaml`, fails that test until you record the new bytes on purpose.
To record them, run `go test ./cluster/ -run TestGolden_ -args -record`, then
read the diff in `testdata/golden/` before you commit it. The user data holds
gzip bytes, and Go's gzip output can change between Go releases, so a change
of the `toolchain` line in `go.mod` needs a new recording as well.

| File in `scripts/` | What it does on the node | Test file |
|---|---|---|
| `mitstack-hcloud-node.sh` | Names the k3s node by its Hetzner server id and binds k3s to the private IP, before k3s is installed | `nodescript_test.go` |
| `mitstack-enrol.sh` | Enrols the cluster with the platform and writes Argo CD's repository and notifications Secrets, the report token's Secret and the `mitstack-node` namespace from the answer | `enrolscript_test.go` |
| `refusal-reason.sh` | Holds the `refusal_reason` function the enrol and repository-token scripts share, which prints the platform's refusal reason as one line of plain text | `refusalreason_test.go` |
| `mitstack-install-k3s.sh` | Copies k3s and its `install.sh` out of images by digest, checks each against its pin, and installs k3s. It is a Go template the pins fill in | `installerscript_test.go` |
| `mitstack-patch-check.sh` | Writes how far the OS and k3s are behind their patches to `patch-check.json`. The node agent's image carries it and runs it about hourly | `patchcheck_test.go` |
| `cilium-values.yaml` | Holds the Cilium chart's values, which the node's `HelmChart` and the seeded Cilium Application both carry | `render_test.go` |
| `mitstack-scan.py` | Runs kube-bench and kubescape once a day and keeps a summary of each. The node agent's image carries it and starts it on the host, where it runs the host's copy of the image's scan tools once each matches its pin | `scanscript_test.go`, `reportscans_test.go` |

The node agent's own files sit in `scripts/nodeagent/`. The node agent is
the image `ghcr.io/mitstack-eu/mitstack-node-agent`, which runs the node
report, the state watcher, the repository-token refresh and the patch check
inside the cluster. Its `Dockerfile` builds the watcher, the command
`state-watcher`, from the module in `scripts/nodeagent/statewatcher/`. It
copies `host.sh`, `report.sh`, `repo-token.sh` and `openbao.py` into
`/opt/mitstack/` as the commands `mitstack-host`,
`mitstack-report`, `mitstack-repo-token` and `mitstack-openbao`. Beside them
it copies `collect.sh`, `mitstack-patch-check.sh`, `mitstack-scan.py` and
`refusal-reason.sh`. The image also carries `bash`, `curl`, `gpg`, `openssl`,
`python3` and kubectl v1.36.3, and `bash` runs the report's proof script.
The scan's kube-bench and kubescape sit in `/opt/mitstack/scan-tools/`,
copied by digest from `public.ecr.aws/aquasecurity/kube-bench` and
`quay.io/kubescape/kubescape-cli`. Beside them sit kube-bench's config in
`kube-bench-cfg/` and kubescape's NSA framework in `nsa-framework/`, copied
from block-kit's tools image by digest. The build runs
`python3 -I mitstack-scan.py check`, which fails naming any of them whose
sha256 differs from the scan's pin. The tests run each script from a
directory laid out the same way, with a fake file for each tool copied from
another image.

| File in `scripts/nodeagent/` | What it does | Test file |
|---|---|---|
| `host.sh` | Runs as `mitstack-host` in the privileged container and runs `collect.sh` in the host's namespaces through `nsenter`, leaving `host.tar` | `reportscript_test.go` |
| `collect.sh` | Collects the host evidence and the admin-configuration reads, dry-runs the admission fixtures, and starts the patch check, a dedicated server's probe and the scan. Before the scan starts, it copies the image's scan tools onto the host once for each scan script, and never while a scan runs | `reportscript_test.go`, `reportscans_test.go` |
| `report.sh` | Runs as `mitstack-report`, adds its service account's reads and the Argo CD probes to the evidence in `host.tar`, and posts the report signed with what the proof script in `REPORT_PROOF_SCRIPT` prints for the exact body. When that script fails, prints nothing or prints more than one token, it posts the report unsigned and exits non-zero | `reportscript_test.go`, `reportproof_test.go`, `reportcompare_test.go` |
| `repo-token.sh` | Runs as `mitstack-repo-token` and patches the password of each repository Secret | `repotokenscript_test.go` |
| `openbao.py` | Runs as `mitstack-openbao` on mitstack's own cluster, where its `init` initialises OpenBao, its `write-app-key` keeps the GitHub App's key in OpenBao, and its `write-app-secrets` writes each app's sealed values to its namespace's path | `openbaoscript_test.go` |
| `node-agent.yaml` | The objects the seed writes as `cluster/node-agent.yaml` in the cluster repository | `nodeagent_test.go` |
| `state-watcher.yaml` | The objects `RenderStateWatcher` returns as `cluster/state-watcher.yaml` | `statewatcher_test.go` |
| `statewatcher/` | A Go module that holds no code. Its `go.mod` requires talos-cluster-kit's state watcher at one version and names it as a `tool`, and its `go.sum` pins what that program is built from. The kit's own `go.mod` cannot require it, since it would then move to that program's block-kit release and change the tools image a node downloads | `statewatcher_apiserver_test.go` |
| `digest` | The digest of the signed image the seed pins | `nodeagent_test.go` |

hcloud-k3s-cluster's CI builds and signs the node agent's image from the
release that block requires, because the admission policy
`mitstack-verify-node-agent-signature` trusts that workflow's signature. A new
image therefore takes two releases: one carrying the new sources, which the
block's `main` signs, and one moving `scripts/nodeagent/digest` to the digest
it signed. A block writes `cluster/state-watcher.yaml` only once that digest
names an image that holds `state-watcher`, since the pod cannot start from an
older one. The program itself is part of the image, so a change of what the
watcher sends, such as its facts, also reaches a cluster through those two
releases.

### How placeholders are filled

Three files hold placeholders in `__NAME__` form, which the Go code fills
before the file reaches a node. YAML reserves `@` and cannot read a value
that starts with it, so an `@NAME@` placeholder would leave
`node-agent.yaml` unreadable to Trivy, and Semgrep's shell parser refuses a
line that starts with it. Both read `__NAME__` as an ordinary word, so the
security scans read each file as the repository holds it:

| File | Placeholder | What fills it, and with what |
|---|---|---|
| `mitstack-enrol.sh` | `__REFUSAL_REASON__` | `scripts.go`, with the shared `refusal_reason` function |
| `nodeagent/node-agent.yaml` | `__NODE_AGENT_IMAGE__` | `clusterseed.go`, with the image at the digest `scripts/nodeagent/digest` pins |
| `nodeagent/node-agent.yaml` | `__REPORT_PROOF_SCRIPT__` | `clusterseed.go`, with block-kit's `reportproof.TokenRequestScript` as a quoted string, which the report container runs with `bash -c` |
| `nodeagent/state-watcher.yaml` | `__NODE_AGENT_IMAGE__` | `statewatcher.go`, with the same image |
| `nodeagent/state-watcher.yaml` | `__PLATFORM_ORIGIN__`, `__PLATFORM_HOST__`, `__PLATFORM_PORT__`, `__SUBSCRIPTION_ID__`, `__RESOURCE__` | `statewatcher.go`, with the values of `StateWatcherInputs` |
| `nodeagent/state-watcher.yaml` | `__CLUSTER_APPLICATIONS__` | `statewatcher.go`, with the names of the seed's own Argo CD Applications |

`refusal-reason.sh` starts with a shebang only so that it lints on its own,
and the splice leaves that line out. The image's repository-token script
sources the file whole instead.

To lint the shell files, run this from the `cluster/` directory:

```bash
shellcheck scripts/*.sh scripts/nodeagent/*.sh scripts/ci/*.sh
```

## How the script suites run

The script suites run the real scripts against local fakes. The fakes a
block's tests also need, the fake platform endpoint in `FakeEnrolment` and
the fake command in `NewFakeTool`, sit in `testutil/scripts.go`; the rest sit
in `harness_test.go`.

| Test file | What it runs | Against what |
|---|---|---|
| `nodescript_test.go` | The rendered node script, with `sh` | A fake metadata service |
| `enrolscript_test.go` | The rendered enrol script | A local HTTPS server that plays the endpoint a new cluster enrols at. Three cases wait out the script's retries, about 30 seconds each, and they run in parallel |
| `reportscript_test.go` | The image's `mitstack-host` and `mitstack-report` | A local HTTPS server playing the report endpoint. A fake `nsenter` runs the collection in the test's own namespaces, and a fake `journalctl`, a fake `k3s` that also answers as `kubectl`, and fake `ss`, `systemctl` and `nft` answer it |
| `reportproof_test.go` | The image's `mitstack-report`, signing with a stub proof script, and once with block-kit's token request script | The report suite's fakes, with the fake `k3s` minting the token `kubectl create token` asks for |
| `reportcompare_test.go` | The same scripts over the same fakes | Checks that the report carries every field path in `testdata/want/host-report-paths.txt`, which the host report of release 3.0.0 carried over those fakes |
| `repotokenscript_test.go` | The image's `mitstack-repo-token` | A local HTTPS server playing the refresh endpoint, with `kubectl` answered by the fake `k3s` |
| `nodeagent_test.go` | The seeded node agent's objects, and the probe Job's command | The rights the platform's ADR 0087 grants the node agent, and a fake `curl`, so one case waits out the pod's 10 seconds |
| `statewatcher_apiserver_test.go` | The state watcher, built from its module and run as its Deployment says | A k3s API server in a container, without controllers or nodes, whose object statuses the test writes, and a local HTTPS server playing the platform. The report scripts read the same API server, and each fact is held against what they say. It needs Docker |
| `clusterseed_test.go` | The seeded `Application`s | The boot `HelmChart`s they must match |
| `installerscript_test.go` | The rendered installer, beside the rendered copy helper | Block-kit's fake registry from `toolstest`, serving a fake k3s-upgrade image and a fake tools image. Stub `uname`, `install` and `sleep` commands, and a `docker` that fails, so the helper reads over the registry's HTTP API |
| `patchcheck_test.go` | The rendered patch check | A fake `k3s`, `apt-get` and `uname`, a scratch `/boot`, and a local HTTPS server that plays the k3s channels and GitHub's release listing, with the clock set by `MITSTACK_NOW` |
| `openbaoscript_test.go` | The image's `mitstack-openbao` | The real python3, gpg and openssl, against a fake OpenBao and a fake GitHub |
| `localpvlvmproof_test.go` | The pod and write checks of `scripts/ci/localpv-lvm-proof.sh`, loaded with `source` so that none of its steps run | A fake `k3s` that prints the pod list or the line the pod read back, or fails the write |

All the script suites need `curl` on `PATH`. The enrol, repository-token,
report, patch check and installer suites need `python3` too, and the
installer suite needs `bash` and `tar` for the copy helper.

Run the whole suite, or one area of it, from the repository root:

```bash
go test -race ./...
go test -run 'TestEnrolScript' ./...
go test -run 'TestReportScript' ./...
go test -run 'TestGolden' ./...
```

## What CI runs

`.github/workflows/ci.yml` runs on every pull request, every push to `main`
and a manual run. Every job runs on `ubuntu-24.04`, one of GitHub's
[standard hosted runners for public repositories](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).
GitHub's
[Actions billing page](https://docs.github.com/en/billing/concepts/product-billing/github-actions)
lists the use of standard hosted runners in a public repository as free.

Keep `ubuntu-24.04` when you edit the workflow, because Ubuntu 24.04 is the
release the k3s block, hcloud-k3s-cluster, creates its Cloud servers from.

On 23 Nov 2026, `ubuntu-latest` resolved to `ubuntu-26.04`, and the
`openbao-boot` proof failed in each of the four CI jobs that finished it there:
[job 137624429610](https://github.com/mitstack-eu/k3s-cluster-kit/actions/runs/45154661692/job/137624429610),
[job 137633098145](https://github.com/mitstack-eu/k3s-cluster-kit/actions/runs/45154661692/job/137633098145),
[job 137645841786](https://github.com/mitstack-eu/k3s-cluster-kit/actions/runs/45160920545/job/137645841786)
and
[job 137654379990](https://github.com/mitstack-eu/k3s-cluster-kit/actions/runs/45163461260/job/137654379990).
In each, the proof read the certificate OpenBao served once and then sixty more
times, ten seconds apart. It never saw a new serial, though it sets that
certificate to renew two minutes after each issue.

The last two of those jobs ran the proof with added diagnostics for the
`tls-reload` container. That container runs beside OpenBao, as
`cluster/clusterbases/openbao/helmchart.yaml` sets out, and signals it to load
a renewed certificate. In both jobs, a probe run inside the container with
`kill -0`, which tests a signal without sending one, printed
`signal to bao pid <n>: allowed`. The container's own log, read by the next
diagnostic, held `sh: can't kill pid <n>: Permission denied`. What makes the
proof fail on `ubuntu-26.04` is not established. On the same day
the proof also failed once on `ubuntu-24.04`, at a different check, for a
reason not yet established.

| Job | What it proves |
|---|---|
| `go` | Builds, vets, lints and tests the module with the race detector, runs govulncheck, and runs the five security scans, all through block-kit's shared Go workflow. The paragraphs after this table say how |
| `security` | Fails unless every other job but `release` succeeded. It is the one check `main` requires, so a pull request merges only when all of them pass. `release` runs only after a merge, so a pull request never has its result. A job that runs but skips its check step, as `polling-check` does on a push, still counts as succeeded |
| `polling-check` | On a pull request, `checkpolls`, the check block-kit ships for added sleeps and polling intervals, judges every line the change adds against its base commit and fails a `time.Sleep`, a ticker or a shell `sleep`, naming each file and line. It runs as a tool of the `ci` module, a Go module of its own under `ci/`. Its `ci/go.mod` alone names the check's block-kit release. The repository's own `go.mod` cannot, because the block-kit release it names also picks the tools image the recorded user data downloads, so moving it would change those recordings. A human reviewer judges the waits `checkpolls -help` says the check cannot see, such as a timer reset inside a loop or a `time.After` in a select |
| `kyverno-test` | Each admission policy gives its accepted and refused fixtures the expected result |
| `localpv-lvm` | OpenEBS LocalPV-LVM is the storage driver of a cluster on a dedicated server, a rented physical machine rather than a cloud VM. It cuts each volume from a volume group, the pool of disk space Linux's LVM builds from the node's disks. On a real k3s node, it binds a claim, the claim's pod writes to the volume and reads it back, and the driver's pods run with no restart. "How CI proves the storage on k3s" gives the steps |
| `openbao-boot` | The recorded user data of a cluster that hosts the platform initialises OpenBao and writes the GitHub App's key into it |
| `node-agent-reads` | The node agent's report container reads the cluster through its service account, the host container archives the host's evidence under its read-only root filesystem, and the report's proof script gets a token the API server signed |
| `release` | On a push to `main`, once `security`, `kyverno-test`, `localpv-lvm`, `openbao-boot` and `node-agent-reads` pass, tags the commit with the version `.github/version` names. Naming the proof jobs beside `security` adds no condition, since `security` already waits on each of them |

The `go` job calls `ci-go.yml`, the shared workflow in mitstack-eu/block-kit,
at the full commit SHA of release v0.93.0, since a SHA cannot be moved the way
a tag can. That workflow lints under block-kit's lint settings, which bind
every repository that calls it, so a lint finding is fixed here rather than
switched off. Its scans are gitleaks, osv-scanner, Trivy's settings scan,
Semgrep and zizmor.

A scan finding passes only as an entry in `security/exceptions.yaml`. Each
entry names five things:

- `rule`, the scan's rule;
- `object`, the file the rule flags;
- `reason`, why the finding stands;
- `proof`, an https link to a public source for that reason, such as the
  kernel's manual, the Kubernetes documentation or the upstream code that uses
  the setting or permission the scan flags. Where no source says why the
  component needs it, the reason also describes the test run that showed it;
- `expires`, the date after which the entry stops passing.

### How the admission policies are tested

The `kyverno-test` job checks out the repository with `actions/checkout`
pinned by commit. It then downloads `kyverno-cli_v1.19.1_linux_x86_64.tar.gz`
from Kyverno's v1.19.1 release and checks its sha256 before it extracts
anything. The signature policy's test reads the public package
`ghcr.io/mitstack-eu/mitstack-node-agent` with no login. The job runs:

```bash
kyverno test admission/tests
```

### How CI proves the storage on k3s

The seed tests prove the bytes a dedicated server's repository receives, and
only a running node shows what those bytes do. The `localpv-lvm` job
therefore runs `scripts/ci/localpv-lvm-proof.sh` as root on the hosted
runner, a virtual machine GitHub starts fresh for each job. The script does
this, in order:

1. It creates a 4G loop device and makes volume group `vg0` on it.
2. It copies k3s `v1.36.3+k3s1`, the version the module pins, out of
   `registry.rancher.com/rancher/k3s-upgrade` by digest, checks its sha256,
   and starts it with `local-storage` and `traefik`
   disabled, as the rendered k3s config does.
3. It applies `clusterbases/localpv-lvm/` into `kube-system` and waits for
   the controller and node plugin to roll out.
4. It checks that `openebs-lvm` is the only default storage class.
5. It claims 1Gi with no class named, waits for the claim to bind, and checks
   with `lvs --units b` that its logical volume is 1073741824 bytes. The
   claim's pod, busybox pinned by digest, writes a line naming the volume to
   `/data` and reads it back.
6. It claims 8Gi, more than `vg0` has free, and checks that the claim stays
   `Pending` for 120 seconds while `vg0` still holds only the first volume.
7. It lists the LocalPV-LVM pods and checks that the node pod and the
   controller pod are each `Running` with no container restarted.

When another script loads it with `.` or `source` instead of running it, the
script stops after defining its checks and runs none of the steps above.
`localpvlvmproof_test.go` loads it that way and runs the pod and the write
checks against a fake `k3s`.

Each check that fails stops the job with a line starting
`localpv-lvm-proof: FAIL:`, followed by the cluster's pods, claims, events,
LocalPV-LVM logs and `lvs` output. A run that passes prints `lvs` after each
claim and a `localpv-lvm-proof: PASS:` line for each.

### How CI proves OpenBao's boot on k3s

The `openbao-boot` job runs `scripts/ci/openbao-boot-proof.sh` as root on the
hosted runner. It boots the manifests recorded in
`testdata/golden/userdata-hosts-platform.yaml`, which `golden_test.go` holds
to what `RenderUserData` writes, with the test-only keys in `testdata/boot/`.
The script does this, in order:

1. It builds the node agent's image from the commit and puts it where k3s
   imports images at start, since the pinned digest is a release behind
   until the block's `main` signs the new image.
2. It runs a fake GitHub on the host, which mints an installation token for
   any signed JWT and serves the contents API.
3. It writes `01-openbao-seal-key.yaml`, `01-sealed-secrets-key.yaml`,
   `02-boot-components.yaml`, `02-openbao-tls.yaml` and `04-openbao-boot.yaml`
   into k3s's auto-deploy directory. It changes only the image, points the Job
   at the fake GitHub, and shortens OpenBao's serving certificate to an hour,
   renewed two minutes after each issue. It starts k3s `v1.36.3+k3s1`, copied
   out of the k3s-upgrade image by digest, after checking its sha256.
4. It waits for the Job `openbao-init` to complete.
5. It reads the authority from the ConfigMap `openbao-ca` and checks that a
   request to `https://openbao.openbao.svc:8200/v1/sys/health` verifies it and
   gets OpenBao's answer, while a plain `http://` request to port 8200 gets
   none.
6. It checks that `bao status` reads `Initialized true` and `Sealed false`.
7. It checks that `openbao-init.asc` holds two PGP messages, which decrypt
   with `testdata/boot/owner-secret.asc`, and that neither the file nor the
   Job's log holds the root token in plain text.
8. With the decrypted root token, it checks that `bao kv get -mount=kv
   -field=private-key argocd/github-app` has the sha256 of
   `testdata/boot/github-app.pem`.
9. It fetches the certificate the controller publishes and checks it is the
   one in `testdata/boot/`. It seals a newly generated `.pem` against it with
   kubeseal 0.40.0, copied out of `docker.io/bitnami/sealed-secrets-kubeseal`
   by digest, applies it, and checks that the writer moves the key in
   OpenBao to the new file's sha256.
10. It seals a value for each of the slice namespaces `app-a` and `app-b`, and
    checks that each namespace's service account reads its own and is refused
    the other's.
11. It checks that an ExternalSecret in `app-a`, whose store verifies the
    authority, reads Ready and writes the value sealed for `app-a`.
12. It waits up to ten minutes for OpenBao to serve a certificate with a new
    serial number, and checks that OpenBao is still unsealed.

A failed check prints a line starting `openbao-boot-proof: FAIL:`, followed by
the pods, Jobs, certificates and ExternalSecrets, the logs of the Job, the
writers, the Sealed Secrets controller, OpenBao, cert-manager, trust-manager
and External Secrets, and the fake GitHub's log. A run that passes prints an
`openbao-boot-proof: PASS:` line for each of checks 5 to 12.

### How CI proves the node agent's reads on k3s

The `node-agent-reads` job runs `scripts/ci/node-agent-proof.sh` as root. It
boots k3s with the recorded seed's `node-agent.yaml`, in
`testdata/golden/seed/`, and an image built from the commit. It checks that
the report container's `kubectl get --request-timeout=10s` reads return the
node and the pods in `argocd` through its service account.

It then runs `mitstack-host` once in the host container, which runs as root
with a read-only root filesystem. `mitstack-host` gathers the host's evidence
into an archive, `host.tar`. The host container also runs it on its own every
five minutes, so this run writes to `/run/mitstack-host/proof` instead, apart
from those runs. `/run/mitstack-host` is the `host-evidence` volume, which
both containers mount, so the report container sees the same file.

The CI runner is not enrolled with the platform, so this run reads a stand-in
`enrolment.json` from a temporary directory through `MITSTACK_ENROLMENT_DIR`
and keeps its state there through `MITSTACK_STATE_DIR`. On a node,
`mitstack-host` may start a `mitstack-scan` service through `systemd-run`.
`MITSTACK_SYSTEMD_RUN=true` puts the do-nothing `true` command in its place,
so no scan starts on the runner. The step passes when the report container's
`tar -tf /run/mitstack-host/proof/host.tar` lists at least one file.

Last, it runs the report container's proof script on a sample body, the way
`report.sh` does. The proof passes when the token's audiences are
`https://api.mitstack.dev` and the body's `report-sha256:` digest, and a
TokenReview for `https://api.mitstack.dev` reads it as authenticated, which
shows the API server signed it.
