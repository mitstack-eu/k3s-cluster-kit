# Developing the kit

This page is for anyone who changes what a k3s node boots with or runs. It says
where each script lives, how a change is recorded and how to test it.
[The README](../README.md) says what the kit renders, and
[CI and releases](ci-and-releases.md) covers what happens after your push.

Each script is a plain file in `cluster/scripts/`. Go code puts it into one of
three things, and each takes its own way to the node.

```mermaid
flowchart TD
    scripts{{"cluster/scripts/"}}
    node(k3s node)
    image("Node agent image")
    doc("Boot document")
    seed("Seed of the<br/>cluster repository")
    scripts -- "nodeagent/ is<br/>built into" --> image
    scripts -- "the node scripts<br/>are packed into" --> doc
    scripts -- "node-agent.yaml and<br/>cilium-values.yaml go into" --> seed
    node -- boots with --> doc
    node -- applies --> seed
    seed -- names by digest --> image
```

`scripts.go` loads the files and `render.go` packs them. Full-line comments and
blank lines are left out of the boot document, which must stay under Hetzner's 32
KiB.

## Make a change

1. Edit the script, and lint it from `cluster/`:

   ```bash
   shellcheck scripts/*.sh scripts/nodeagent/*.sh scripts/ci/*.sh
   ```

2. Record the new bytes on purpose, from the repository's root. The tests compare
   the boot document and the seed byte for byte with `cluster/testdata/golden/`:

   ```bash
   go test ./cluster/ -run TestGolden_ -args -record
   ```

3. Read the difference in `cluster/testdata/golden/` before you commit it. A
   change of the `toolchain` line in `go.mod` can need a recording too, since the
   packed bytes depend on the Go release.
4. Run the tests:

   ```bash
   go vet ./...
   go test -race ./...
   ```

5. Raise the version in `.github/version` when the change alters what a node
   boots.

The script tests need `curl`, `python3`, `bash` and `tar`, and the OpenBao tests
also `gpg` and `openssl`. Three cases of `enrolscript_test.go` wait out real
retries of about 30 seconds, and one of `nodeagent_test.go` waits 10 seconds. To run
one area, name it, such as `go test -run 'TestReportScript' ./...`.

## The scripts of the boot document

| File in `scripts/` | What it does on the node | Test file |
|---|---|---|
| `mitstack-hcloud-node.sh` | Names the node by its Hetzner server id and binds k3s to its private address | `nodescript_test.go` |
| `mitstack-enrol.sh` | Registers the cluster with mitstack, and writes the Secrets for Argo CD's repository, its notifications and the report | `enrolscript_test.go` |
| `mitstack-install-k3s.sh` | Copies k3s and its `install.sh` out of images by digest, checks each and installs k3s. It is a Go template that the pins fill in | `installerscript_test.go` |
| `refusal-reason.sh` | Prints mitstack's reason for a refusal as one plain line. The enrol and token scripts share it | `refusalreason_test.go` |
| `cilium-values.yaml` | The settings of Cilium, the cluster's network, for its first start and for the seed | `render_test.go` |

The boot document also carries block-kit's copy helper as
`/usr/local/sbin/mitstack-copy-tool`. A new node has nothing yet that runs
containers, so the helper reads files out of an image over the registry's HTTP
API.

## The node agent

The node agent is the image `ghcr.io/mitstack-eu/mitstack-node-agent`. It runs in
the cluster, reports on it to mitstack and keeps Argo CD's repository tokens
fresh.

| File | What it does | Test file |
|---|---|---|
| `nodeagent/host.sh` | `mitstack-host`: runs `collect.sh` on the host itself, from a privileged container, every five minutes | `reportscript_test.go` |
| `nodeagent/collect.sh` | Collects evidence from the host, tries the refused example pods against the admission rules, and starts the patch check and the scan | `reportscript_test.go`, `reportscans_test.go` |
| `nodeagent/report.sh` | `mitstack-report`: adds what its own account may read, signs the report and sends it. If signing fails, it sends the report unsigned and exits with an error | `reportscript_test.go`, `reportproof_test.go`, `reportcompare_test.go` |
| `nodeagent/repo-token.sh` | `mitstack-repo-token`: writes a fresh token into each repository Secret, every 15 minutes | `repotokenscript_test.go` |
| `nodeagent/openbao.py` | `mitstack-openbao`, only on a cluster that hosts mitstack: sets OpenBao, the secret store, up, and writes the GitHub App's key and each app's values into it | `openbaoscript_test.go` |
| `mitstack-patch-check.sh` | Writes to `patch-check.json` how far the system and k3s are behind, about every hour | `patchcheck_test.go` |
| `mitstack-scan.py` | Runs the security scans kube-bench and kubescape on the host once a day and keeps a summary of each | `scanscript_test.go`, `reportscans_test.go` |
| `nodeagent/node-agent.yaml`, `nodeagent/digest` | The agent's objects in the seed, and the digest of the image they run | `nodeagent_test.go` |

The image carries the two scan tools and their rules, each copied by digest. The
build fails and names any whose sha256 is not the one the scan expects. The scan's
tools are copied to the host once per version of the scan script, and never while
a scan runs.

**A new agent image takes two releases of the kit.** The block named in the
admission policy `mitstack-verify-node-agent-signature` builds and signs the image,
and clusters accept no other signature:

1. Release the kit with the new sources. That block takes the release, and its CI
   on `main` signs the image.
2. Put the signed digest in `scripts/nodeagent/digest`, and release the kit again.

## Placeholders

Two files hold words that Go fills in. They have the form `__NAME__`, because the
security scans cannot read a file with `@NAME@` in it.

| Placeholder | In | Filled with |
|---|---|---|
| `__REFUSAL_REASON__` | `mitstack-enrol.sh` | The function in `refusal-reason.sh` |
| `__NODE_AGENT_IMAGE__` | `node-agent.yaml` | The image at the pinned digest |
| `__REPORT_PROOF_SCRIPT__` | `node-agent.yaml` | block-kit's script that signs a report |

## Fakes for tests

The tests run the real scripts against fakes on your machine: an HTTPS server that
plays mitstack, and small programs that answer as `k3s`, `kubectl` or `apt-get`.
A fake that a block's tests need too belongs in the package `testutil`, so that it
exists once:

| File | What it holds |
|---|---|
| `testutil/fixtures.go` | Fixed example values |
| `testutil/userdata.go` | A reader for a rendered boot document |
| `testutil/scripts.go` | `FakeEnrolment`, which plays the address where a cluster registers, and `NewFakeTool`, which makes a fake program |
| `testutil/checks.go` | Shared checks |

Every other fake is in `cluster/harness_test.go` or beside its test.
