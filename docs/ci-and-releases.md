# CI and releases of the kit

This page is for anyone whose change to the kit is on its way to a release. It says
what CI proves, what to do when a check fails and how a block receives the change.
[Developing the kit](development.md) covers the work before the push.

`.github/workflows/ci.yml` runs on each pull request, on each push to `main` and by
hand. One check, `security`, decides whether a pull request may merge.

```mermaid
flowchart LR
    pr{{"Your change"}}
    jobs("Test and scan jobs")
    proofs("Three proofs, each on<br/>a real k3s node")
    security("security,<br/>the required check")
    release("release")
    tag{{"Version tag"}}
    block("Your block's go.mod")
    pr -- starts --> jobs
    pr -- starts --> proofs
    jobs -- report to --> security
    proofs -- report to --> security
    security -- "on main,<br/>lets run" --> release
    release -- creates --> tag
    block -- requires --> tag
```

## The jobs

| Job | What it proves |
|---|---|
| `go` | The module builds and passes vet, lint, the tests with the race detector, and govulncheck. Five scans pass: gitleaks, osv-scanner, Trivy's settings scan, Semgrep and zizmor |
| `polling-check` | A pull request adds no fixed sleep, ticker or polling interval. It names the file and line of each |
| `kyverno-test` | Each admission rule accepts and refuses the example pods it should |
| `localpv-lvm` | A volume on a dedicated server's storage can be claimed, written and read |
| `openbao-boot` | A cluster that hosts mitstack sets up OpenBao, its secret store, from the boot document alone |
| `node-agent-reads` | The node agent can read the cluster, collect the host's evidence and sign a report |
| `security` | Every job above succeeded |
| `release` | Only on a push to `main`: tags the version |

The `go` job calls block-kit's shared workflow at a full commit, since a tag can be
moved. Its lint rules bind every repository that calls it, so fix a finding here
rather than switch the rule off.

A job that skips its check step counts as succeeded, as `polling-check` does on a
push. A reviewer must also judge the waits it cannot see, which
`checkpolls -help` lists, such as a timer that is reset in a loop. `ci/go.mod` names
the check's version. The kit's own `go.mod` cannot, because its block-kit version
also picks the tools image that the recorded boot documents name.

Kyverno is the program that enforces the admission rules. With its command line
tool v1.19.1 you can run its job from `cluster/`:

```bash
kyverno test admission/tests
```

## Accept a scan finding

A finding passes only as an entry in `security/exceptions.yaml` with these fields:

| Field | What it holds |
|---|---|
| `rule` | The scan's rule |
| `object` | The file it flags |
| `reason` | Why the finding stands. Where no public source says why the component needs it, also describe the test run that showed it |
| `proof` | An https link to a public source for the reason, such as the Kubernetes documentation or the upstream code |
| `expires` | The date after which the entry stops passing |

## The three proofs

Each proof is a script in `cluster/scripts/ci/` that runs as root on a fresh GitHub
machine, because it installs k3s. It starts the pinned k3s, copied out of its image
by digest and checked. A passed check prints a line with `PASS:`. A failed check
stops the job with a line that has `FAIL:`, and the state and logs of the cluster
after it.

| Script | What it proves | What it leaves out |
|---|---|---|
| `localpv-lvm-proof.sh` | On a volume group `vg0` of 4G, a claim gets a volume of exactly its size, and a claim larger than the free space stays `Pending` and takes none. `openebs-lvm` is the only default storage class | A real disk: the volume group is on a file |
| `openbao-boot-proof.sh` | OpenBao starts from the boot manifests, answers over TLS only, is unsealed, and serves a renewed certificate within ten minutes. The root token and the recovery key appear only as PGP messages for the owner. An app reads its own values and is refused another app's | The real GitHub, which a fake plays. The image comes from your commit, and the certificate renews after two minutes |
| `node-agent-proof.sh` | The agent lists nodes and pods, collects the host's evidence, signs a report with a token from the cluster, and renews the repository's token | The security scans, and the registration, which a file plays |

## Release a version

1. Put the next version in `.github/version` in the same pull request as the change.
   It has the form `MAJOR.MINOR.PATCH`.
2. Merge it. When every job passes on `main`, `release` tags the commit
   `v<version>`. If that tag exists already, nothing is released.
3. Require the new tag in your block's `go.mod`. A block takes a change in no other
   way.

A new node agent image needs
[two releases](development.md#the-node-agent).

## Keep Ubuntu 24.04

Leave `ubuntu-24.04` in the workflow, since it is the release the Hetzner Cloud
servers run. The `openbao-boot` proof is known to fail on `ubuntu-26.04`: OpenBao
never serves the renewed certificate. The container that tells OpenBao to load it
logs `can't kill pid: Permission denied` there. Why the proof fails is not
established. The proof has also failed once on `ubuntu-24.04`, at another check, and
that reason is unknown too.
