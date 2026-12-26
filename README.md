# k3s-cluster-kit

k3s-cluster-kit is the Go library from which mitstack's k3s cluster blocks build
their nodes at Hetzner. It writes the files a server boots with and the files its
cluster runs from. k3s is a light form of Kubernetes, the system that runs apps in
containers.

This page is for the author of a block. mitstack is a platform that builds and
runs apps, and a block is a managed service on it, such as a cluster or a
database. Each block has an operator, a web service that mitstack calls to create,
upgrade, check and delete the block's resources. After you sign in to mitstack,
[its guide for block authors](https://api.mitstack.dev/docs/how-to/author-and-publish-a-block)
shows how to write and publish a block.

## Where the kit sits

The kit belongs to the compute block family. It builds on
[block-kit](https://github.com/mitstack-eu/block-kit), the library for every Go
block. [talos-cluster-kit](https://github.com/mitstack-eu/talos-cluster-kit) is
its counterpart for clusters of Talos Linux, an operating system that runs only
Kubernetes.

The kit makes no call itself. Your operator hands the kit's files to Hetzner and
GitHub, and the scripts in them make the node's calls.

```mermaid
flowchart LR
    mitstack[mitstack]
    operator{{"Operator of a<br/>k3s cluster block,<br/>built with the kit"}}
    hetzner(Hetzner)
    repo("Cluster repository<br/>on GitHub")
    node("k3s node,<br/>running the kit's scripts")
    mitstack -- "asks to create, check<br/>or delete" --> operator
    operator -- "orders a server and<br/>gives its boot files to" --> hetzner
    operator -- "commits the first<br/>files to" --> repo
    hetzner -- "starts, with<br/>the boot files" --> node
    node -- "fetches its<br/>components from" --> repo
    node -- "registers with, and<br/>sends reports to" --> mitstack
    operator -- "reads the node's<br/>reports from" --> mitstack
```

## At a glance

| You call | You get |
|---|---|
| `cluster.RenderUserData` | The cloud-init document a new server boots with: k3s's settings, the first components, the node's scripts and its update settings |
| `cluster.RenderSeed` | The files of a new cluster repository, by path. Argo CD, the program in the cluster that applies a Git repository, installs what they name |
| `cluster.RenderDedicatedSeed` | The same with LocalPV-LVM, which cuts volumes from the disks of a dedicated server |
| `cluster.HostsPlatformSeed` | The seed changed for a cluster that hosts mitstack itself |
| `cluster.PinnedVersions` | The reviewed version of k3s and of each component |
| `cluster.CheckUserDataSize` | An error for a document of 32 KiB or more, which Hetzner refuses |
| Package `testutil` | The fixtures, fakes and checks your block's tests share with the kit's own |

The render functions return the same bytes for the same inputs, and an error for
an input of the wrong form.

## Use it

1. Require a released version in your `go.mod`:

   ```bash
   go get github.com/mitstack-eu/k3s-cluster-kit@v0.5.0
   ```

2. Render the boot document with your subscription's values. You mint
   `EnrolmentToken`, the one-time secret with which a new cluster registers at
   mitstack:

   ```go
   userData, err := cluster.RenderUserData(cluster.UserDataInputs{
   	SubscriptionID: "sub_0123456789ab",
   	IssuerURL:      "https://example-oidc.s3.eu-central-1.amazonaws.com/sub_0123456789ab",
   	ClusterRepoURL: "https://github.com/acme/shop-cluster",
   	EnrolmentToken: enrolmentToken,
   	Versions:       cluster.PinnedVersions,
   })
   ```

3. Call `CheckUserDataSize` before you send it to Hetzner. `RenderUserData` does
   not, because a dedicated server gets its document another way.
4. Commit the files of `RenderSeed` to the new cluster repository.

## How it works

The boot document runs one chain of commands. When one fails, none of the later
ones run.

```mermaid
%%{init: {"themeVariables": {"fontSize": "14px"}}}%%
sequenceDiagram
    participant N as Node
    participant H as Hetzner metadata
    participant M as mitstack
    participant R as Image registries
    participant G as Cluster repository
    N->>N: switch SSH off, block pods from the metadata service
    N->>H: read the server's id and private address
    N->>M: register with the one-time token
    M-->>N: tokens for the repository, reports and sync results
    Note over N,M: 6 tries if mitstack is busy or silent, one if it refuses
    N->>R: copy k3s and its installer, check each digest
    N->>N: start k3s with Cilium and Argo CD
    N->>G: fetch and apply the seed
    N->>M: send each sync's result, and a report every 5 minutes
```

A cluster that hosts mitstack itself starts k3s without registering first, and
tries to register every five minutes until mitstack answers. Set
`UserDataInputs.HostsPlatform` for one. It then also boots OpenBao, cert-manager,
trust-manager, External Secrets, Sealed Secrets and Traefik from its own disk, so
it comes up while mitstack is down.

## What's inside

```text
.
├── cluster/                    everything a block renders
│   ├── render.go, scripts.go   the boot document
│   ├── clusterseed.go          the cluster repository's first files
│   ├── localpvlvm.go,          storage and Postgres, copied into
│   │   cloudnativepg.go        clusterbases/ from a cluster-bases release
│   ├── bootcomponents.go,      what a cluster that hosts mitstack
│   │   bootsecrets.go          starts with, and its first keys
│   ├── units.go                the guard before the metadata service
│   ├── unattendedupgrades.go   nightly operating system updates
│   ├── admission/              the rules for pods, and their tests
│   └── scripts/                the node's scripts and the node agent
├── testutil/                   what your block's tests may import
├── ci/                         the version of the check for polling loops
└── security/exceptions.yaml    accepted scan findings, with their proof
```

## Go deeper

| Your question | Page |
|---|---|
| Which script does what, and how do I change and test it? | [Developing the kit](docs/development.md) |
| What does CI prove, and how is a release made? | [CI and releases](docs/ci-and-releases.md) |

The kit is under the [Business Source License 1.1](LICENSE), with mitstack as
Licensor. Production use is granted only for what the mitstack platform manages.
Each version moves to the Apache License 2.0 four years after it is published.
