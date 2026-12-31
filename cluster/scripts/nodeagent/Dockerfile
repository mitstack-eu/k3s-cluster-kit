# syntax=docker/dockerfile:1.7
#
# Builds ghcr.io/mitstack-eu/mitstack-node-agent, which runs the node report,
# the state watcher, the repository-token refresh and the patch check in the
# cluster, and on mitstack's own cluster OpenBao's init and the GitHub App key's
# writer. It carries the scan's tools from their publishers' images by digest,
# kube-bench's config and kubescape's NSA framework from block-kit's tools image
# by digest, and the build fails if one differs from the scan script's pin. The
# state watcher is another repository's program, built here at the version the
# statewatcher module requires.
# Usage: docker build -f scripts/nodeagent/Dockerfile ., from the cluster directory

FROM docker.io/library/golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS state-watcher
WORKDIR /src
COPY scripts/nodeagent/statewatcher/go.mod scripts/nodeagent/statewatcher/go.sum ./
RUN CGO_ENABLED=0 GOTOOLCHAIN=local go build -trimpath -ldflags="-s -w" -o /state-watcher github.com/mitstack-eu/talos-cluster-kit/cmd/state-watcher

FROM alpine:3.24.2@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6
RUN apk add --no-cache bash curl gpg openssl python3 util-linux-misc
ADD --checksum=sha256:ebbd080e7c2e275093b55915722043257eb24004363e20acb3c4d71919f88336 \
    https://dl.k8s.io/release/v1.36.3/bin/linux/amd64/kubectl /usr/local/bin/kubectl
RUN chmod 0755 /usr/local/bin/kubectl
COPY --from=public.ecr.aws/aquasecurity/kube-bench:v0.16.0@sha256:d2e6f685f16cf71228630305d7d69b1fe0c6cbf42a3275cdfc8a55f5f925bbee /usr/local/bin/kube-bench /opt/mitstack/scan-tools/kube-bench
COPY --from=quay.io/kubescape/kubescape-cli:v4.0.15@sha256:79a551219c7f77e8bcfe50031e5cb5a1281a82c21a0b30054aa74c5ea25243cb /usr/bin/kubescape /opt/mitstack/scan-tools/kubescape
COPY --from=ghcr.io/mitstack-eu/block-kit-tools:v0.45.1@sha256:b8a6a4ed8fe0e2b5ec8e9b7f5caea3d04c22f68acce9c63d6b10d5c337381ad8 /kube-bench/cfg/ /opt/mitstack/scan-tools/kube-bench-cfg/
COPY --from=ghcr.io/mitstack-eu/block-kit-tools:v0.45.1@sha256:b8a6a4ed8fe0e2b5ec8e9b7f5caea3d04c22f68acce9c63d6b10d5c337381ad8 /kubescape/ /opt/mitstack/scan-tools/nsa-framework/
COPY --from=state-watcher /state-watcher /opt/mitstack/state-watcher
COPY --chmod=0755 scripts/nodeagent/host.sh /opt/mitstack/mitstack-host
COPY --chmod=0755 scripts/nodeagent/report.sh /opt/mitstack/mitstack-report
COPY --chmod=0755 scripts/nodeagent/repo-token.sh /opt/mitstack/mitstack-repo-token
COPY --chmod=0755 scripts/nodeagent/openbao.py /opt/mitstack/mitstack-openbao
COPY --chmod=0644 scripts/nodeagent/collect.sh scripts/mitstack-patch-check.sh scripts/mitstack-scan.py scripts/refusal-reason.sh /opt/mitstack/
COPY --chmod=0644 scripts/nodeagent/in-cluster.kubeconfig /opt/mitstack/in-cluster.kubeconfig
RUN MITSTACK_SCAN_TOOLS=/opt/mitstack/scan-tools python3 -I /opt/mitstack/mitstack-scan.py check
ENV PATH=/opt/mitstack:$PATH
# A numeric id, which the kubelet can check against runAsNonRoot; the host container asks for root in its own securityContext.
USER 10001
