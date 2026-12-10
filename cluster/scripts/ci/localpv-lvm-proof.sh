#!/usr/bin/env bash
# Runs k3s over a loop-backed volume group vg0, applies the LocalPV-LVM
# component a dedicated server's seed writes, and proves that a 1Gi claim binds
# a 1Gi logical volume its pod writes and reads back, that the driver's node and
# controller pods run with no restart, and that a claim larger than vg0's free
# space stays Pending with no logical volume made for it.
# Usage: sudo scripts/ci/localpv-lvm-proof.sh, from the cluster directory, on a
#   disposable VM, since it installs k3s and creates a volume group.
# It exists because only a running kernel, LVM and kubelet show what the
# seeded storage does, while the seed tests prove only its bytes.
set -euo pipefail

component=clusterbases/localpv-lvm
k3s_version=v1.36.3+k3s1
k3s_sha256=2f98a9f8fe5782479ee2d54e70a1b10a7f6fd4cae8d38ed3098452dc6eed76b5
k3s_image=registry.rancher.com/rancher/k3s-upgrade:v1.36.3-k3s1@sha256:2444dd12ac03486408b99d059ed04383b78f4b536f1cba8d55a7e753aac4f962
claim_image=docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
vg_image=/var/tmp/mitstack-vg0.img
vg_size=4G
fits=1Gi
fits_bytes=1073741824
too_big=8Gi
pending_seconds=120

kubectl() { k3s kubectl "$@"; }

fail() {
  printf 'localpv-lvm-proof: FAIL: %s\n' "$*" >&2
  exit 1
}

diagnose() {
  set +e
  echo "::group::diagnostics"
  kubectl get nodes,storageclass,csidriver,csistoragecapacity -A -o wide
  kubectl get pods,pvc -A -o wide
  kubectl get lvmvolumes,lvmnodes -A -o yaml
  kubectl describe pvc -n default
  kubectl describe pod -n default
  kubectl -n kube-system logs daemonset/lvm-localpv-node --all-containers --tail=200
  kubectl -n kube-system logs deployment/lvm-localpv-controller --all-containers --tail=200
  vgs
  lvs -a
  tail -n 100 /var/log/mitstack-k3s.log
  echo "::endgroup::"
}

lvm_pods_running() {
  local pods component name phase restarts r seen=""
  pods=$(kubectl -n kube-system get pods -l role=openebs-lvm \
    -o jsonpath='{range .items[*]}{.metadata.labels.openebs\.io/component-name}{" "}{.metadata.name}{" "}{.status.phase}{" "}{.status.containerStatuses[*].restartCount}{"\n"}{end}') ||
    fail "could not list the LocalPV-LVM pods"
  printf '%s\n' "$pods"
  while read -r component name phase restarts; do
    [ -n "$name" ] || continue
    [ "$phase" = Running ] || fail "pod ${name} is ${phase}, want Running"
    for r in $restarts; do
      [ "$r" -eq 0 ] || fail "pod ${name} restarted ${r} times, want none"
    done
    seen="$seen $component "
  done <<<"$pods"
  for component in openebs-lvm-node openebs-lvm-controller; do
    case "$seen" in *" $component "*) ;; *) fail "no ${component} pod runs" ;; esac
  done
  echo "localpv-lvm-proof: PASS: every LocalPV-LVM pod is Running with no restart"
}

# The line names the volume, so a read can only match what this pod wrote to it.
write_and_read() {
  local pod=$1 volume=$2 want got
  want="written by pod ${pod} to volume ${volume}"
  kubectl -n default exec "$pod" -- sh -c "printf '%s\n' \"\$1\" >/data/proof && sync" sh "$want" ||
    fail "pod ${pod} could not write to its volume"
  got=$(kubectl -n default exec "$pod" -- cat /data/proof) || fail "pod ${pod} could not read its volume back"
  [ "$got" = "$want" ] || fail "pod ${pod} read back '${got}', want '${want}'"
  echo "localpv-lvm-proof: PASS: pod ${pod} wrote '${want}' to /data and read it back"
}

# Sourced, the script only defines its checks, so a test can run each alone.
(return 0 2>/dev/null) && return 0

[ "$(id -u)" -eq 0 ] || fail "run as root, since it installs k3s and creates a volume group"
[ -d "$component" ] || fail "$component does not exist, so a dedicated server's seed carries no LocalPV-LVM component to apply"
on_exit() {
  local status=$?
  [ "$status" -eq 0 ] || diagnose
}
trap on_exit EXIT

echo "::group::volume group vg0 on a ${vg_size} loop device"
command -v lvs >/dev/null || { apt-get update -qq && apt-get install -y -qq lvm2; }
modprobe dm_mod
truncate -s "$vg_size" "$vg_image"
loop=$(losetup --find --show "$vg_image")
pvcreate -q "$loop"
vgcreate -q vg0 "$loop"
vgs vg0
echo "::endgroup::"

echo "::group::k3s ${k3s_version}, without its local-path provisioner"
container=$(docker create "$k3s_image")
docker cp "$container:/opt/k3s" /usr/local/bin/k3s
docker rm "$container" > /dev/null
echo "${k3s_sha256}  /usr/local/bin/k3s" | sha256sum -c -
chmod 755 /usr/local/bin/k3s
k3s server --disable local-storage --disable traefik --write-kubeconfig-mode 600 \
  >/var/log/mitstack-k3s.log 2>&1 &
# The API answers before the kubelet registers its node, and kubectl wait
# refuses a selector that matches nothing.
for _ in $(seq 1 90); do
  [ -n "$(kubectl get nodes -o name 2>/dev/null)" ] && break
  sleep 2
done
kubectl wait --for=condition=Ready node --all --timeout=180s
echo "::endgroup::"

echo "::group::apply ${component}"
kubectl apply -n kube-system -f "$component"
kubectl -n kube-system rollout status daemonset/lvm-localpv-node --timeout=300s
kubectl -n kube-system rollout status deployment/lvm-localpv-controller --timeout=300s
kubectl get storageclass
default_class=$(kubectl get storageclass \
  -o jsonpath='{range .items[?(@.metadata.annotations.storageclass\.kubernetes\.io/is-default-class=="true")]}{.metadata.name}{"\n"}{end}')
[ "$default_class" = openebs-lvm ] || fail "the default storage class is '${default_class}', want openebs-lvm alone"
echo "::endgroup::"

claim() {
  local name=$1 size=$2
  kubectl apply -n default -f - <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: ${name}
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: ${size}
---
apiVersion: v1
kind: Pod
metadata:
  name: ${name}
spec:
  containers:
    - name: claim
      image: ${claim_image}
      command: [sleep, "3600"]
      volumeMounts:
        - name: data
          mountPath: /data
  volumes:
    - name: data
      persistentVolumeClaim:
        claimName: ${name}
EOF
}

echo "::group::a ${fits} claim on the default storage class"
claim fits "$fits"
kubectl -n default wait --for=jsonpath='{.status.phase}'=Bound pvc/fits --timeout=300s
kubectl -n default wait --for=condition=Ready pod/fits --timeout=300s
volume=$(kubectl -n default get pvc fits -o jsonpath='{.spec.volumeName}')
echo "lvs --units b vg0:"
lvs --units b -o lv_name,vg_name,lv_size vg0
size=$(lvs --noheadings --nosuffix --units b -o lv_size "vg0/${volume}" | tr -d '[:space:]')
[ "$size" = "$fits_bytes" ] || fail "claim fits bound ${volume}, whose logical volume is ${size} bytes, want ${fits_bytes}"
echo "localpv-lvm-proof: PASS: the ${fits} claim bound logical volume vg0/${volume} of ${size} bytes"
kubectl -n default get pvc fits
write_and_read fits "$volume"
echo "::endgroup::"

echo "::group::a ${too_big} claim, larger than vg0's free space"
vgs --units b -o vg_name,vg_size,vg_free vg0
claim too-big "$too_big"
for _ in $(seq 1 "$pending_seconds"); do
  phase=$(kubectl -n default get pvc too-big -o jsonpath='{.status.phase}')
  [ "$phase" = Pending ] || fail "claim too-big reached phase ${phase}, want it Pending"
  sleep 1
done
kubectl -n default get pvc too-big
kubectl -n default get events --field-selector involvedObject.name=too-big
bound=$(kubectl -n default get pvc too-big -o jsonpath='{.spec.volumeName}')
[ -z "$bound" ] || fail "claim too-big names volume ${bound}, want none"
echo "lvs --units b vg0:"
lvs --units b -o lv_name,vg_name,lv_size vg0
volumes=$(lvs --noheadings -o lv_name vg0 | tr -d ' ' | grep -c . || true)
[ "$volumes" -eq 1 ] || fail "vg0 holds ${volumes} logical volumes, want only vg0/${volume} of claim fits"
echo "localpv-lvm-proof: PASS: claim too-big stayed Pending for ${pending_seconds}s and vg0 holds no logical volume for it"
echo "::endgroup::"

echo "::group::the LocalPV-LVM pods after every claim"
kubectl -n kube-system get pods -l role=openebs-lvm -o wide
lvm_pods_running
echo "::endgroup::"
