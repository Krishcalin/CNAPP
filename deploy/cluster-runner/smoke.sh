#!/usr/bin/env bash
# Run the in-cluster runner in a REAL, disposable Kubernetes cluster, end to end.
#
#   deploy/cluster-runner/smoke.sh [--keep]
#
# What it does, and fails (non-zero) if any step does not hold:
#
#   1. starts k3s (one container, pinned by digest below) with API-server audit logging, and
#      a throwaway hub from THIS checkout (sqlite, https with a private CA, the smoke
#      launcher deploy/cluster-runner/smoke_hub.py) on one user-defined docker network;
#   2. connects the cluster to the hub the way an operator does: deploy/kubernetes/
#      overwatch-reader.yaml, a token for it, POST /api/connections/kubernetes;
#   3. builds the runner image with deploy/cluster-runner/build.sh, imports it into the
#      cluster's containerd and installs deploy/helm/overwatch-cluster-runner UNCHANGED
#      (helm template | kubectl apply), node scan on, into a namespace that enforces Pod
#      Security "restricted";
#   4. FAILURE FIRST: with a wrong token, then with the hub stopped, the cluster runner's Job
#      must FAIL (exit 2), say why, and leave the hub holding nothing for the cluster;
#   5. with the right token the Job must complete; the hub must hold the cluster report and
#      the node report, serve them on GET /api/scopes/<uid>/k8s-runner and the running-image
#      SBOM as CycloneDX, and a scan of the cluster must carry the runner's checks;
#   6. reads the API server's audit log: the runner's service account made exactly the
#      requests its ClusterRole grants, every one allowed, none a write; the node scan's
#      service account made none.
#
# Needs docker, curl and sha256sum. kubectl is the one inside the k3s container; helm is the
# one on PATH or, without one, the pinned alpine/helm image. Nothing is installed on the host.
# Everything it creates is named mc-smoke-* and is removed on exit (keep it with --keep).
#
# The hub image: MC_SMOKE_HUB_IMAGE names an image that already holds this repository's
# Python requirements (python -m uvicorn must work in it). Unset, one is built from
# requirements.txt as mc-smoke-hub-image:dev, which needs the network.
set -euo pipefail
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'    # Git Bash: leave container paths alone

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
# On Windows docker wants a drive-letter path for a bind mount, not /d/...
if command -v cygpath >/dev/null 2>&1; then ROOT_MOUNT="$(cygpath -m "$ROOT")"; else ROOT_MOUNT="$ROOT"; fi

# The cluster. Pinned by tag AND digest: a moved tag cannot change what "it ran in a real
# cluster" means. tests/test_cluster_runner_smoke.py reads these lines.
K3S_IMAGE="rancher/k3s:v1.31.4-k3s1@sha256:627fc392e5e7992fb8aa738fb04bc0c9ae9a068999cb4cfbea5858661cd79d04"
HELM_IMAGE="alpine/helm:3.16.4@sha256:9b25e60ae264940b276e32866d37e3088e70c4e2d1784b964dc3f90346281a74"

NET=mc-smoke-net
SUBNET=172.30.250.0/24
HUB=mc-smoke-hub
HUB_IP=172.30.250.10
HUB_PORT=8443
K3S=mc-smoke-k3s
K3S_IP=172.30.250.20
RUNNER_IMAGE=mc-smoke-cluster-runner:dev
RUNNER_REPO=docker.io/library/mc-smoke-cluster-runner
HUB_IMAGE_BUILT=mc-smoke-hub-image:dev
NS=overwatch
NODE_NS=overwatch-node
RELEASE=ow
SA_CLUSTER="system:serviceaccount:${NS}:${RELEASE}-overwatch-runner-cluster"
SA_NODE="system:serviceaccount:${NODE_NS}:${RELEASE}-overwatch-runner-node"
# k3s keeps containerd under its agent directory, which is 0700 root. The node scan runs
# non-root, so the content store is mounted ON ITS OWN (the chart's hostDirs), never under
# a mounted /var/lib it could not walk. The k3s node image has no /usr/lib and no kubeadm
# files, so those defaults are not asked for (a typed hostPath that is missing stops the pod).
CONTENT_STORE=/var/lib/rancher/k3s/agent/containerd/io.containerd.content.v1.content

KEEP=false
for a in "$@"; do
  case "$a" in
    --keep) KEEP=true ;;
    *) echo "unknown option $a" >&2; exit 2 ;;
  esac
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/runnersmoke-XXXXXX")"
FAILED=0
step() { echo; echo "== $*"; }
ok()   { echo "   ok: $*"; }
die()  { echo "!! FAILED: $*" >&2; exit 1; }
k()    { docker exec -i "$K3S" kubectl "$@"; }

cleanup() {
  code=$?
  if [ "$code" -ne 0 ]; then
    echo; echo "!! smoke run failed (exit $code); the last of each log follows" >&2
    docker logs --tail 30 "$HUB" 2>&1 | sed 's/^/   hub: /' >&2 || true
    k get pods -A -o wide 2>&1 | sed 's/^/   k8s: /' >&2 || true
  fi
  if [ "$KEEP" = true ]; then
    echo "-- kept: containers $HUB $K3S, network $NET, images $RUNNER_IMAGE $HUB_IMAGE_BUILT, $WORK"
  else
    docker rm -f -v "$HUB" "$K3S" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
    docker image rm -f "$RUNNER_IMAGE" "$HUB_IMAGE_BUILT" >/dev/null 2>&1 || true
    rm -rf "$WORK"
  fi
  exit "$code"
}
trap cleanup EXIT

# hub_api METHOD PATH ROLE  (body on stdin for a POST): prints the status, then the body.
hub_api() {
  docker exec -i "$HUB" python -c '
import os, ssl, sys, urllib.error, urllib.request
method, path, role = sys.argv[1:4]
body = sys.stdin.buffer.read() if method != "GET" else None
req = urllib.request.Request(
    "https://%s:%s/api%s" % (os.environ["MC_SMOKE_HUB_IP"], os.environ["MC_SMOKE_HUB_PORT"], path),
    data=body, method=method,
    headers={"Authorization": "Bearer " + os.environ["MC_SMOKE_%s_TOKEN" % role.upper()],
             "Content-Type": "application/json"})
ctx = ssl.create_default_context(cafile="/tmp/mc-smoke-tls/ca.crt")
try:
    with urllib.request.urlopen(req, context=ctx, timeout=120) as r:
        print(r.status); print(r.read().decode())
except urllib.error.HTTPError as e:
    print(e.code); print(e.read().decode())
' "$@"
}
# py EXPR-SCRIPT: python in the hub container, stdin passed through (the host has none).
py() { docker exec -i "$HUB" python -c "$1"; }

wait_for() {  # wait_for SECONDS DESCRIPTION COMMAND...
  local n="$1" what="$2"; shift 2
  local i=0
  until "$@" >/dev/null 2>&1; do
    i=$((i + 2)); [ "$i" -ge "$n" ] && die "timed out after ${n}s waiting for ${what}"
    sleep 2
  done
}

# run_job NAME: start the cluster runner now, wait for it to end, print "Complete" or "Failed".
run_job() {
  k create job -n "$NS" --from="cronjob/${RELEASE}-overwatch-runner-cluster" "$1" >/dev/null
  local i=0 st=""
  while [ "$i" -lt 180 ]; do
    st="$(k get job -n "$NS" "$1" -o 'jsonpath={.status.conditions[?(@.status=="True")].type}')"
    case "$st" in *Complete*) echo Complete; return 0 ;; *Failed*) echo Failed; return 0 ;; esac
    i=$((i + 2)); sleep 2
  done
  echo "Unfinished"
}
job_exit() { k get pod -n "$NS" -l "job-name=$1" -o 'jsonpath={.items[0].status.containerStatuses[0].state.terminated.exitCode}'; }
rows_held() { py 'import sqlite3; print(sqlite3.connect("/tmp/mc-smoke.db").execute("select count(*) from k8s_runner_reports").fetchone()[0])'; }

# ── 0. nothing of ours left over from an earlier run ─────────────────────────
step "0. preflight"
docker rm -f -v "$HUB" "$K3S" >/dev/null 2>&1 || true
docker network rm "$NET" >/dev/null 2>&1 || true
for r in admin ingest auditor; do
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$WORK/token-$r"
done
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$WORK/token-wrong"

# ── 1. the cluster and the hub ───────────────────────────────────────────────
step "1. a k3s cluster with audit logging, and a hub from this checkout"
docker network create --subnet "$SUBNET" "$NET" >/dev/null
cat > "$WORK/audit-policy.yaml" <<'EOF'
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: ["RequestReceived"]
rules:
  - level: Metadata
    userGroups: ["system:serviceaccounts"]
  - level: None
EOF
docker create --privileged --name "$K3S" --hostname "$K3S" --network "$NET" --ip "$K3S_IP" \
  --tmpfs /run --tmpfs /var/run "$K3S_IMAGE" server \
  --disable=traefik --disable=metrics-server --disable=servicelb --disable=local-storage \
  --tls-san="$K3S_IP" \
  --kube-apiserver-arg=audit-policy-file=/etc/mc-smoke-audit-policy.yaml \
  --kube-apiserver-arg=audit-log-path=/var/log/mc-smoke-audit.log >/dev/null
(cd "$WORK" && docker cp audit-policy.yaml "$K3S:/etc/mc-smoke-audit-policy.yaml")
docker start "$K3S" >/dev/null

HUB_IMAGE="${MC_SMOKE_HUB_IMAGE:-}"
if [ -z "$HUB_IMAGE" ]; then
  HUB_IMAGE="$HUB_IMAGE_BUILT"
  mkdir -p "$WORK/hubimg"
  cp "$ROOT/requirements.txt" "$WORK/hubimg/"
  printf 'FROM python:3.12-slim\nCOPY requirements.txt /tmp/\nRUN pip install --no-cache-dir -r /tmp/requirements.txt\n' \
    > "$WORK/hubimg/Dockerfile"
  (cd "$WORK/hubimg" && docker build -q -t "$HUB_IMAGE" . >/dev/null)
fi
# The hub's certificate is made once (a restart must keep the CA the runner was given).
cat > "$WORK/hub-start.sh" <<'EOF'
set -eu
T=/tmp/mc-smoke-tls
if [ ! -f "$T/hub.crt" ]; then
  mkdir -p "$T"; cd "$T"
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=mc-smoke-ca" \
    -keyout ca.key -out ca.crt -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj "/CN=mc-smoke-hub" -keyout hub.key -out hub.csr 2>/dev/null
  printf 'subjectAltName=IP:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' \
    "$MC_SMOKE_HUB_IP" > ext.cnf
  openssl x509 -req -in hub.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
    -extfile ext.cnf -out hub.crt 2>/dev/null
fi
cd /src
exec python -m uvicorn smoke_hub:create_app --factory --host 0.0.0.0 --port "$MC_SMOKE_HUB_PORT" \
  --ssl-keyfile "$T/hub.key" --ssl-certfile "$T/hub.crt"
EOF
# CNAPP_SECRETS_BACKEND only tells the hub a secret store exists; smoke_hub.py replaces the
# store itself with a file in this container, and no AWS call is ever made.
docker run -d --name "$HUB" --network "$NET" --ip "$HUB_IP" -v "${ROOT_MOUNT}:/src:ro" \
  -e PYTHONPATH=/src:/src/deploy/cluster-runner -e PYTHONDONTWRITEBYTECODE=1 \
  -e MC_SMOKE_HUB=1 -e MC_SMOKE_HUB_IP="$HUB_IP" -e MC_SMOKE_HUB_PORT="$HUB_PORT" \
  -e MC_SMOKE_ADMIN_TOKEN="$(cat "$WORK/token-admin")" \
  -e MC_SMOKE_INGEST_TOKEN="$(cat "$WORK/token-ingest")" \
  -e MC_SMOKE_AUDITOR_TOKEN="$(cat "$WORK/token-auditor")" \
  -e CNAPP_DB_URL=sqlite:////tmp/mc-smoke.db -e CNAPP_STATIC_DIR=/nonexistent \
  -e CNAPP_SECRETS_BACKEND=aws-secrets-manager \
  "$HUB_IMAGE" sh -c "$(cat "$WORK/hub-start.sh")" >/dev/null

hub_up() { hub_api GET /connections auditor | head -1 | grep -qx 200; }
wait_for 120 "the hub to answer" hub_up
ok "hub answers on https://${HUB_IP}:${HUB_PORT} (private CA)"
node_ready() { k get nodes --no-headers | grep -qw Ready; }
wait_for 180 "the k3s node to be Ready" node_ready
dns_ready() { k -n kube-system get pods -l k8s-app=kube-dns --no-headers | grep -q "1/1"; }
wait_for 180 "CoreDNS" dns_ready
k get nodes -o wide | sed 's/^/   /'
k version -o json | py 'import json,sys; v=json.load(sys.stdin)["serverVersion"]; print("   server version:", v["gitVersion"])'

# ── 2. connect the cluster, as an operator does ──────────────────────────────
step "2. the hub's connector reads the cluster (deploy/kubernetes/overwatch-reader.yaml)"
k apply -f - < "$ROOT/deploy/kubernetes/overwatch-reader.yaml" >/dev/null
CLUSTER_UID="$(k get ns kube-system -o 'jsonpath={.metadata.uid}')"
SCOPE="k8s.cluster.${CLUSTER_UID}"
READER_TOKEN="$(k create token overwatch-reader -n "$NS" --duration=2h)"
CA_B64="$(k config view --raw -o 'jsonpath={.clusters[0].cluster.certificate-authority-data}')"
printf '{"api_server":"https://%s:6443","ca_data":"%s","token":"%s","display_name":"mc-smoke-k3s"}' \
  "$K3S_IP" "$CA_B64" "$READER_TOKEN" | hub_api POST /connections/kubernetes admin > "$WORK/connect.out"
head -1 "$WORK/connect.out" | grep -qx 201 || die "the hub did not connect the cluster: $(cat "$WORK/connect.out")"
grep -q "\"root_scope_uid\":\"${SCOPE}\"" "$WORK/connect.out" || die "the hub rooted the connection at another scope"
ok "connected as ${SCOPE}"
hub_api GET "/scopes/${SCOPE}/k8s-runner" auditor > "$WORK/coverage-before.out"
grep -q '"state":"unread"' "$WORK/coverage-before.out" || die "a hub no runner has posted to must say unread: $(cat "$WORK/coverage-before.out")"
ok "before any run the hub says the runner is unread"

# ── 3. the runner image and the chart, unchanged ─────────────────────────────
step "3. build the runner image, load it, install the chart"
read -r _n _v _k WHEEL_SHA WHEEL WHEEL_URL < <(grep -E '^pyyaml[[:space:]]' "$ROOT/deploy/scan-runner/engines.lock")
ART="$ROOT/deploy/scan-runner/artefacts"
mkdir -p "$ART"
if ! { [ -f "$ART/$WHEEL" ] && echo "$WHEEL_SHA  $ART/$WHEEL" | sha256sum --check --status; }; then
  curl -sSfL --proto '=https' --proto-redir '=https' --max-redirs 5 --retry 2 -o "$WORK/$WHEEL" "$WHEEL_URL"
  echo "$WHEEL_SHA  $WORK/$WHEEL" | sha256sum --check --status || die "the PyYAML wheel does not match engines.lock"
  mv "$WORK/$WHEEL" "$ART/$WHEEL"
fi
# build.sh hands docker a host path (its staged context), so Git Bash must convert it.
env -u MSYS_NO_PATHCONV -u MSYS2_ARG_CONV_EXCL bash "$HERE/build.sh" "$RUNNER_IMAGE" > "$WORK/build.log" 2>&1 || { tail -20 "$WORK/build.log" >&2; die "build.sh failed"; }
docker save "$RUNNER_IMAGE" | docker exec -i "$K3S" ctr -n k8s.io images import - >/dev/null
DIGEST="$(docker exec "$K3S" ctr -n k8s.io images ls "name==docker.io/library/${RUNNER_IMAGE}" | awk 'NR==2{print $3}')"
case "$DIGEST" in sha256:????????????????????????????????????????????????????????????????) : ;; *) die "no digest for the imported image ($DIGEST)" ;; esac
# The chart takes a digest, never a tag: name the imported image by its digest.
docker exec "$K3S" ctr -n k8s.io images tag "docker.io/library/${RUNNER_IMAGE}" "${RUNNER_REPO}@${DIGEST}" >/dev/null
ok "runner image ${RUNNER_REPO}@${DIGEST}"

k label ns "$NS" pod-security.kubernetes.io/enforce=restricted --overwrite >/dev/null
# The chart creates the node scan's namespace (nodeScan.createNamespace). It is made here
# first only so the token Secret can be in it before the DaemonSet's pod starts; the
# chart's own manifest then labels it for Pod Security "privileged".
k create ns "$NODE_NS" >/dev/null
docker exec "$HUB" cat /tmp/mc-smoke-tls/ca.crt > "$WORK/hub-ca.crt"
for ns in "$NS" "$NODE_NS"; do
  k -n "$ns" create configmap overwatch-hub-ca --from-file=ca.crt=/dev/stdin < "$WORK/hub-ca.crt" >/dev/null
done
set_token() {  # set_token NAMESPACE FILE
  k -n "$1" delete secret overwatch-ingest --ignore-not-found >/dev/null
  k -n "$1" create secret generic overwatch-ingest --from-file=token=/dev/stdin < "$2" >/dev/null
}
set_token "$NS" "$WORK/token-wrong"          # the failure runs come first
set_token "$NODE_NS" "$WORK/token-ingest"

helm_template() {
  if command -v helm >/dev/null 2>&1; then helm template "$RELEASE" "$ROOT/deploy/helm/overwatch-cluster-runner" "$@"
  else docker run --rm -v "${ROOT_MOUNT}/deploy/helm/overwatch-cluster-runner:/chart:ro" "$HELM_IMAGE" template "$RELEASE" /chart "$@"; fi
}
helm_template -n "$NS" \
  --set hub.url="https://${HUB_IP}:${HUB_PORT}" --set hub.scopeUid="$SCOPE" \
  --set hub.tokenSecret.name=overwatch-ingest --set hub.caConfigMap.name=overwatch-hub-ca \
  --set image.repository="$RUNNER_REPO" --set image.digest="$DIGEST" \
  --set "networkPolicy.hubCIDRs={${HUB_IP}/32}" --set networkPolicy.hubPort="$HUB_PORT" \
  --set "networkPolicy.apiServerCIDRs={${K3S_IP}/32}" \
  --set 'networkPolicy.clusterCIDRs={10.42.0.0/16,10.43.0.0/16}' \
  --set nodeScan.enabled=true --set nodeScan.namespace="$NODE_NS" --set nodeScan.createNamespace=true \
  --set-json 'nodeScan.hostFiles=[]' --set "nodeScan.hostDirs={/etc,/lib,${CONTENT_STORE}}" \
  --set nodeScan.contentStore="$CONTENT_STORE" > "$WORK/rendered.yaml"
grep -q "kind: CronJob" "$WORK/rendered.yaml" || die "the chart rendered no CronJob"
k apply -f - < "$WORK/rendered.yaml" > "$WORK/apply.out" 2>&1 || { cat "$WORK/apply.out" >&2; die "kubectl apply refused the chart"; }
sed 's/^/   /' "$WORK/apply.out"

# ── 4. failure first: it must fail loudly and the hub must hold nothing ──────
step "4a. a wrong token"
[ "$(run_job mc-smoke-badtoken)" = Failed ] || die "the Job did not fail with a wrong token"
[ "$(job_exit mc-smoke-badtoken)" = 2 ] || die "the runner did not exit 2 with a wrong token"
k logs -n "$NS" job/mc-smoke-badtoken > "$WORK/badtoken.log" 2>&1
sed 's/^/   /' "$WORK/badtoken.log"
grep -q "the hub answered HTTP 403" "$WORK/badtoken.log" || die "the log does not say the hub refused the token"
grep -q "NOT delivered" "$WORK/badtoken.log" || die "the log does not say NOT delivered"
if grep -qF "$(cat "$WORK/token-wrong")" "$WORK/badtoken.log"; then die "the token is in the log"; fi
set_token "$NS" "$WORK/token-ingest"

step "4b. the hub unreachable"
docker stop "$HUB" >/dev/null
[ "$(run_job mc-smoke-nohub)" = Failed ] || die "the Job did not fail with the hub stopped"
[ "$(job_exit mc-smoke-nohub)" = 2 ] || die "the runner did not exit 2 with the hub stopped"
k logs -n "$NS" job/mc-smoke-nohub > "$WORK/nohub.log" 2>&1
sed 's/^/   /' "$WORK/nohub.log"
grep -q "NOT delivered" "$WORK/nohub.log" || die "the log does not say NOT delivered"
docker start "$HUB" >/dev/null
wait_for 120 "the hub to answer again" hub_up
# The node scan started before the hub was stopped and may have delivered; the CLUSTER
# report is what the two failed Jobs must not have produced.
hub_api GET "/scopes/${SCOPE}/k8s-runner" auditor > "$WORK/coverage-failed.out"
grep -q '"cluster":null' "$WORK/coverage-failed.out" || die "the hub holds a cluster report after two failed runs: $(cat "$WORK/coverage-failed.out")"
ok "after two failed runs the hub holds no cluster report (cluster: null), and both Jobs are Failed"

# ── 5. the real run ──────────────────────────────────────────────────────────
step "5. the right token"
[ "$(run_job mc-smoke-run)" = Complete ] || { k logs -n "$NS" job/mc-smoke-run >&2 || true; die "the Job did not complete"; }
k logs -n "$NS" job/mc-smoke-run > "$WORK/run.log" 2>&1
sed 's/^/   /' "$WORK/run.log"
grep -q "; delivered" "$WORK/run.log" || die "the run did not say delivered"
if grep -qiE "forbidden|denied|INCOMPLETE" "$WORK/run.log"; then die "the cluster run was denied a read or was incomplete"; fi
# the node scan: restart its pod so it reports to the hub that is now up, and wait for it
k -n "$NODE_NS" delete pod --all >/dev/null
node_reported() { k -n "$NODE_NS" logs "ds/${RELEASE}-overwatch-runner-node" 2>/dev/null | grep -q "images read; delivered"; }
wait_for 180 "the node scan to deliver" node_reported
k -n "$NODE_NS" logs "ds/${RELEASE}-overwatch-runner-node" 2>&1 | sed 's/^/   /'

hub_api GET "/scopes/${SCOPE}/k8s-runner" auditor > "$WORK/coverage.out"
hub_api GET "/scopes/${SCOPE}/k8s-runner/images" auditor > "$WORK/images.out"
printf '{}' | hub_api POST "/scopes/${SCOPE}/scans" admin > "$WORK/scan.out"
head -1 "$WORK/scan.out" | grep -qx 202 || die "the hub did not queue a scan: $(cat "$WORK/scan.out")"
docker exec "$HUB" python /src/deploy/cluster-runner/smoke_hub.py > "$WORK/drain.out" 2>&1 || { cat "$WORK/drain.out" >&2; die "the scan did not finish"; }
hub_api GET "/scopes/${SCOPE}/findings" auditor > "$WORK/findings.out"
(cd "$WORK" && for f in coverage images findings; do docker cp "$f.out" "$HUB:/tmp/$f.out" >/dev/null; done)
py '
import json, sys
def load(name):
    status, _, body = open("/tmp/%s.out" % name).read().partition("\n")
    assert status == "200", (name, status, body[:300])
    return json.loads(body)
cov, images, findings = load("coverage"), load("images"), load("findings")
problems = []
c = cov.get("cluster") or {}
if cov.get("state") != "read" or not c.get("complete"):
    problems.append("the cluster report is not held complete: %r" % cov)
if c.get("tls_targets", 0) < 1:
    problems.append("no TLS target was probed (the kubernetes Service is always there)")
nodes = cov.get("nodes") or []
if len(nodes) != 1 or not nodes[0].get("reported") or nodes[0].get("gap"):
    problems.append("the node report is not held, or not vouched for: %r" % nodes)
# k3s node image: os-release names no distribution, so the packages are unread. The hub
# must SAY the node report was incomplete, with the reason, not show a bare "reported".
if nodes and (nodes[0].get("complete") is not False or not nodes[0].get("unread")):
    problems.append("an incomplete node report reads as covered: %r" % nodes)
scanned = [i for i in images.get("images") or [] if i.get("state") == "scanned"]
with_pkgs = [i for i in scanned if i.get("components", 0) > 0]
if not with_pkgs:
    problems.append("no running image was inventoried from the content store: %r" % images)
by = {}
for f in findings.get("findings") or []:
    by.setdefault(f["check_id"], []).append(f)
if not findings.get("scanned"):
    problems.append("the scan says scanned: false")
tls = [f for cid, rows in by.items() if cid.startswith("K8S-TLS-") for f in rows]
if not any(f["status"] == "PASS" and "default/kubernetes:443" in f["message"] for f in tls):
    problems.append("no TLS check passed on the API server Service")
for cid in ("K8S-NVULN-01", "K8S-NODE-01", "K8S-KUBELET-01"):
    rows = by.get(cid) or []
    if not rows or any(f["status"] == "PASS" for f in rows) or not all(
            "NOT EVALUATED" in f["message"] for f in rows):
        problems.append("%s must be NOT EVALUATED on this node (nothing of it was readable), "
                        "never a pass: %r" % (cid, [(f["status"], f["message"][:90]) for f in rows]))
if not by.get("K8S-IMG-01"):
    problems.append("the scan carries no running-image check")
print("   coverage:", json.dumps({k: cov[k] for k in ("state", "cluster", "nodes", "images")}))
print("   images scanned: %d, with packages: %d (largest %d components)" % (
    len(scanned), len(with_pkgs), max([i["components"] for i in with_pkgs] or [0])))
print("   runner checks in the scan:", {p: sorted({f["status"] for c, r in by.items()
      if c.startswith(p) for f in r}) for p in ("K8S-TLS", "K8S-NODE", "K8S-KUBELET",
      "K8S-NVULN", "K8S-IMG", "K8S-SHAI")})
for p in problems:
    print("!! " + p)
sys.exit(1 if problems else 0)
' || die "what the hub holds is not what the run produced"
SBOM_DIGEST="$(py 'import json; b=open("/tmp/images.out").read().partition("\n")[2]; print(max(json.loads(b)["images"], key=lambda i: i.get("components", 0))["digest"])')"
hub_api GET "/scopes/${SCOPE}/k8s-runner/images?digest=${SBOM_DIGEST}" auditor > "$WORK/sbom.out"
grep -q '"bomFormat":"CycloneDX"' "$WORK/sbom.out" || die "the running-image SBOM is not CycloneDX"
ok "the hub holds the cluster and node reports, serves the SBOM of ${SBOM_DIGEST}, and the scan carries the runner's checks"

# ── 6. what the runner asked the API server for, from the audit log ──────────
step "6. the audit log: exactly the granted reads, all allowed, no write"
docker exec "$K3S" cat /var/log/mc-smoke-audit.log | SA_CLUSTER="$SA_CLUSTER" SA_NODE="$SA_NODE" \
  docker exec -i -e SA_CLUSTER -e SA_NODE "$HUB" python -c '
import json, os, sys
sys.path.insert(0, "/src")
from engine import cnapp_cluster_runner as R
granted = {("list", g, r, "") for g, r, _p in R.READS.values()} | {("get", g, r, n) for g, r, n, _p in R.GETS}
used, bad, node_calls = set(), [], 0
for line in sys.stdin:
    try:
        e = json.loads(line)
    except ValueError:
        continue
    who = (e.get("user") or {}).get("username")
    if who == os.environ["SA_NODE"]:
        node_calls += 1
    if who != os.environ["SA_CLUSTER"]:
        continue
    ref = e.get("objectRef") or {}
    key = (e.get("verb"), ref.get("apiGroup", ""), ref.get("resource", ""),
           ref.get("name", "") if e.get("verb") == "get" else "")
    used.add(key)
    decision = (e.get("annotations") or {}).get("authorization.k8s.io/decision")
    code = (e.get("responseStatus") or {}).get("code")
    if decision != "allow" or code != 200 or e.get("verb") not in ("get", "list") or ref.get("subresource"):
        bad.append((key, decision, code, e.get("requestURI")))
for u in sorted(used):
    print("   used:", u)
print("   granted but never used:", sorted(granted - used) or "none")
print("   used but not granted:", sorted(used - granted) or "none")
print("   refused, failed or not a read:", bad or "none")
print("   requests by the node scan service account:", node_calls)
sys.exit(0 if used == granted and not bad and node_calls == 0 else 1)
' || die "the runner's requests are not exactly its grant"
# The ClusterRole the API server holds (not the template): read verbs only, and exactly the
# runner's READS and GETS. Then the API server's own answer to three writes.
k get clusterrole "${RELEASE}-overwatch-runner-cluster" -o json | py '
import json, sys
sys.path.insert(0, "/src")
from engine import cnapp_cluster_runner as R
want = {("list", g, r, "") for g, r, _p in R.READS.values()} | {("get", g, r, n) for g, r, n, _p in R.GETS}
have, verbs = set(), set()
for rule in json.load(sys.stdin)["rules"]:
    verbs |= set(rule["verbs"])
    for v in rule["verbs"]:
        for g in rule.get("apiGroups") or [""]:
            for r in rule.get("resources") or []:
                for n in rule.get("resourceNames") or [""]:
                    have.add((v, g, r, n))
print("   ClusterRole verbs in the cluster:", sorted(verbs))
print("   ClusterRole rules beyond the runner reads:", sorted(have - want) or "none")
print("   runner reads the ClusterRole lacks:", sorted(want - have) or "none")
sys.exit(0 if verbs <= {"get", "list", "watch"} and have == want else 1)
' || die "the ClusterRole in the cluster is not read-only, or not exactly the runner's reads"
for w in "create pods" "delete pods" "update nodes" "create secrets" "get secrets"; do
  # shellcheck disable=SC2086
  [ "$(k auth can-i $w --as="$SA_CLUSTER" -n kube-system 2>/dev/null || true)" = no ] || die "the runner's service account may: $w"
done
ok "the runner's service account may not create or delete pods, update nodes, or create or get secrets"
k auth can-i --list --as="$SA_NODE" | grep -vE '^(selfsubject|Resources| +\[)' | grep -q . && die "the node scan's service account holds a grant" || true
[ "$(k -n "$NODE_NS" get pod -o 'jsonpath={.items[0].spec.automountServiceAccountToken}')" = false ] || die "the node scan pod mounts an API token"
ok "RBAC as shipped is exactly what the runner uses"

echo
echo ">> smoke run PASSED: $(k version -o json | py 'import json,sys; print(json.load(sys.stdin)["serverVersion"]["gitVersion"])') (${K3S_IMAGE})"
