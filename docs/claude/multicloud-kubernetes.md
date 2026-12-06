# Multi-cloud: Kubernetes

Moved out of `CLAUDE.md`. `CLAUDE.md` holds the rules every task needs. The EKS path inside the AWS scanner is in `aws-live-scanner.md`.

- **Kubernetes slice 1:** done, on branch `feat/phase1-k8s-1` (built on Azure slice 3).
  `engine/k8s_core.py` holds the provider-neutral posture logic. `aws_kube` re-exports it, so never
  redefine a moved name there. `engine/k8s_source.py` holds the paged, tri-state reads and the
  coverage ledger. EKS Layer B reads through `aws_kube.default_k8s_request`. Tests drive it with
  `s._k8s_request = fake` (status-aware) or the older `s._k8s_get = fake`.

- **Kubernetes slice 2:** done, on branch `feat/phase1-k8s-2`.
  - `providers/k8s_plugin.py` is the generic connector. `engine/k8s_checks.py` holds 31 `K8S-` checks.
    `engine/k8s_cis.py` holds CIS Kubernetes, cited as edition 2.0. Never cite a CIS number the
    catalogue does not hold.
  - `POST /connections/kubernetes` takes a token, checks the address (`k8s_source.api_server_problem`)
    and stores the token and CA behind a secret ref.
  - The `overwatch-reader` ClusterRole in `deploy/kubernetes` must grant exactly the reads in
    `k8s_source.RESOURCES` (`tests/test_k8s_plugin.py`). Tests use `tests/_fake_k8s.FakeApiServer`.
- **Kubernetes slice 3:** done in part, on branch `feat/phase1-k8s-3`.
  - `engine/k8s_kiem.py` is the in-cluster identity graph. Fifteen escalation primitives lead to
    `KubeAdminCapability`. A cluster-wide one is unconditional. One limited to one namespace is
    CONDITIONED. The module also holds `K8S-KIEM-01/02` and `K8S-WI-01`.
  - The cloud edge is read from the CLOUD, never from a pod annotation (decision #6).
  - `engine/azure_federation.py` turns federated credentials (any audience) into trusts. They are read
    per managed identity through ARM (`azure_client.FederatedCredentialSource`, azure-mgmt-msi,
    api-version 2024-11-30), because they are not in Resource Graph.
  - `engine/cnapp_join.py` matches a trust to a ServiceAccount. The match needs the cluster's own
    OpenID issuer (`k8s_source.read_issuer`) and the exact `system:serviceaccount:<ns>:<name>`
    subject. If the scan could not read the issuer, the exact subject is joined CONDITIONED and it is
    a coverage gap.
  - `GET /org/cross-cloud/attack-paths` serves the resulting cross-cloud paths. It crosses scopes,
    NEVER workspaces.
  - Adding a node kind means changing `cnapp_kinds`, `frontend/src/lib/nodes.ts`, `explorer.ts` and
    `tests/test_console_node_parity.KNOWN_KINDS` together.

## Which RBAC grants are Kubernetes' own (2026-11-29)

`engine/k8s_rbac_defaults.py` answers it from a table, `engine/k8s_rbac_defaults.json`.
- **The rule.** A subject is Kubernetes' own only when the binding's kind, namespace and
  name, the role it refers to, and the subject's kind, namespace and name equal one row.
  The `kubernetes.io/bootstrapping: rbac-defaults` label on a binding and a `system:` name
  exempt nothing. `operator_grants` removes the shipped grants; the `K8S-RBAC` checks,
  `k8s_kiem.reach_admin` and the IaC RBAC checks judge what is left.
- **Exempt from FAIL on the subject alone, and said (K-3, decided 2026-11-29):** the
  service accounts of the system namespaces (`k8s_core.is_system_account`: an account
  there, one named as a user, or the namespace's group). A grant an operator-made binding
  gives one is a WARN row marked `NOT EVALUATED` (`k8s_checks._system_account_row`). The
  row names the binding, the role and the account, and says why it is not a FAIL. This
  holds for `K8S-RBAC-03` and `K8S-RBAC-05` to `-11`, and for the group in `K8S-RBAC-02`.
  - **Why the marker.** An unmarked WARN counts the check's controls as failed. A PASS
    beside the row would be a clean result. With the marker the control is not evaluated
    and the row is in the finding catalogue.
  - **What it costs.** A check with such a row and no FAIL counts as not evaluated in
    posture coverage, and `aws_state.coverage_exclusions` leaves the check out of
    auto-resolution while the row is there.
  - **Still silent:** `k8s_kiem.reach_admin` (`K8S-KIEM-01`) and the IaC RBAC checks skip
    these accounts without a row.
- **The source.** Kubernetes' bootstrap policy test data
  (`plugin/pkg/auth/authorizer/rbac/bootstrappolicy/testdata/` in kubernetes/kubernetes),
  the three binding files at the `.0` tag of each minor from 1.26 to 1.37. They are kept as
  fetched in `tests/k8s_bootstrap_rbac/<tag>/`. The table records each file's sha256 and
  each row's releases, and is the union over those releases.
- **To add a release:** add its tag to `TAGS` in `tests/_k8s_bootstrap_rbac_refresh.py`
  and run it on a connected host. Never edit the table by hand, and never add a row from
  memory. `tests/test_k8s_rbac_defaults.py` rebuilds the table from the files.
- **What it does not cover.** A release newer than the table, a patch release that
  changed the policy, a feature gate that is off by default, and a distribution's own
  component bindings are not in the table, so their grants are reported. A built-in
  ROLE's rules are not compared with what Kubernetes ships.
- **Every RBAC check reads the table**, including the EKS path's `KSPM-01` to `KSPM-03` in
  `aws_live_scanner.py` and K8S-KIEM-05 in `k8s_unused` (K-4, 2026-12-05). Nothing takes a
  `system:` name for a component. Still on the bootstrap label: K8S-KIEM-04 (dangling
  bindings, `k8s_unused` via `k8s_core.operator_bindings`).
- **The release replay.** `tests/test_k8s_rbac_defaults.py` (the Kubernetes checks) and
  `tests/test_phase3_kspm_kiem.py` (the EKS path) run each covered release's own bindings,
  as fetched, over roles that grant everything, and assert that no RBAC check reports one.
  EKS's own bindings (the `eks:` ones) are not Kubernetes' and are not in the table, so the
  checks judge them.

## Running images and their CVEs (2026-11-28)

- **What a cluster runs.** The cluster inventory stores `running_images`. These are the
  images the pods run, keyed by the `imageID` digest each container status reports
  (`engine/k8s_inventory._running_images`). The list is bounded, and it is `None` when the
  pods were not read. The hub joins registry images to it, and a registry image counts as
  running only on a digest match (its platform digest or its manifest list's).
- **CVEs on attack paths** (`engine/k8s_image_vulns.py`). Before the path search,
  `k8s_kiem.analyze(image_vulns=...)` draws `KubePod -RUNS_IMAGE-> KubeImage -HAS_VULN->
  Vulnerability` under every pod on the KIEM graph. A path whose foothold pod runs an image
  with a known-exploited or exploitable CVE is then scored exploitable, and KEV when the CVE
  is known exploited, by the shared correlator's own rule.
  - **Where the CVEs come from:** the runner's image reads (same vouching as its image
    checks), and the hub's registry scans (`ScanRequest.image_vulns`).
  - **What an unknown image does:** an image neither source covers adds nothing.

## Node identity (2026-11-29)

`engine/k8s_nodes.py` (pure) reads which cloud instance a node is from `spec.providerID`.
- **The shapes are the cloud providers' own.** They were read from the code of
  cloud-provider-aws, cloud-provider-gcp and cloud-provider-azure, and
  `docs/MULTICLOUD_ROADMAP.md` §13 holds each file, commit and quoted line.
  - AWS: `aws:///<zone>/<instance id>` and `aws:////<instance id>`. A
    `fargate-<address>` node is AWS but is not an instance.
  - Google Cloud: `gce://<project>/<zone>/<instance>`.
  - Azure: `azure:///subscriptions/.../Microsoft.Compute/virtualMachines/<name>`, and
    `.../virtualMachineScaleSets/<set>/virtualMachines/<number>`.
- **Never add a shape from memory.** A value that is none of these is undetermined, with
  the reason. It is never guessed and never dropped. To add a shape, fetch the provider's
  code, record the file, commit and line in §13, then add the pattern and its test.
- **The read** is the `nodes` list D37 granted. Only the name and `spec.providerID` are
  used. The reader role did not change.
- **The check** is `K8S-NI-01` (section `K8S-KIEM`, LOW). It is a relationship to review:
  - INFO: one row per kind of instance, never one per node.
  - WARN: nodes with no `spec.providerID`, or with a cloud's scheme in an unverified shape.
  - INFO: nodes of a provider nothing is joined for (`k3s://`, `kind://`).
  - NOT EVALUATED when `nodes` was not read, naming `list nodes`. It never fails.
  - `K8S-NODE-01..10` are the runner's node CIS checks, which is why this one is `NI`.
- **The inventory** stores `node_identity`: counts per instance kind and per reason. It is
  `None` when the nodes were not read. No instance id is kept there.
- **The graph** (`k8s_nodes.attach`, called by `k8s_kiem.analyze`): every listed node is a
  `KubeNode` carrying the parsed facts. `KubePod -ATTACHED_TO-> KubeNode` is drawn for:
  - a pod already on the KIEM graph;
  - a pod the internet reaches (`k8s_exposure`), which is then drawn;
  - a `hostNetwork` pod outside the system namespaces, which is then drawn.

  The edge is CONDITIONED, because whether a pod reaches the instance metadata endpoint is
  not read. Only a `hostNetwork` pod's edge is unconditioned. Other pods are not drawn.
- **The join to the instance** is the stitcher's (`cnapp_stitch.stitch_nodes`), see
  `multicloud-crosscloud.md`. A cluster's own scan never draws a cloud instance.
- **Not yet:**
  - The EKS path inside the AWS scanner does not draw nodes.
  - A `hostNetwork` pod of a system namespace is not drawn for that alone.
  - A privileged or host-mounting pod is not treated as on the node.

## Internet-exposed pods (2026-11-29)

`engine/k8s_exposure.py` (pure) draws `internet -EXPOSED_TO-> KubePod` for the pods already on
the KIEM graph that the internet reaches:
- **Through a Service:** a LoadBalancer Service whose `status.loadBalancer.ingress` holds an
  address exposes the pods its `spec.selector` matches.
- **Through an Ingress:** an Ingress with an address exposes the pods of the Services its
  rules and default backend name.

Whether the edge holds:
- **A global IP** is an unconditioned exposure.
- **A host name only** is conditioned. MonitorCloud does not resolve names (D34).
- **Unread Services or pods** mean nothing is drawn.

`k8s_kiem.analyze` starts an exposed pod's path at the internet node instead of at the pod.

## The in-cluster runner in a real cluster (2026-11-29)

- **The smoke run:** `deploy/cluster-runner/smoke.sh` (workflow `cluster-runner-smoke`). It
  runs the runner in k3s v1.31.4+k3s1 against a hub from the checkout
  (`deploy/cluster-runner/smoke_hub.py`, which refuses to start without `MC_SMOKE_HUB=1`).
  It needs Docker and the network, so no pytest test runs it.
  `tests/test_cluster_runner_smoke.py` holds what it found.
- **What it proves on each run:** the chart is admitted under Pod Security `restricted`;
  the audit log shows exactly `cnapp_cluster_runner.READS` and `GETS`, and the ClusterRole
  in the cluster holds only `get` and `list` on them (rule 1); a wrong token and an
  unreachable hub fail the Job (exit 2) and leave no cluster report; the hub serves what
  was pushed, and a scan carries the runner's checks.
- **k3s only.** Never write that the runner ran on another distribution or version until
  the script has run there. On k3s the node scan must mount the content store on its own
  (the chart's README, "k3s").
- **`GET /scopes/{uid}/k8s-runner`:** each node row carries `complete` and `unread`
  (`k8s_runner.node_unread`). A node that reported but read nothing is not shown as covered.
- **The node scan's loop:** an undelivered run is retried after `RETRY_FIRST` seconds,
  doubling up to the interval (`cnapp_cluster_runner.loop_delay`).

## From the Phase 2 remainder

- **Kubernetes adapters:** `engine/k8s_adapters.py`. A distribution-only read goes in
  `k8s_source.ADAPTER_RESOURCES` with its API group, NEVER in `RESOURCES`. The EKS path
  reads `RESOURCES`, and the goldens pin it. A distribution-only check goes in
  `k8s_checks.DISTRO_ONLY`. On another distribution it is one "not applicable" INFO and
  no coverage gap. The reader role must grant `RESOURCES` plus `ADAPTER_RESOURCES`
  exactly, and still never `secrets` or `nodes/proxy` (`nodes` itself came with D37, below).
  Three new checks, `K8S-OCP-01..03`.
- **The cluster fleet (2026-11-26).** The Clusters screen and the nodes read (D37).
  - **Reads:** `nodes` joins `k8s_source.RESOURCES` (`list nodes`, granted in
    `deploy/kubernetes/overwatch-reader.yaml`); `nodes/proxy`, `/log`, `/stats` and
    `/metrics` stay forbidden (`tests/test_k8s_plugin.py`, which allows `nodes` only while
    D37 is TAKEN). The EKS path names its own reads and is unchanged.
  - **Inventory** (`engine/k8s_inventory.py`, stored as `cluster_inventory` with the scan):
    namespaces and workloads (a pod's controlling owner; a ReplicaSet named
    `<name>-<pod-template-hash>` is shown as Deployment `<name>`, marked `inferred_from`,
    per Kubernetes' documented naming), each with the FAIL results that name it by
    `k8s:{uid}:{ns}:{Kind}:{name}`; nodes as counts only (Ready True/False/Unknown,
    `spec.unschedulable`, `status.nodeInfo.kubeletVersion`). An unread list is None in
    `counts` with its reason in `gaps`.
  - **Hub:** `GET /org/clusters?window_hours=24|168|720` (stale after twice the cadence,
    or seven days when manual; alerts are `cdr_detections` last seen in the window;
    policies are the scan's KubeArmor proposals, audit mode, `applied: 0`; admission
    decisions are not joined: they are kept under the webhook's own label),
    `GET /org/clusters/namespaces` and `/workloads` (with `not_inventoried`).
  - **Console:** `routes/Clusters.tsx` (`lib/clusters.ts`): three tabs, a label filter,
    scan and cadence for selected clusters with each outcome listed.
  - **Not yet:** admission decisions per connected cluster. Node identity is built, see
    "Node identity" above.
- **A cluster's detail page and workload hygiene (2026-11-26).**
  - **Checks** (`engine/k8s_checks.py`, section `K8S-WORKLOAD`, over app-namespace pods,
    no new read): `K8S-WL-01` no readiness probe, `-02` no liveness probe (containers
    only: init containers may not have probes), `-03` image by `:latest` or no tag
    (MEDIUM; a digest or another tag passes, `mutable_image`), `-04` writable root
    filesystem, `-05` no CPU limit, `-06` no memory limit, `-07` a pod with no owner
    reference. Field names are Kubernetes' Pod reference. No CIS or STIG number is
    claimed. Adding them lowers a cluster's posture score on its next scan.
  - **Hub:** `GET /scopes/{uid}/cluster?window_hours=` (`cluster_detail`): the row of
    `/org/clusters` (`_cluster_row`, shared), the hygiene tiles, each framework the
    mapping holds with its denominator (`CIS-K8S`, `DISA-STIG-K8S`: mapped = failing +
    passing + not evaluated + not established + nothing to judge + not in this scan),
    detections in the window, the runner, the proposed policies, the inventory and the
    connection's history, all from ONE stored scan stamped `as_of`. Another kind of
    scope answers `applies: false`.
  - **Console:** `/clusters/:uid` (`routes/ClusterDetail.tsx`, `lib/clusterDetail.ts`):
    Overview, Findings, Attack Paths, Workloads, Namespaces, Compliance, Runtime and
    History; a stale cluster's banner says "these figures are as of <date>".
    `lib/scopes.SCOPE_AWARE_PREFIXES` lets the gate pass `/clusters/<uid>`.
