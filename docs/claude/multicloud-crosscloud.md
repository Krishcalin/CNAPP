# Multi-cloud: the cross-cloud stitcher

Moved out of `CLAUDE.md`. `CLAUDE.md` holds the rules every task needs.

- **Phase 2, cross-cloud slice 1 (the stitcher):** done, on branch
  `feat/phase2-crosscloud-stitcher`. `engine/cnapp_stitch.py` draws the edges between
  clouds. Each edge goes from what can mint a token to what accepts it.
  - **The trust is read from the ACCEPTING cloud** (decision #6). That means a role's trust
    policy, a federated credential or a workload identity pool provider. It is never read
    from a pod annotation or a workflow file.
  - **Exact is proven. Unevaluated is CONDITIONED. An unconnected issuer is an OPEN TRUST
    BOUNDARY.** An open trust boundary is not established: it is never a path and never
    clean. Never weaken these to make a path appear.
  - **A public issuer is one shared `FederatedSubject` node per (issuer, subject).** Only a
    trust admitting ANY subject makes it internet-exposed. A trust may be pinned by a test
    the stitcher does not evaluate (an attribute condition). Such a trust draws NO edge,
    because the recommended configuration must not read as an internet path.
  - **To stitch a new kind of trust:**
    1. State its facts on the provider's graph node.
    2. Add the reader to `cnapp_stitch.trusts` or `token_sources`.
    3. Add the real-builder check to `tests/test_cnapp_stitch_facts.py`.
    4. Plant a shape and a decoy in `tests/_synthetic_crosscloud.py`.

    `FederatedSubject`'s provider is `"federation"`, not `"shared"`, because the AWS
    vocabulary must stay the frozen constants.
  - **AWS federation facts: ON everywhere since contract v2.**
    - Four places record them: the scanner, the CLI, the plugin contract and the hub.
      `--no-federation-facts` turns them off in the CLI. `CNAPP_AWS_FEDERATION_FACTS=0`
      turns them off in the hub, and the worker obeys the hub's switch.
    - They are one additive prop on role nodes. No finding or score changed.
    - The hub had them on since the owner's delegation of 2026-11-17. Contract v2
      (decision #7) turned them on in the scanner and regenerated the goldens.
    - Without them an AWS graph carries no `federated_trusts`. The stitcher then knows
      only IAMPE-23's class. It draws an "open" trust CONDITIONED when the trust carries
      any condition, and it names the account in the view's coverage.
  - **An AWS trust policy is read the way AWS evaluates it** (`cnapp_stitch.aws_trust_facts`):
    - tests in one statement are ANDed;
    - any Deny conditions every trust of the role;
    - `NotAction` is not an allow;
    - an action is a pattern, and a pattern is `StringLike` (`cnapp_stitch.like`: `*` and
      `?` only, never `fnmatch`).

    `parse_trust_policy` states `not_action` / `not_principal` only when present.
  - **A shared subject's kind is part of its node id** (`subject_node(issuer, subject,
    kind)`). A literal `"*"` subject is never the "any tenant" node.
  - The adversarial review's 15 findings are pinned as `test_r<N>_...` in
    `tests/test_cnapp_stitch.py` and `tests/test_cross_cloud_stitch_hub.py`.
  - **The hub's cross-cloud view joins AWS accounts too**, per workspace, never across.
    `cnapp_service.ESTATE_VIEW` is part of the estate fingerprint. Raise it when a view
    reads more.
  - The Kubernetes → Azure edge stays in `engine/cnapp_join`, which decides the audience
    per pod. The stitcher calls it.
  - **Not yet:** per-source subject narrowing on a Google pool member, SAML trusts, and a
    console screen.
- **Phase 2, cross-cloud slice 2 (the shared identity provider):** done, on the same
  branch. `cnapp_stitch.stitch_groups` follows one Entra group into AWS (Identity Center)
  and Google Cloud (workforce pools) and reports what it reaches per cloud
  (`shared_groups`).
  - **The join is an EQUALITY.** A group is joined only when the id the other cloud stores
    equals the object id of a group a connected directory read. Nothing documents that a
    provisioned id IS an object id (roadmap §13), so never assume it, and never read an
    external id's `Issuer`.
  - **Only people pass through a group.** `azure_graph._group_nodes` draws a member edge
    from a user only. Never draw one from a managed identity or a service principal. That
    would send every exposed workload in the group into AWS and Google Cloud.
  - **A group is a row, not a path.** Nothing exposes a person. `providers` is what is
    proven. `providers_conditioned` and `undetermined` are kept apart from it. An
    undecided role is never "reaches nothing".
  - **Identity Center collection is ON since contract v2.** `--no-identity-center` and
    `CNAPP_AWS_IDENTITY_CENTER=0` turn it off. It is three read calls and new nodes, in
    the management or delegated-administrator account. Other accounts have no instance.
    Its node ids carry the scanning account, and `IdentityCenterInstance` says what was
    read. A refusal is recorded under `SSO-00`, never `SSO-01`. A throttle is a failed
    read, not a missing grant.
  - **`cnapp_stitch.is_sso_role`** requires the reserved path AND the sixteen-hex suffix.
    A role that only has a name like Identity Center's is not its role.
  - A new AWS read needs a grant in BOTH `deploy/cnapp-scanner-role.yaml` and
    `deploy/terraform/scanner-role/main.tf`, then
    `python scripts/gen_call_surface.py --update`. Hold a client in a variable before
    calling it, because the deriver does not see `self._client("x").op`.
  - The second review's findings are pinned as `test_r2_<N>_...`.

- **Phase 2 remainder:** done in part, on branch `feat/phase2-remainder`. It has five
  slices. The roadmap's progress block says what each still leaves out.
  - **Cross-cloud console screen:** `routes/CrossCloud.tsx` + `lib/crosscloud.ts`. A node's
    cloud is the one the hub states (`nodes` in the view, `cnapp_stitch.node_rows`). It is
    never guessed from an id. `/cross-cloud` is in `SCOPE_AWARE_ROUTES` because it is the
    same under every scope. Raise `ESTATE_VIEW` when the view reads more (it is 7). The
    view names the connected accounts and scopes with no stored scan
    (`scopes_without_scan`, set in `PlatformService.estate`), and `coverage.complete` is
    false while there are any: the screen says "Every connected scope was joined" only of
    the connected ones.
  - **A cluster's node and the instance it is (2026-11-29):** `cnapp_stitch.stitch_nodes`.
    - **The join is an EQUALITY** on what the node's `spec.providerID` names
      (`engine/k8s_nodes`, see `multicloud-kubernetes.md`): an EC2 instance id, a Compute
      Engine project, zone and name, or an Azure virtual machine id, compared ignoring case.
    - **It draws `KubeNode -ATTACHED_TO-> instance`** only when the union holds that
      instance. The instance's own identity is whatever that cloud's scan drew from it.
      No edge runs from the instance back into the cluster.
    - **A missing other side is a row, never an edge.** The view's `node_links` lists
      every node as `joined`, `unresolved`, `undetermined` or `no_instance`, with the
      reason. `node_link_counts` counts every node before the list is cut at 200.
    - **The field is the cluster's own claim.** When nodes of more than one cluster name
      one instance, every such edge is conditioned. An instance id that two connected
      accounts hold joins neither.
    - **What is rarely joined today:**
      - AWS: the scan draws an instance's profile only for an internet-exposed instance.
        A private node is `unresolved`, or joined with no identity.
      - Azure: the inventory reads virtual machines, not scale sets. A scale set node is
        `unresolved` and says so.
    - The console does not show `node_links` yet. A path through a node is drawn like
      any other path.
- **Contract v2 (decision #7, 2026-11-24):** AWS output changed on purpose, in one release.
  - **Federation facts and Identity Center are on by default** (see above).
  - **EKS nodes name their twin.**
    - The EKS path reads the cluster's kube-system UID from the namespaces KSPM already
      lists. It records `cluster_uid` and `alias_of` on each Kubernetes node it keys on
      the cluster ARN. These are props only. The account's own graph and paths are
      unchanged.
    - `cnapp_stitch.merge_aliases` moves every edge of such a node onto its twin when the
      union holds the twin with the same kind. The view lists the joins as `eks_aliases`.
      A twin the union lacks changes nothing.
    - The ids come from `k8s_source.node_id` / `admin_node_id`, which `k8s_kiem` uses too.
    - Check-id aliases (`KSPM-*`/`KIEM-*` to `K8S-*`) are NOT done. Each pair must first
      be shown to test the same thing.
  - **The four provider fields** are `provider`, `environment`, `scope_uid` and
    `scope_path`.
    - They are stored with every scan (`cnapp_worker._scope_fields`).
    - `cnapp_api`'s middleware adds them to every `/accounts/{account_id}` GET that
      answers a JSON object (`PlatformService.scope_fields`). An array answer keeps its
      shape and carries none.
    - An AWS account's environment is its partition and its path is itself, because the
      hub stores no AWS organization tree.
    - `tests/test_contract_v2.py` walks every route.
  - **Every array route has an object twin under `/scopes/{uid}/`** (the owner's option C,
    2026-11-24).
    - The twin holds the four fields, `scanned` and `items`, where `items` is exactly the
      `/accounts` array (`PlatformService.scope_items`, `cnapp_api._scope_list`).
    - There are thirteen new routes (components, ingest/docs, issues, license-findings,
      registry/images and /repos, sast, sbom/snapshots and /subjects, trend, vex, vulns,
      workflow/actions).
    - `/scopes/{uid}/detections` and `/incidents` answer the object with `?envelope=1` and
      the array without it.
    - Every `/scopes` view head (`_scope_head`) carries all four fields.
    - A twin whose store the hub lacks is a 503, never an empty list.
    - A new `/accounts` array route without a twin fails
      `test_the_twins_cover_every_array_route_the_walk_finds`.
