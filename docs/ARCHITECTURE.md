# Architecture — the layers

Before this split, all 109 python modules were in the repository root, with
no packages (68,433 lines). They became three packages. The boundary between
them is a real dependency rule, not only a way to sort files. A fourth package,
`providers/`, was added for the multi-cloud plugins (`docs/MULTICLOUD_ROADMAP.md` §4.1).

```
hub/        the hosted platform: API, auth, workspaces, connectors
  |
  v
providers/  one plugin per cloud (aws_plugin today; azure_*, gcp_*, oracle_*, ali_* next)
  |
  v
engine/     scanning: collection, checks, correlation, scoring
  |
  v
store/      persistence: backend, schema, dialect
```

**The rule: dependencies point downward only.** `hub/` may import `providers/`,
`engine/` and `store/`. `providers/` may import `engine/` and `store/`, and never
another provider. `engine/` may import `store/`. `store/` imports nothing above it.
There are **zero** exceptions. `tests/test_layering.py` fails if one appears, so the
rule is checked by a test and is not only written down.

**How a scan reaches a provider.** The hub never chooses its code path by cloud. It
gives the scope being scanned to `engine/cnapp_provider.ProviderRegistry.for_scope`,
which reads the provider from the scope uid (`engine/cnapp_ref.py`). For a 12-digit
account it gets the AWS plugin. It refuses a scope whose provider has no plugin. It
does not scan that scope as AWS. A cloud's official SDK may be imported only by that
cloud's own `providers/` modules (D15, `docs/DECISIONS.md`).

**Neutral modules with historical `aws_` names.** The "no rename" rule keeps these
names even though nothing in them is AWS-specific: `aws_graph`, `aws_state`,
`aws_kra`, `aws_sla`, `aws_trend`, `aws_riskscore`, `aws_copilot`, `aws_vex`,
`aws_sbom_diff`, `aws_vulndb` and `aws_checkdef`. `aws_checkdef` declares checks for every
cloud, each validated by its provider's id prefix, CLI and read grammar. New neutral
modules are `cnapp_*`.

**Where each cloud's estate is stored (schema v27).** An AWS account stays in `accounts`,
with its own onboarding lifecycle. Every other cloud's connections and scopes are in
`cloud_connections`, `scopes`, `scope_closure` and `workspace_scopes`
(`hub/cnapp_scopes.py`). `PlatformService.list_scopes` presents both as one set, so the
hub never holds two records of an AWS account.

**The decisions every cloud shares.** Three verdicts could easily be wrong in a small,
different way in each cloud. So each verdict is made once, in a neutral engine module.
Each provider only maps its own policies or network onto that engine's inputs:

| Verdict | Engine | What the provider supplies | AWS today |
|---|---|---|---|
| Is this attack path real, and what is it worth? | `cnapp_correlate` (vocabulary from `cnapp_kinds`) | its node and edge kinds | the estate view; per-account scans keep the frozen `aws_correlate` |
| Does this principal really hold this capability? | `cnapp_access.decide` | its policy chain as layers | `aws_effperm.pivot_layers` |
| Is this reachable from the internet? | `cnapp_exposure.evaluate` | its network gates | `aws_exposure.exposure_gates` |

**The contracts each provider fills in.** Two more things are stated once and filled in per
cloud:

| Contract | Module | What the provider supplies | AWS today |
|---|---|---|---|
| A detection | `cnapp_signals.Detection`, its source registered in `SOURCES` | its native signals, normalised | every AWS normaliser; `aws_cdr.NormalizedDetection` is the same class |
| Where it is reached | `cnapp_endpoints` | its hosts per sovereign environment, which also generate NETWORK.md's multi-cloud section | not listed: botocore resolves AWS endpoints |

A connection's `credential_ref` must use a scheme the hub's own secret backend resolves
(`cnapp_secrets.BACKEND_SCHEMES`), so the hub never stores a reference it cannot read.

**How the Azure plugin is built** (Phase 1), as the pattern later providers follow:
`providers/azure_client.py` is the only file that builds an SDK client, and turns every
response into a `cnapp_collect` outcome (a page, `ReadDenied` or `ReadThrottled`).
`engine/azure_inventory.py` collects a JSON-able `Snapshot` with every gap named, and
`engine/azure_checks.py` evaluates checks over the snapshot alone. Because the checks
read only the snapshot, a recorded one replays offline.

**Every provider plugin passes one conformance suite** (`tests/_plugin_conformance.py`).
Its three properties are: every call is a read; with every read refused, nothing is
reported as PASS; and a listing split across two pages gives the same results as one
page. Each provider brings a harness that runs its plugin against a fake of its cloud.
AWS runs it over the golden estates.

## Why store/ is its own layer

`aws_state`, `aws_state_dialect` and `cnapp_backend` import each other in a cycle:

```
aws_state         -> cnapp_backend
cnapp_backend     -> aws_state, aws_state_dialect
aws_state_dialect -> aws_state
```

They are one unit. `aws_state` is imported by 8 hub modules and 4 engine
modules, so it belongs to neither side. It already delays its `cnapp_backend`
imports into function bodies. That shows this cycle was worked around once
before. Putting the three modules in `engine/` or `hub/` would have placed a
circular dependency across a package boundary. That is worse than the flat
root it replaced.

## Placement follows dependencies, not filenames

Three modules are in the package that their imports require, not the package
that their prefix suggests:

| module | package | why |
|---|---|---|
| `aws_registry_connectors` | `hub/` | imports `cnapp_onboarding`; used only by `cnapp_service`. In `engine/` it would be the only remaining import that goes from engine up to hub. |
| `aws_registry_kinds` | `hub/` | the named registry kinds and the include/exclude pattern compiler (P0.7); used only by `aws_registry_connectors`, so it is placed beside it. |
| `compliance_crosswalk` | `engine/` | no prefix at all; a leaf crosswalk loader with no layer of its own. |

The `aws_`/`cnapp_` prefixes are historical. Where a name and its package
disagree, **the package is correct**. The package is checked. The prefix is not.

## Imports

Modules are imported through their package. The code that uses them is unchanged:

```python
from engine import aws_correlate      # then aws_correlate.build_graph(...)
from store import aws_state
from hub.cnapp_api import Principal
```

The uvicorn entry point is `hub.cnapp_server:create_app_from_env`.

## Running the CLIs

Modules are packages now, so running a script by its file path no longer
works. That puts `engine/` on `sys.path` instead of the repository root, and
`from engine import
...` then fails. Use `-m` from the repository root:

```bash
python -m engine.aws_live_scanner --help
python -m engine.aws_offline_scanner --help
python -m hub.cnapp_mcp
```
