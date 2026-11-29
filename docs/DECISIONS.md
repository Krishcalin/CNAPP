# MonitorCloud — product decisions

The AI-CNAPP roadmap flagged some decisions as *"the decisions only you can make"*. This
file records each one with its answer, its reasoning and the test that keeps the answer
true, where such a test exists.

**Why this file exists.** A decision that is recorded only in a conversation gets argued
again. Worse, code that nobody checked against it can contradict it. D4 said it plainly:
*answer it in writing now, because it will be asked in every bake-off.* Several of these
answers are also **sales artifacts**. A sovereign buyer's security review asks exactly
these questions. "We decided that deliberately, here is the test that enforces it" is
a different answer from "we haven't done that yet."

Where a decision has a testable consequence, `tests/test_decisions.py` enforces it. Text
that no test guards stops being true over time. That is the main lesson of this codebase's
Phase 0.

> There is no D5. The roadmap numbers D1–D4, D6, D7.

---

## Status at a glance

| | Decision | Answer | Enforced by |
|---|---|---|---|
| **D1** | The IAM policy label | **Taken** — publish the additive read-only policy | `tests/test_perm_ledger.py` |
| **D2** | Does customer prompt text enter the graph? | **No** | Section F, `tests/test_zero_telemetry.py` |
| **D3** | Reverse the xBOM skip for CBOM only | **Built** — `--cbom` | `tests/test_cbom.py` |
| **D4** | Do we cross read-only for AI red teaming? | **Out of scope** | `tests/test_decisions.py` |
| **D6** | The MCP client boundary | **Taken** — ship it enforced | Section G, `tests/test_mcp.py` |
| **D7** | The Guardrail sibling dependency | **Decoupled** | `tests/test_decisions.py` |
| **D11** | Does auto-fix end the read-only guarantee? | **Taken** — governance built, execution withheld | `tests/test_decisions_d11_d13.py` |
| **D12** | Widen the egress allowlist for SIEM forwarding? | **No** — no widening is needed | `tests/test_decisions_d11_d13.py` |
| **D13** | Build the inbound connectors vendor-neutral? | **Taken** — yes, per the shipped precedent | `tests/test_decisions_d11_d13.py` |
| **D15** | How does MonitorCloud talk to non-AWS clouds? | **Taken** — the official SDKs, confined per provider | Section B2, `tests/test_zero_telemetry.py` |
| **D16** | One hub per sovereign partition, or one for all? | **Taken** — one hub serves commercial, US Gov and China tenants | `tests/test_decisions.py` |
| **D24** | SAML 2.0 needs an XML-signature library: add one, or stay OIDC-only? | **Open** — OIDC built; SAML refused until decided | `tests/test_sso.py` (`sso_idp.protocol` admits `oidc` only) |
| **D25** | Ship the AGPL `dissect` filesystem readers in the hub? | **Open** — owner's call; stdlib readers shipped meanwhile | `tests/test_decisions.py` |
| **D26** | How does a program (CLI, IDE, CI) authenticate to the hub? | **Open** — the hub mints no API token; `overwatchctl` uses what each auth mode already accepts | `tests/test_ctl.py` |
| **D27** | Publish the runner image and the CI wrappers under a MonitorCloud name? | **Open** — owner's call; every wrapper takes the customer's own image meanwhile | `tests/test_decisions.py`, `tests/test_ci_wrappers.py` |
| **D28** | Host CIS from a snapshot: what may a disk image claim, and which editions to map? | **Taken** for Amazon Linux 2 (`COVERED`, or `CONFIGURED` on disk, never a runtime claim); Ubuntu and RHEL deferred until their numbering is verified | `tests/test_cis_al2_fs.py`, `tests/test_cis_al2.py` |
| **D29** | Publish a MonitorCloud GitHub App (and GitLab / Bitbucket apps)? | **Open** — owner's call; each workspace registers its own app and tokens meanwhile | `tests/test_decisions.py`, `tests/test_scm_hub.py` |
| **D30** | Keyless (Sigstore / Fulcio) build attestations: verify them in the hub, or configured keys only? | **Open** — keys only; keyless recorded UNVERIFIED and said so | `tests/test_attest.py` (`test_a_keyless_bundle_is_unverified_and_says_why`) |
| **D31** | May the hub PULL findings from a commercial code scanner's API? | **Taken** for SonarQube and Snyk, through the existing connector seam, off by default; Checkmarx, Veracode and Fortify by their SARIF only | `tests/test_scanner_pull.py`, `tests/test_scanner_ingest.py`, `tests/test_zero_telemetry.py` |
| **D32** | May the in-cluster runner connect to the customer's services and read a node's files? | **Taken** — yes, from inside their cluster, bounded; the node scan opt-in | Section H, `tests/test_zero_telemetry.py`; `tests/test_cluster_runner.py` |
| **D33** | May the hub pull threat intelligence from MISP feeds and an OpenCTI platform? | **Taken** — yes, opt-in, the operator's own sources, through the existing fetch seam | `tests/test_threatfeed.py`; `tests/test_zero_telemetry.py` (unchanged) |
| **D20** | Active testing: DAST and AI red teaming? | **No** — D4 stands; results the customer runs are ingested | `tests/test_decisions.py` |
| **D34** | May MonitorCloud resolve the customer's DNS names (passive lookups)? | **No** — the outward view is record-only | `tests/test_decisions.py` |
| **D35** | Widen the Kubernetes reader to Services and Ingresses? | **Taken** — yes, `get`/`list` only, for the attack surface | `tests/test_k8s_plugin.py`, `tests/test_k8s_outward.py` |
| **D36** | May the Oracle Cloud reader hold `use network-security-groups`? | **Open** — owner's call; network security group rules are not read meanwhile, and the guide says so | `tests/test_oracle.py` |

None of these decisions left the product in a broken or dishonest state while they were
open. D2 and D4 were questions about whether to *add* something, and the answer to each
keeps what the product already does. D3 was the one where adding was the right
answer, and it was built, not deferred.

**D11–D13 arrived with the Phase II SRS (`OW2-SRS-001 v0.1`) and are now answered.**
Two of the three did not need the decision they appeared to need. D12 needed no decision
once the existing connector plane was read properly. D13 was an architecture choice with
two shipped precedents, not a risk to accept. Only D11 was a real judgement call.
Answering it forced a correction to how this product describes itself. See below.

---

## D1 · The IAM policy label — **TAKEN**

*Publish the additive read-only AI policy and stop claiming "ViewOnlyAccess exactly", or
keep the label and accept that the AI pillar silently returns AccessDenied-degraded
results on every account using the documented role.*

**Answer: publish the additive policy.** Taken in slice 1.2 and extended in 2.1 and 2.2.

The promise that had to stay true is **read-only-of-CONFIG**, and the additive policy keeps
it. Every action in it is `Get`/`List`/`Describe`-shaped, and a test asserts that.
The per-action ledger (`aws_perm_ledger.py`) is what makes the request something we can
sell, and not a policy expansion. For each action it states what the action gives,
and which findings you lose by declining it.

The gap has grown three times since: 3 → 4 → 13 → 15 actions. Each growth was
computed from the policy documents, not estimated. That is the purpose of the ledger.
The original estimate for this decision was "~25 actions", and the measured answer was
three.

---

## D2 · Does customer prompt text ever enter the graph? — **NO**

*Nothing in the charter forbids it — self-hosted, nothing leaves — but it is a serious
data-handling escalation for a product sold on zero-telemetry, and it crosses the
config/data line the CloudFormation names explicitly.*

**Answer: no.** MonitorCloud does not read prompt or completion content. This is now a
deliberate answer, not a feature we had not built yet.

**Why.** The target market is the sovereign, air-gapped and regulated estate. For that
buyer the current security review is *one line*: the scanner reads configuration, never
workload data, and the CloudFormation says so explicitly. Reading prompt text turns that
one line into a data-processing agreement. A one-day approval becomes a six-week one. The
capability would also duplicate what a runtime guardrail does better. The detection
value we actually want (LLMjacking, control tampering) is already delivered by `AITHR-01`
and `AITHR-02` from **CloudTrail management events alone**, with no content and no new
permission.

**What enforces it.** Section F of `tests/test_zero_telemetry.py`. It was added in slice
0.1 because the guard test proved we did not *send* data, but said nothing about
what we *absorb*. It rejects any ingest module that reads conversation-content keys.
It is proven to fire against a fixture that was poisoned on purpose.

**Reversing this is possible and the conditions are known.** If it is ever reversed:
opt-in per workspace, `FLOW-00` shape only, hashed by default, and **the guard test ships
before the capability**, not after.

---

## D3 · Reverse the xBOM skip for CBOM only — **BUILT**

*EO 14412 has dated deadlines, a FAR rule in flight, and a buyer segment identical to our
wedge.*

**Answer: reversed for cryptography only. Built and shipped** as `aws_cbom.py`, emitted on
`--cbom FILE`.

**Why it was worth building, and why it was cheap.** The regulatory driver and the
operational question are the same: *which of this estate's cryptography does a quantum
computer break*. Nobody can migrate what they have not listed. The cost was small
because the scanner **already reads the material** for other checks:
`kms.describe_key` for KMS-02/03/04, `acm.describe_certificate` for ACM-01..05,
`elb.describe_listeners` for ELB-02/03. The CBOM adds **no API call and no IAM
permission**. It is those responses put into a format that a regulator and a migration
team both recognise. A test pins that. If a future edit adds a dedicated fetch, the test
reminds the author that the decision was approved on that basis.

**It is an inventory, not a verdict.** RSA-2048 and P-256 are the correct choice today and
the wrong choice eventually. They are not misconfigurations. A tool that reported them
as failures would teach operators to ignore the category. So there are no check IDs, no
severity and no posture-score impact. There is a document plus `quantum_exposure()`, which
gives the count and the names, so a migration can be planned against a date the customer
chooses.

**CycloneDX 1.6**, because `cryptoProperties` does not exist before it. The rest of the
product emits 1.5 and that stays correct for those documents.

**The document states its own scope limit.** An agentless scan cannot see cryptography
inside a workload. So `metadata.properties` says so explicitly. It does not imply
completeness by leaving this out.

**AIBOM / HBOM / QBOM stay skipped.** No regulator mandates them. Building a bill of
materials that nobody is required to produce adds scope without a need.

---

## D4 · Do we ever cross read-only for AI red teaming? — **NO, AND OUT OF SCOPE**

*Answer it in writing now, because it will be asked in every bake-off.*

**Answer: no. It is a declared non-goal, not an unbuilt feature.**
MonitorCloud will not perform active adversarial probing of a customer's models, agents or
guardrails, in either of its forms: probing live endpoints, or driving the customer's own
tool-executing agent. Not behind a flag, not opt-in, not "in a sandbox account".

See **Declared non-goals** below for the scope statement that answers a bake-off question.

**Why. There are four independent reasons, and any one of them is enough:**

1. **It spends the customer's money.** Adversarial probing is inference, and inference is
   billed. A security tool that creates an unlimited bill on the estate it is auditing is
   a different product with a different contract.
2. **In the customer's own telemetry it looks the same as an attack.** The
   CloudTrail signature of a red-team probe is the CloudTrail signature of LLMjacking.
   We know that signature precisely, because `AITHR-01` is the rule that detects it. We
   would be generating the exact events that our own detection is built to alert on.
3. **It can trigger the provider's detections.** GuardDuty and the model providers' own
   abuse systems do not know our probe is authorised.
4. **The engine is not the product.** garak is Apache-licensed. Building this gives us a
   scheduler and a report. It does not make the product different from others.

**What we say instead, and it is a stronger answer:** the question "can this agent be made
to do something harmful" is answered by **toxic flow**, which traces what the execution
role actually reaches, plus **graph-proven exploitability**, plus **pen-test ingest** for
customers who do run adversarial exercises. That answer still holds when a customer asks
"and what did it cost me to find out?"

**What enforces it.** `tests/test_decisions.py` asserts that no module invokes a model,
agent or guardrail, and that every action in the permission ledger is read-shaped.

---

## D8 · Do we read the vectors themselves? — **NO**

*Slice 4.2 audits the RAG vector store. `s3vectors` exposes `ListVectors` and
`GetVectors`; `aoss` exposes an index API. Do we use them?*

**Answer: no. The roadmap's "boundary" label for 4.2 was wrong. The reason is not that
the crossing is hard. The reason is that almost nothing needs it.**

The verification came first. Every security question worth asking about a RAG store
can be answered from configuration:

| Question | Answered by | Class |
|---|---|---|
| Is the corpus endpoint reachable from the internet? | `aoss:GetSecurityPolicy` (network) | config |
| Who may retrieve from it? | `aoss:GetAccessPolicy` (data) | config |
| Is it on a key the customer can revoke? | `aoss:BatchGetCollection.kmsKeyArn` | config |
| Is the S3 Vectors bucket exposed? | `s3vectors:GetVectorBucketPolicy` | config |
| Is that bucket on a customer key? | `s3vectors:GetVectorBucket` | config |
| **What is actually in the corpus?** | **`GetVectors` / `ListVectors`** | **data** |

Only the last row crosses. What it returns is embeddings: vectors computed from the
customer's documents, which can be partly inverted back toward them. That is the
escalation that **D2** declined for prompt text, and the same argument applies without
change. A security product that ingests the corpus it is auditing has become a second copy
of the thing at risk. If MonitorCloud were breached, the attacker could then also reach
the customer's document set.

**What we do instead.** The same thing `MCP-04` does with the MCP tool list: state openly
what the check does not see. Every `VEC-*` finding carries
`aws_vectorstore.CONTENTS_NOT_READ`: *"this check reads configuration only and does NOT
read the stored vectors"*. A vector-store finding that says nothing about contents reads
as *contents checked, contents clean*. That is a false pass. It comes from leaving
something out, not from stating something.

**What this costs.** MonitorCloud cannot tell you whether a corpus contains regulated data,
and cannot classify a vector store the way `DSPM-01` classifies an S3 bucket. That is a
real gap. It is named, not hidden. What we offer in its place is that
`VEC-01/02/03` tell you who can *reach* and *read* the corpus, which is the question that
decides whether the contents matter.

**The consequence for the IAM ask.** The additive policy contains nine `aoss:` and
`s3vectors:` actions, all `Get`/`List`/`BatchGet` of configuration. `s3vectors:GetVectors`
and `s3vectors:ListVectors` are absent and always will be. A test asserts the module
never names them in executable code.

## D9 · Do we detect third-party AI SaaS from flow logs? — **NO**

*Slice 4.4 specified "one CloudTrail query, one flow-log query". The flow-log query was
meant to catch employees using hosted assistants. Do we build it?*

**Answer: no. The CloudTrail half ships as specified. The flow-log half is refused and
replaced with the config-only question behind it.**

**Why it cannot work from where the scanner sits.** VPC flow logs record IP addresses, not
hostnames. Detecting `api.openai.com` therefore means matching against a provider IP
allowlist, and:

| | |
|---|---|
| the major providers front their APIs with | Cloudflare and Fastly **shared** ranges |
| so an address match fires on | every CDN-fronted site in the estate |
| and providers rotate addresses | continuously, without any warning |
| so a miss looks exactly like | a clean result |

That last row is the reason to refuse it. It is the same objection slice **3.2** raised
against shipping injection phrasings for tool-description poisoning: *a detection product
whose every miss reads as a clean bill of health, and whose every over-match teaches
operators to skip the category*. Refusing it once has no value if the next slice does
it.

**What ships instead.** `SHAI-03` asks the config-only question behind it: does Bedrock
traffic have a **governed path** at all? A VPC with no Bedrock interface endpoint reaches
Bedrock over NAT or an internet gateway, where no VPC endpoint policy can limit which
models are reachable. That is a real control gap. It can be read from
`ec2:DescribeVpcEndpoints`, and it does not depend on a rule that produces false
positives.

**And the gap is declared, not implied.** `SHAI-00` states, on every scan, that
third-party hosted assistants are not detectable from an AWS account and that answering
that question needs an egress proxy or a CASB. A reader who sees a shadow-AI section with
no mention of hosted assistants will otherwise assume they were covered. That is the same
false pass by omission that `MCP-04` and `VEC-*` exist to prevent.

**What this costs.** MonitorCloud does not answer the shadow-AI question most organizations
ask first. That is a real limit. It is named here, and not hidden behind a rule that
would appear to answer it.

## D10 · Do we read model artifacts? — **YES, OPT-IN, IN THE FLOW-00 SHAPE**

*Slice 4.6 scans model artifacts for pickle deserialization payloads. That needs
`s3:GetObject`. The roadmap labelled it "crossing · D2". Does it ship?*

**Answer: the config half ships in-charter and always on. The artifact read ships opt-in,
behind its own named policy. And the roadmap's label was imprecise.**

**It is a crossing, but not D2's.** D2 concerns *prompt and completion content*: what
users typed and what models replied. A model artifact is neither. The actual crossing is
the **`s3:GetObject` action class**. `deploy/cnapp-scanner-role.yaml` already documents
that class as deliberately excluded from the role, and VPC flow-log content reads
crossed it first in **FLOW-00**. So this follows the shape FLOW-00 established and does
not invent one. The permission ledger's own guard enforced it: the additive policy
test names `s3:GetObject` as belonging to "the separate opt-in blocks", and rejected the
first attempt to put `MART-04` in the always-on ask.

**Why the crossing is worth offering at all.** A serialized model is not data. Pickle
encodes instructions, and `REDUCE` calls whatever the stream names. So loading an artifact
executes code that holds the loader's credentials. In a SageMaker endpoint, that is the
execution role. The config half shows that somebody *could* replace the artifact. Only
reading it shows that somebody *did*.

**Why it is safe to offer.** The scan **never unpickles**:

| | |
|---|---|
| parser | `pickletools.genops`, which walks opcodes without running them |
| verified by | a test that pickles a payload opening a file, scans it, and asserts the file does not exist |
| enforced by | a test asserting `pickle.load`, `torch.load` and `joblib.load` never appear in executable code |
| read bound | 8 MB, ranged; a truncated stream is reported as truncated, never as clean |
| what is read | opcodes and the module/name pairs they reference — no tensor payload |

A scanner that unpickled an artifact to find out whether unpickling it is safe would
itself be the vulnerability, even though it is called a security tool.

**What restraint it ships with.** `EXECUTABLE` and `MALICIOUS` are separate verdicts.
Almost every real PyTorch checkpoint contains `REDUCE`, because that is how the format
rebuilds a tensor. So only a global with no explainable reason to be in a serialized model
gets the stronger word. A scanner that reports every model as malicious gets switched off.

**A correction worth recording.** The danger table was first written from memory and
listed `builtins.open`. Pickle **never** emits that pair, because `open` pickles as
`_io.open`. A table that looked correct would have missed the most common payload.
The table is now driven by observation, with a test that pickles each callable and
asserts the table names what CPython actually emits. `os.system` likewise pickles as
`posix.system` on Linux and `nt.system` on Windows. Both are listed because the
platform that matters is the artifact's, not the scanner's.

**P5.3 widened what reads the bytes, not the read.** The crossing is exactly as above:
one ranged `s3:GetObject` of at most 8 MB per artifact, behind `--scan-model-artifacts`
and the `CnappModelArtifactRead` policy, no new action and no new check id. What changed
is the reader. The bytes now go to `engine/cnapp_modelscan.py`. It reads pickle,
PyTorch (zip, legacy, tar), joblib, Keras, TensorFlow SavedModel, ONNX, safetensors,
GGUF and NumPy object arrays. It also reads the zip / gzip / tar that a SageMaker
`model.tar.gz` wraps them in. So the most common SageMaker artifact is no longer "could
not be parsed as a pickle stream". Three things in the table above changed, and each
became stricter:

| | before | now |
|---|---|---|
| parser | `pickletools.genops` | an own bounded opcode interpreter that models the stack and memo, checked opcode for opcode against `genops` and CPython's opcode table; `genops` reads only the operands an opcode carries, so it could not resolve a `STACK_GLOBAL` built from memoized or decoy strings, and the old tracker of "the last two strings" resolved `os.system` behind one decoy as `system.collections` |
| what earns a finding | a short danger table | the table plus whole modules, framework loaders and attribute traversal (`FAIL`), and any global outside the reconstructors a model needs (`WARN`, never clean) |
| a partial read | "scanned to 8 MB only" | the format says what it did not reach: a zip whose directory is past the read is walked from its local headers, and `ContentRange` supplies the real size |

What is still not read is stated, not implied: legacy Keras `.h5` (HDF5 is not parsed;
every one is NOT EVALUATED), TorchScript code, `.pbtxt`, GGUF v1, lz4, and joblib's
in-stream array bytes. The same module runs in the customer's CI as the overwatch-scan
runner's `model-scan` engine (`--models DIR`), where there is no crossing at all: the
customer scans their own files and posts SARIF to their own hub.

## Declared non-goals

Scope statements, not gaps. Each of these is something MonitorCloud will not build. It is
recorded here because "we have not done that" and "we will not do that, and here is why"
are different answers to the same bake-off question. Only one of them lets a buyer plan.

### AI red teaming — **out of scope** (D4)

Both forms, and the second is the more important one:

| | Why it is out |
|---|---|
| **Active probing of live model endpoints** | `InvokeModel` is not `List`/`Get`/`Describe`. It spends the customer's inference budget, and its CloudTrail signature is *identical* to LLMjacking. We would be generating the exact events that `AITHR-01` exists to alert on. |
| **Agentic red teaming** (driving the customer's tool-executing agent) | Causes real **writes**, through the customer's own agent, by its nature. An agent under test does not know the instruction is a drill, and the system it writes to does not know either. This is the highest-consequence item on the list. |

Not behind a flag, not opt-in, not "in a sandbox account". A flag would make it a
supported capability with a support burden and an incident path. To the customer, the
first outage caused by an authorised probe looks the same as the attack we were hired to
prevent.

**What we offer instead, and it is a better answer to the underlying question.** "Can this
agent be made to do something harmful?" is answered by **toxic flow**, which traces what
the execution role actually reaches, plus **graph-proven exploitability**, plus **pen-test
ingest** for customers who do run adversarial exercises and want the results correlated.
That answer still holds after the follow-up question, and a probe does not: *and what did
it cost me to find out?*

**Enforced by** `tests/test_decisions.py`, which walks the AST of every module and fails on
a call to `invoke_model`, `invoke_agent`, `converse`, `apply_guardrail`,
`retrieve_and_generate`, `invoke_endpoint` or `invoke_agent_runtime`. It separately
asserts every action in the permission ledger is read-shaped, because the first step across
this boundary would arrive in a policy document, not in code.

### Also out of scope

`AIBOM` / `HBOM` / `QBOM`: see D3. No regulator mandates them, and the CBOM reversal
covers cryptography only.

The AI-CNAPP roadmap's skip list carries further charter-breaking items: inline prompt
firewalling, eBPF/LSM enforcement and block mode, agent runtime sandboxing, native
auto-remediation writes, and EU AI Act risk-tier classification. Those are the roadmap's
recommendations and are **not** recorded as decisions here. Turning a recommendation into
a ruling that nobody made is how a scope document stops being worth reading. See
`docs/AI_CNAPP_ROADMAP.md` § *The skip list*.

---

## D6 · The MCP client boundary — **TAKEN**

*The server is inside the boundary; the client — Claude Code, Cursor — is not.*

**Answer: ship it, with the boundary enforced, not only advertised.** Taken in slice 1.5.

The roadmap proposed warnings inside the MCP tool descriptions. Those are read by the
*model*, not by the engineer editing a config file. That makes them a disclaimer, not a
boundary. So instead: the server **refuses to start** without an explicit
acknowledgement, identifiers are **redacted by default**, and every tool call is
**audited**.

The reasoning that made it possible to ship this at all: a scan already writes every
finding, ARN and account ID to a JSON report on disk. So an MCP server adds
**convenience**, not a new capability. What it adds is our name on the path. That is a
reason to shape it, not a reason to stay out.

**What enforces it.** Section G of `tests/test_zero_telemetry.py` and `tests/test_mcp.py`.
Section G's header states plainly what it *cannot* prove: that the client kept the data
inside the boundary. It says so because Sections A–F prove MonitorCloud sends nothing, and
a local stdio server passes every one of them easily while being the largest egress
decision in the product.

---

## D7 · The Guardrail sibling dependency — **DECOUPLED**

*The AIDR ingest plan assumes the sibling Guardrail exists and emits events.*

**Answer: no roadmap dependency on it. Verified, and now enforced.**

**Measured, not recalled**, in the sibling repo:

| | |
|---|---|
| commits | 11 |
| Python | 2,524 LOC |
| test files | 6 |
| Dockerfile | none |
| console entry point | none |
| release/publish workflow | none (a `ci.yml` exists — CI, not publishing) |

That is a promising prototype. It is not a platform that another product can depend on.
Treating it as one would make MonitorCloud's roadmap depend on a repo that
currently runs from a clone.

**The good news is that nothing depends on it.** MonitorCloud contains **zero** references
to it, and the AI detection already works without it: slice 1.3 (`aws_airules.py`) derives
LLMjacking and control-tampering detections from **CloudTrail management events**,
importing only `aws_cdr` and `aws_deepplane`. Slice 2.6 (GuardDuty AI Protection ingest)
likewise consumes an AWS-native source.

**The standing rule:** if the sibling is ever integrated, it is as *an optional detection
source behind the existing connector plane*. That is the same contract as any third-party
feed, and the same guard test applies to what it sends us. It is never a prerequisite for
a capability MonitorCloud claims.

**What enforces it.** `tests/test_decisions.py` asserts no import of, or reference to, the
sibling product.

---

## D11 · Does auto-fix end the read-only guarantee? — **TAKEN**

**Governance is built. Execution is withheld.**

**The ask.** `OW2-AR-010` through `OW2-AR-015` specify a controlled auto-fix catalogue:
approved actions only, blast-radius assessment, rollback, a separately credentialed
remediation role, and a global kill switch. `CON-04` requires that role be separate,
auditable and disableable.

### What this decision corrected about the product's own description

Answering it required checking what "read-only" actually means here, and the general
version is **false**. `aws_sidescan_ebs.py` calls `create_snapshot`, `detach_volume` and
`delete_snapshot`. `aws_graph_neptune_loader.py` writes to the operator's own S3 and
starts a Neptune loader job. A first draft of the guard asserted "MonitorCloud calls no
mutating AWS API". It failed immediately, and it was right to fail.

The rule the product actually keeps is narrower and more exact:

> **MonitorCloud mutates only resources it created. It never mutates a customer's.**

The side-scan tags everything it creates `cnapp:sidescan=<scan_id>` and its teardown is
provenance-guarded by `is_owned()`, so a customer's snapshot is never deleted. That guard
is what makes the narrow rule true, and not only an intention.

**Auto-fix would be the first time MonitorCloud mutates a customer resource.** That is the
boundary, and it is a clearer boundary than "read-only" ever was.

### The decision

Build everything `AR-010`–`AR-014` specify about **control**: the approved catalogue,
change-record linkage, before/after capture, the rollback path, the kill switch. Then
ship with the **executing IAM role absent from the deployment**.

A role that exists "but is disabled" is a different decision that nobody made. Absent
means absent: `test_d11_no_deploy_artifact_grants_a_remediation_role` checks the shipped
CloudFormation for it.

This delivers the governance the SRS asks for in II-B, and leaves the grant of write
access to a customer resource as its own explicit, dated approval rather than a side
effect of a sprint.

**What enforces it.** `tests/test_decisions_d11_d13.py` freezes the mutation surface at
three modules, each with a written reason, and fails when a fourth appears. It also
asserts the side-scan's provenance guard still exists, and that `aws_remediate` still
imports neither `boto3` nor `subprocess`. It generates Terraform, CloudFormation and CLI
and applies none of it.

---

## D12 · Widen the egress allowlist for SIEM forwarding? — **NO, NO WIDENING NEEDED**

**The ask.** `OW2-CC-030/031` require findings and platform audit events forwarded to the
enterprise SIEM within five minutes, as JSON over an HTTPS event API and/or CEF/syslog.

**Why this looked like a decision.** `tests/test_zero_telemetry.py` enumerates the files
permitted to open an outbound connection and fails the build when a new one appears. A
CEF/syslog transport seemed to need a fourth.

**It does not.** `cnapp_connectors.py` is *already* in `EGRESS_ALLOWLIST`, and already
ships a signed, SSRF-guarded `webhook` transport, a Splunk HEC renderer, a `RENDERERS`
registry and a message-template override. **CEF/syslog is a renderer inside a file that
is already allowlisted.** The allowlist stays at three. (D14 later added
`aws_vulnfeed_fetch.py` as a recorded fourth; that is the only growth since.)

This is the same conclusion the registry work reached, recorded in that file's own
comment: *"the allowlist does NOT grow: all registry egress stays in this one file."*

**What enforces it.** The allowlist was a plain set that nothing pinned. A fourth entry
could be added in the same commit as the code it excused, and every test would still
pass. `test_d12_the_egress_allowlist_is_pinned` closes that gap: growing it is
now a decision that has to be written down here first.

---

## D13 · Build the inbound connectors vendor-neutral? — **TAKEN, YES**

**The ask.** `OW2-CC-020` (ManageEngine ServiceDesk Plus), `OW2-CC-040` (the PAM
platform) and `OW2-PA-002` (IBM Instana) all require inbound integrations.

**Why it is barely a decision.** All three depend on service accounts that do not yet
exist (`AD-01`), and PAM is worse: Appendix D item 1 records that the product's API scope
is unconfirmed and the vendor is unnamed. Building against an unverified contract
produces a connector that compiles and does not work.

**The decision.** Each is built against a vendor-neutral normalised record, with the
vendor's field names in an **alias map** rather than in the logic.

This is not a new principle. `aws_ingest_aidr.py` and `aws_ingest_credexp.py` both made
exactly this choice when their upstream contracts could not be verified, and both shipped,
tested, without one. A principle with a precedent gets followed. One without a precedent
gets argued again.

It means the II-A gate does not wait for `AD-01`. A service account that arrives
late then costs an alias map, not a rewrite.

**What enforces it.** The precedents are pinned: neither ingest hardcodes a vendor
endpoint, and neither performs its own egress. A future connector that does either no
longer follows the pattern, and the tests say so.

## D14 - Add NVD + MITRE CWE to the live signature feeds? -- **YES, SAME FILE, TWO NEW HOSTS**

**The ask.** The "update signatures" screen should carry NVD recent CVEs and the MITRE
CWE weakness catalogue alongside CISA KEV / FIRST.org EPSS / OSV, matching the feed
catalogue an operator expects to see.

**Why it is a decision, not a refactor.** Both are new public-internet INGRESS
destinations: `services.nvd.nist.gov` (CVE API 2.0) and `cwe.mitre.org` (the CWE list
`.xml.zip`). The egress allowlist of HOSTS grows, and that growth is restricted on purpose.
`tests/test_zero_telemetry.py:_ALLOWED_HOSTS` and `NETWORK.md` both had to be edited, and
this entry is the review signal that those guard tests exist to force.

**What it is NOT.** The egress allowlist of FILES does not grow. Both feeds are fetched
by the one already-allowlisted seam, `aws_vulnfeed_fetch.http_get`, behind the same
HTTPS-only + per-call host allowlist + SSRF + byte-cap + TLS guards as KEV/EPSS/OSV. No
new socket-opening module is added, so D12's "exactly the egress files we have" position
is unchanged.

**Each feed is really used, not only listed.** Each feed is connected to a real use:
  * **NVD** fills a CVSS base score an OSV record lacks on a matched CVE (and the severity
    band then follows it), via `aws_sidescan.enrich_match(..., nvd=...)`.
  * **MITRE CWE** resolves the CWE ids SAST findings already carry to their weakness
    NAMES in the Code finding groups (`cnapp_service._sast_findings_catalog`).

**Posture preserved.** Off by default (`CNAPP_VULNDB_LIVE_FETCH=1` to enable),
superadmin-gated, public-data ingress only (nothing about the estate leaves), per-feed
refreshable, and the air-gapped signed-bundle path remains the default. An operator may
point either feed at an internal mirror (its host is allowlisted + SSRF-checked per call).
An optional `CNAPP_VULNDB_NVD_API_KEY` raises the NVD request rate.
---

## D15 · How does MonitorCloud talk to Azure, GCP, Oracle Cloud and Alibaba? — **TAKEN: THE OFFICIAL SDKs, CONFINED PER PROVIDER**

**The ask.** Multi-cloud MonitorCloud (`docs/MULTICLOUD_ROADMAP.md`) needs a transport to
four new control planes. The roadmap's review recommended stdlib REST through one new
allowlisted file. **The owner decided on the official SDKs instead** (2026-10-31): the
Azure SDK for Python, the Google Cloud client libraries, the OCI Python SDK and the
Alibaba Cloud SDK. They track API changes, signing schemes and sovereign endpoints that
would otherwise be hand-maintained.

**Why it is a decision.** An SDK carries its own HTTP stack (requests/urllib3/aiohttp/
grpc) inside site-packages. The import check in Section B of `test_zero_telemetry.py`
cannot see that stack, so an SDK is an egress primitive that the check cannot see. Some
SDKs also make calls nobody asked for, such as Entra instance discovery or a GCE
metadata-server probe from an ambient credential chain. Adopting them widens the egress
surface, and that widening has to be restricted in the same commit that permits it.

**The rules.** Each is either enforced today or named for the slice that enforces it.

1. **Confinement (enforced now).** A provider's SDK may be imported only by that
   provider's own modules, `providers/<prefix>*.py`:

   | Provider | SDK packages | Module prefix |
   |---|---|---|
   | Azure | `azure`, `msal`, `msgraph` | `azure_` |
   | Google Cloud | `google`, `googleapiclient` | `gcp_` |
   | Oracle Cloud | `oci` | `oracle_` |
   | Alibaba | `alibabacloud_*`, `aliyunsdk*`, `oss2` | `ali_` |

   No SDK may appear in `engine/`, `hub/` or `store/`, so the scan core stays pure and
   offline-testable. `test_cloud_sdk_imports_are_confined` enforces this, and
   `test_cloud_sdk_map_is_pinned` freezes the map. A new package, or a new home for one,
   is an amendment to this entry.
2. **Explicit credentials only (enforced now).** Ambient credential chains are banned
   everywhere: `DefaultAzureCredential`, `AzureCliCredential`, interactive and
   device-code credentials, `google.auth.default`, and the Alibaba default credential
   chain. They read whatever identity the host happens to have, and some probe metadata
   servers to find one. Every credential is built from the connection's
   secret-ref-backed or federated material. `test_no_ambient_cloud_credentials`
   enforces this.
3. **One client factory per provider (F11).** Every SDK client is built in that
   provider's factory module. The factory:
   - pins the endpoint to the connection's sovereign environment (Public / US Gov /
     China / realm);
   - switches off what the SDK lets us switch off, such as azure-identity's
     `disable_instance_discovery=True`;
   - applies the roadmap's rate limiter and the egress proxy.
4. **Read-only call surface (F5).** D4's probing ban and D11's mutation ratchet extend to
   SDK method names (`begin_*`, `create_or_update`, `insert`, `set_iam_policy`, …) in
   `providers/`, before the first provider module lands.
5. **Pinned and wheelhoused (Phase 1).** Each SDK enters `requirements.txt` at an exact
   version with hashes, and enters the offline wheelhouse. The air-gap runbook gains each
   provider's private-endpoint guidance.
6. **Proven by observation (F15).** The CI egress replay records every DNS lookup a
   recorded scan makes. Any host outside the endpoint registry fails the build. That
   catches the background calls rules 2 and 3 cannot rule out by reading code.

**What it is NOT.**
- **No change to Kubernetes.** The read-only, CA-pinned, GET-only transport in
  `aws_kube.py` stays. The `kubernetes` client stays refused, because it loads
  kubeconfigs and runs exec plugins, and the roadmap refuses both.
- **No change to boto3.** It remains the sanctioned AWS transport.
- **No new file in the socket allowlist.** SDK egress is restricted by the confinement
  rules above, not by `EGRESS_ALLOWLIST`, which stays pinned at four.

**Microsoft Graph goes through azure-core, not msgraph-sdk** (Phase 1, Azure slice 4).
The table above admits `msgraph`, but the Graph SDKs (`msgraph-sdk`, `msgraph-core`) are
asynchronous only and bring kiota and httpx, a second HTTP stack, with them. Graph is
reached instead through azure-core's own pipeline (`PipelineClient` with its retry and
bearer-token policies): the official Azure SDK's transport, already pinned for Resource
Graph. Every rule above still holds. The client is built only in
`providers/azure_client.py`, it is pinned to the environment's Graph host from
`engine/cnapp_endpoints`, and a next-page link that points at any other host is refused
rather than followed, because the token would go with it.


## D16 · Hub topology: one hub per sovereign partition, or one for all? — **TAKEN: ONE HUB SERVES COMMERCIAL, US GOV AND CHINA TENANTS**

**The ask.** Roadmap decision #4. Azure, Oracle Cloud and Alibaba each have sovereign
partitions whose endpoints, identities and app registrations are separate from the
commercial cloud: Azure US Government and Azure China (21Vianet), OCI's US Government
realms, Alibaba's China site. The roadmap recommended one hub per partition. **The owner
decided that one hub serves commercial, US Gov and China tenants** (2026-11-01).

**What it means for the code.** Sovereignty is a property of each CONNECTION, never of
the hub. One hub process holds connections in several partitions at once, so nothing may
assume a process, a client or a cached token belongs to one partition:
- every client is built per connection, with that connection's endpoints, authority and
  credential (D15 rule 3; `providers/azure_client.py`);
- no SDK default may decide the cloud. `ResourceGraphClient` falls back to an ambient
  `AZURE_CLOUD` setting, which in a multi-partition hub would send one partition's
  queries to another; the factory always passes the connection's cloud;
- partitions never share an endpoint (`tests/test_cnapp_endpoints.py`), so a connection
  in one cannot be served by another's host.

`test_d16_one_hub_serves_every_partition_without_crossing_them` in
`tests/test_decisions.py` checks that the hub does this: Azure clients for all three partitions,
built and used in one process in interleaved order, each reach only their own hosts.

**What the operator now owns.** Where the hub runs decides where every tenant's
configuration metadata is stored. A US Government or China tenant's posture data lives
wherever this one hub is deployed, so an operator whose customers need in-boundary
processing (FedRAMP or ITAR workloads, or China's PIPL and DSL rules on cross-border
transfer) must choose the hub's location accordingly, or run a separate hub in-boundary.
The decision makes one hub possible. It does not stop anyone running more. A hub must
also be able to reach every partition it serves: NETWORK.md lists each partition's hosts.

**What it is NOT.**
- **Not the China edition.** Decision #11 (a legal entity, in-country hosting, MLPS) is
  still deferred, and China support still comes only on customer demand (decision #10).
  This decides only that, when it comes, the same hub serves it.
- **Not UK Government or the AWS European Sovereign Cloud.** The owner named commercial,
  US Gov and China. OCI's UK Government realm (oc4) and the AWS European Sovereign Cloud
  are not yet built, and are decided when they are.

---

## D24 · SAML 2.0 needs an XML-signature library: add one, or stay OIDC-only? — **OPEN**

*Numbered after the D17–D23 the AccuKnox parity plan reserves; renumber on merge if
needed.*

**The ask.** P0.3 of `docs/ACCUKNOX_PARITY_PLAN.md`: single sign-on through OIDC *and*
SAML 2.0. OIDC is built (`hub/cnapp_oidc.py`, `hub/cnapp_sso.py`): authorization-code
flow with PKCE, signature checks through `cryptography`, explicit group-to-role
mappings, fail-closed. SAML is not built, and should not be built until this is decided.

**Why it is a decision and not a slice.** Verifying a SAML response is XML Signature
over **Exclusive XML Canonicalization 1.0**, with reference URIs and transforms, plus the
signature-*wrapping* defences: the element that the code reads next must be the same
element the signature covers. Python's standard library has neither (its
`ElementTree.canonicalize` is C14N 2.0, a different algorithm), and the hub's wheelhouse
has `cryptography` (the primitives) but no XML-signature implementation. Writing a new
one is how SAML libraries have been broken in the past: XML signature wrapping,
and the 2018 comment-truncation class (one `NameID` read two ways by the verifier and
the consumer) that affected python-saml, ruby-saml and others. That is not code to write
without a vetted library, so none was written.

**The options.**

| | Option | Cost | Reach |
|---|---|---|---|
| A | Pin **`signxml`** (pure Python over `lxml` + `cryptography`) in `requirements.txt` | `lxml` is a binary wheel (libxml2/libxslt) to add to the offline wheelhouse, per architecture; one more parser in the hub | SAML-only IdPs, directly |
| B | Pin **`python3-saml` + `xmlsec`** | needs the `libxmlsec1` C library in the runtime image, not just a wheel; heaviest | same as A, with a fuller SAML stack |
| C | **Stay OIDC-only** | nothing | Okta, Entra ID, Auth0 and Google all support OIDC. A SAML-only IdP (older ADFS, some Shibboleth and government federations) is bridged on the customer's side by an OIDC broker such as Keycloak or Dex, which this hub then trusts like any other issuer |

**Recommendation: C now, A on the first customer who cannot broker.** Option A keeps the
dependency pure-Python apart from `lxml`, and `signxml.XMLVerifier().verify()` returns the
signed subtree, which is the property that defeats wrapping when the code consumes only
what it returns.

**The design, if A is chosen** (so the decision is about the dependency, not the shape):
- SP-initiated only; an unsolicited (IdP-initiated) response is refused. HTTP-POST
  binding to `/auth/saml/{idp_id}/acs`.
- `InResponseTo` must equal the stored request id, and RelayState carries the same
  single-use, browser-bound state as OIDC. The ACS is a cross-site POST, and a
  SameSite=Lax cookie is not sent with it, so the binding moves to a short-lived
  `SameSite=None; Secure` cookie used for nothing else.
- Signature by a certificate **pinned in the IdP configuration**; `KeyInfo` in the
  message is never trusted. RSA-SHA256 or stronger; SHA-1 refused. The *Assertion* must be
  signed, exactly one Assertion, and only the subtree the verifier returns is read.
- `Issuer` equals the configured entity id; `Destination` and `Recipient` equal the ACS
  URL; `AudienceRestriction` holds our entity id; `NotBefore`/`NotOnOrAfter` with the same
  bounded skew as OIDC.
- Identity is (IdP entity id, persistent `NameID`), digested under the `sso:` prefix
  exactly as OIDC's (issuer, sub). Attributes feed the same mapping rules; the same
  unverifiable-claim refusals and the same "no mapping, no session" apply. No mapping can
  grant superadmin, by the same CHECK.
- Schema: `sso_idp.protocol`'s CHECK widens to `'saml'` (a SQLite table rebuild, as
  `SQLITE_ROLE_REBUILD` does for roles) and a `sso_saml` table holds the entity id, SSO
  URL and signing certificates. SAML needs **no egress**: metadata is pasted, not fetched,
  which suits an air-gapped hub better than OIDC does.

**A related fact the owner should know.** OIDC verifies signatures with `cryptography`,
which `requirements.txt` does not pin directly: it arrives as a dependency of the pinned
`azure-identity`, `msal` and `google-auth`. If those ever stop requiring it, every SSO
sign-in fails closed (`crypto_unavailable`), and
`test_cryptography_reaches_the_hub_through_a_pinned_requirement` fails first. Pinning
`cryptography` directly is a one-line change and is recommended. It was left to the owner
because adding a dependency is a decision here.

**What enforces the current answer.** `sso_idp.protocol` admits `'oidc'` only, by CHECK,
and `test_saml_is_refused_until_d24_is_decided` in `tests/test_sso.py` checks it.

## D25 · Ship Fox-IT's AGPL `dissect` filesystem readers in the hub? — **OPEN: THE OWNER'S CALL (STDLIB READERS SHIPPED MEANWHILE)**

**The ask.** Slice P2.1 of `docs/ACCUKNOX_PARITY_PLAN.md` finishes the agentless side-scan:
read ext4, XFS and LVM roots out of an EBS snapshot so the side-scan sees real packages,
secrets and malware. The seam (`aws_sidescan_fs.DissectExtractor`) was first wired to Fox-IT's
`dissect.extfs` / `dissect.xfs` (and, for LVM, `dissect.volume`), left unpinned and therefore
always raising `SideScanUnavailable`.

**The licence, verified from the wheels' own metadata** (`pip download`, 2026-11-10):

| package | version | `License-Expression` |
|---|---|---|
| `dissect.extfs` | 3.15 | **AGPL-3.0-or-later** |
| `dissect.xfs` | 3.13 | **AGPL-3.0-or-later** |
| `dissect.volume` | 3.18 | **AGPL-3.0-or-later** |
| `dissect.target` | 3.25.1 | **AGPL-3.0-or-later** |
| `dissect.cstruct` | 4.7 | Apache-2.0 |
| `dissect.util` | 3.24 | Apache-2.0 (ships a compiled `abi3` wheel) |

**Why it is not engineering's to decide.** MonitorCloud is GPL-3.0 and ships a self-hosted hub
(the Marketplace container, the air-gapped bundle). GPL-3.0 §13 lets a GPL work be combined
with AGPL-3.0 code, but the combination's AGPL parts carry the AGPL's network-interaction
clause: every operator who lets users interact with the hub over a network must offer them
the corresponding source. That changes the distribution terms of the product the
Marketplace listing sells, which is a commercial and legal decision, not a build choice.

**What was done instead.** Pure-stdlib, read-only readers inside the existing seam:
`engine/aws_sidescan_ext4.py`, `aws_sidescan_xfs.py`, `aws_sidescan_lvm.py` and
`aws_sidescan_vfs.py`. They verify every metadata checksum the format carries, refuse by name
any feature they do not implement, and are compared byte for byte with golden images that the
real mkfs and LVM tools wrote (`tests/test_sidescan_fs_golden.py`, regenerated by
`scripts/gen_sidescan_fs_fixtures.sh`), plus crafted hostile images and a byte-mutation fuzz
(`tests/test_sidescan_fs_hostile.py`). Nothing new enters the wheelhouse.

**What dissect would still add**, if the owner accepts the AGPL: NTFS (Windows roots; today
Windows OS-vulnerability coverage comes from SSM patch data, `WINVULN`), btrfs, journal
replay, LVM thin and RAID, LUKS with a supplied key, and a maintained upstream that tracks new
on-disk features. None of it is needed for the Linux roots AWS ships by default (XFS on Amazon
Linux and RHEL, ext4 on Ubuntu and Debian, linear LVM on RHEL installs).

**The options.** (a) Keep stdlib only (today's state). (b) Make dissect an operator-installed,
off-by-default extra, never in the shipped image, so MonitorCloud distributes no AGPL code.
(c) Ship it, and accept AGPL-3.0 network terms for the combined hub. **Recommendation: (a)
now; (b) if a buyer needs NTFS or btrfs.**

## D26 · How does a program (CLI, IDE, CI) authenticate to the hub? — **OPEN: THE HUB MINTS NO API TOKEN; OVERWATCHCTL USES WHAT EACH AUTH MODE ALREADY ACCEPTS**

**The ask.** P10.2 of `docs/ACCUKNOX_PARITY_PLAN.md` (`overwatchctl`, the platform CLI) and
P10.1 (an IDE extension "over the hub API with a user token") both need a credential a
program can present. The plan assumed one exists. It does not, and building one is an
authentication scheme for the whole control plane, so it was not invented inside a CLI
slice.

**What exists, read from the code.**

| Auth mode | What a non-browser client can present | What it cannot do |
|---|---|---|
| `CNAPP_AUTH_MODE=local` (`hub/cnapp_authn_api.py`) | The session cookie `overwatch_session`, minted by `POST /api/auth/login` with the password and, when enrolled, the authenticator code. Twelve hours sliding, seven days absolute; the role is read from the directory on every request | Run unattended: a session needs a person to type a password, and ends within a week. An account that must use single sign-on has no password sign-in at all (`sso_required`) |
| `CNAPP_AUTH_MODE=idp` (`hub/cnapp_server.create_app_from_env`) | Whatever the operator's identity proxy, or their injected `current_principal`, accepts: a bearer JWT, a client certificate, a header. The hub validates nothing itself | Anything without that proxy: a self-hosted install with local users has no such component |

The **`ingest` tier is a role, not a credential.** The overwatch-scan runner's "ingest
token" is the operator's proxy token mapped to a principal that holds `ingest` in one
workspace. The hub has no route that mints, lists or revokes a token, and no table that
stores one.

**What `overwatchctl` does meanwhile, and nothing more.** In `idp` mode it sends the token
from `OW_TOKEN` or a 0600 file as `Authorization: Bearer` (another header or scheme for a
proxy that wants one), and a client certificate for an mTLS proxy. In `local` mode
`overwatchctl login` signs in with the password (and the code) and keeps the session in a
0600 file bound to that hub's URL, which is never sent to another hub. It adds no header
the hub does not already read: `test_d26_records_the_missing_api_token_and_the_cli_invents_no_auth_scheme`
limits the CLI to exactly two credential headers.

**The options.**

| | Option | Shape | Cost |
|---|---|---|---|
| A | **Personal access tokens** | A user mints a token for one workspace, its role at most their own; stored only as a fingerprint, shown once, a mandatory expiry (90 days at most), revocable, last use recorded. The role is still read from the directory per request, so removing the membership ends the token at once | A table (a schema change), mint/list/revoke routes, a bearer branch beside the cookie in `session_principal_dependency`, a console page |
| B | **Service principals with tokens** | A workspace admin creates a non-human principal (`svc:<name>`) with a role; its tokens are A's tokens. CI and the scan runner stop depending on a person who may leave | A's cost plus a principal kind; the role picker must refuse superadmin and must cap at the creator's role |
| C | **OAuth 2.0 device authorization** (RFC 8628) through the configured SSO identity provider | Interactive sign-in for a CLI or IDE, single-sign-on accounts included | `cnapp_oidc` refuses access tokens by design (`typ: at+jwt`); this needs a token-exchange path to a hub session. Does nothing for CI |
| D | **Stay as is** | Local mode is interactive only; automation needs `idp` mode and a proxy that validates tokens | Nothing; the self-hosted local-users install keeps no automation path |

**Recommendation: B, built on A's table, then C for single-sign-on humans.** Whatever is
chosen must keep these properties, which the session already has: the secret never
stored (a fingerprint, as `aws_authn.token_fingerprint` does for sessions); a fixed
prefix (`owpat_`) so secret scanners recognise a leaked one; the role never above the
issuer's and never superadmin; one workspace per token; a mandatory expiry; revocation on
the next request; every use rate-limited like sign-in and recorded.

**What enforces the current answer.** `tests/test_ctl.py`: the CLI sends only the proxy
token header or the session cookie, and this record stays in the status table until the
owner decides.
---

## D27 · Publish the runner image and the CI wrappers under a MonitorCloud name? — **TAKEN (2026-11-23): YES, OPTIONS (b) AND (c); NOTHING IS PUBLISHED UNTIL ITS PRECONDITIONS ARE MET**

**The ask.** Slice P1.2 of `docs/ACCUKNOX_PARITY_PLAN.md` wraps the overwatch-scan runner
for nine CI platforms (`deploy/ci/`, `.github/actions/overwatch-scan`). Most of them have a
public channel a vendor publishes into, and the parity plan lists "CI/CD plugins" as a
gap:

* GitHub Marketplace;
* the GitLab CI/CD Catalog;
* the Visual Studio Marketplace (an Azure DevOps `task.json` extension);
* Bitbucket Pipes;
* the CircleCI orb registry;
* the Harness template library.

Each channel, and every wrapper's default, would point at an image MonitorCloud publishes.

**Why it is not engineering's to decide.** Publishing is a commercial and legal act, not a
build step:

* **The image redistributes third-party binaries.** These are Opengrep (LGPL-2.1), Gitleaks
  (MIT), and Trivy, Syft and Checkov (Apache-2.0); `docs/SCAN_RUNNER_LICENSES.md` has the
  detail. A public image makes MonitorCloud their distributor to everyone who pulls it, with
  the source-offer and notice duties that carries. The image is built today from pinned,
  checksummed artefacts, but only by its user.
* **A public digest becomes a supply-chain promise.** Someone has to:
  * sign it;
  * rebuild it when an engine ships a fix;
  * be responsible for what it contains.

  Nobody owns that today.
* **Each channel needs a publisher identity** that represents the company: a Marketplace
  publisher, an orb namespace, a GitHub organisation listing.

**What was done instead.** No wrapper names a MonitorCloud image:

* Every wrapper takes the image as a required input, with no default, and refuses
  anything not pinned by digest. The customer builds it (`deploy/scan-runner/build.sh`,
  which also works offline) and pushes it to their own registry.
* The Azure DevOps wrapper is a YAML step template, not a `task.json` extension, which
  would need a Marketplace publisher.
* The CircleCI orb is a packed file, used inline or under the customer's namespace.
* The Bitbucket Pipe's `pipe.yml` carries an all-zero placeholder digest that matches no
  image.

`tests/test_ci_wrappers.py` (`test_no_wrapper_names_a_movable_image`) and
`tests/test_decisions.py` (`test_d26_*`) keep it that way.

**The options.**

* (a) Customer-built images only, which is today's state.
* (b) Publish a signed image (cosign) to a public registry, with a release process that
  rebuilds on engine fixes. The wrappers would still take the reference as an input.
* (c) Also list the wrappers in each channel under a MonitorCloud publisher.

**Recommendation:**

* (a) now;
* (b) once a release owner and a signing key exist, and the redistribution review in
  `docs/SCAN_RUNNER_LICENSES.md` has been redone for public distribution;
* (c) per channel, on customer demand.

### The decision (the owner, 2026-11-23)

**Yes: options (b) and (c).** MonitorCloud will publish one signed runner image under the
MonitorCloud name, with a release process that rebuilds it when an engine ships a fix,
and will list the CI wrappers in their channels under a MonitorCloud publisher.

**What the decision does not change.** The first publication waits for the preconditions
this entry already names, because each one is a duty the decision accepts, not a detail:

* **a release owner** who signs the image, rebuilds it on an engine fix and is responsible
  for what it contains;
* **a signing key** (cosign) held by that owner. Keyless verification is D30, still open;
* **the redistribution review** in `docs/SCAN_RUNNER_LICENSES.md`, redone for public
  distribution: the image carries Opengrep (LGPL-2.1), Gitleaks (MIT), and Trivy, Syft
  and Checkov (Apache-2.0), with the notice and source-offer duties that brings;
* **a publisher identity** for each channel listed (a Marketplace publisher, an orb
  namespace, a GitHub organisation listing).

None of these exists in this repository, so none is assumed. The registry, the image's
public name and the publisher accounts are the owner's to name when they exist.

**The wrappers do not change, now or after publication.** Option (b) keeps the image a
required input with no default, pinned by digest: a digest exists only once an image is
published, and a wrapper that defaulted to a tag would follow whatever the tag later
pointed at. A customer who prefers the published image passes its digest. A customer who
builds their own (`deploy/scan-runner/build.sh`, offline too) keeps doing so.
`tests/test_decisions.py` (`test_d27_*`) and `tests/test_ci_wrappers.py` check both.

## D28 · Host CIS benchmarks from a snapshot: what a disk image may claim, and which editions to map — **TAKEN (AL2); UBUNTU AND RHEL DEFERRED**

**The ask.** Slice P2.2 of `docs/ACCUKNOX_PARITY_PLAN.md`: with the side-scan able to read an
instance's filesystem (P2.1, D25), decide the CIS Amazon Linux 2 v4.0.0 recommendations that
`engine/aws_cis_al2_map.py` had recorded as waiting on it, and add Ubuntu and RHEL benchmarks
"with the same decided / blocked discipline".

**Decision 1 — two kinds of decided, never a runtime claim.** A snapshot shows configuration
on disk when it was taken, not the running system. So the mapping gains a verdict:

* `COVERED` — the benchmark's audit reads a file and the check reads the same file
  (`sshd_config`, PAM, `/etc/shadow`, a mode). 162 rows.
* `CONFIGURED` — the audit reads running state AND a durable configuration (sysctl and
  `/etc/sysctl.d`, `findmnt` and `/etc/fstab`, `auditctl -l` and `/etc/audit/rules.d`,
  `getenforce` and `/etc/selinux/config`). The check decides the durable half and every
  finding says "configured on disk". 94 rows, including every decided `KERNEL` row.
* Rows whose audit reads only running state stay `BLOCKED` on `RUNTIME` (13): the loaded
  module review, unconfined processes, listening sockets, firewalld's active zones, root's
  PATH, running-versus-disk audit rules. `tests/test_cis_al2_fs.py` pins that the engine never
  emits a decision for one.

A sysctl not set in any file is a **FAIL of the durable requirement**, not a guess about the
kernel: the benchmark's own audit fails a parameter "not set in an included file" whatever the
running value, and the finding says the running value was not read.

**Decision 2 — absent is not off; version-dependent is not established.** Each parser follows
its tool's documented default for an unset keyword (sshd_config(5), pam_faillock(8),
login.defs(5), journald.conf(5), auditd.conf(5), sudoers(5)). Where the default changed between
releases and the installed version is not known (OpenSSH's cipher/MAC/KEX lists, libpwquality's
`difok`, sudo's `use_pty` before 1.9.14), the row is a WARN that says "not established". A file
that exists and cannot be read, a directory that cannot be listed, and a path under an
`/etc/fstab` mount the snapshot does not hold decide nothing (WARN). They are never "absent"
and never "not installed".

**Decision 3 — few check ids.** Nine (`AL2-FS-01..09`), grouped by what an operator fixes
together, each emitting one row per recommendation with the recommendation number and its fix.
Registering 221 ids would have added length without information. Their compliance tags reuse
controls the catalogue already cites, so the native scorecard universes and the AWS goldens
do not change. Each declares `ec2:DescribeSnapshots`, already in SecurityAudit. The disk-content
read (`ebs:GetSnapshotBlock`) stays the opt-in side-scan grant and never enters the additive
policy. That is the same boundary MART-04 and FLOW-00 already keep.

**Decision 4 — the numbering rule, and why Ubuntu and RHEL are not mapped.** No recommendation
title is reproduced. The v4.0.0 AL2 numbering was verified from two independent public sources,
neither of them the CIS document: Tenable's published audit listings for "CIS Amazon Linux 2
v4.0.0 L1 Server" and "L2 Server", and the ansible-lockdown AMAZON2-CIS role (devel branch,
"Based on CIS Amazon 2 Linux Benchmark v4.0.0"), whose 287 rule numbers are identical to this
repository's mapping. For CIS Ubuntu 22.04 / 24.04 and RHEL 9 this slice did NOT perform that
two-source verification of a specific edition's numbering, so **nothing is mapped for them**.
That is the same rule `CLAUDE.md` applies to every CIS edition. The engine's parsers (sshd, sysctl,
modprobe, fstab, PAM, auditd, journald, account files) are distribution-neutral. What a
follow-up needs is the verified numbering per edition, the Debian-family file locations
(`/etc/pam.d/common-*`, `/etc/default/grub`, AppArmor instead of SELinux) and an `os-release`
gate per benchmark. A host that is not Amazon Linux 2 is reported per host as not assessed
(`AL2-FS-00`), never as clean.

**What enforces it.** `tests/test_cis_al2_fs.py` (the claims, the runtime rows, the secret
material, the parser semantics, the golden images) and `tests/test_cis_al2.py` (the mapping
counts: 162 / 94 / 31).
---

## D29 · Publish a MonitorCloud GitHub App (and GitLab / Bitbucket apps) under a MonitorCloud name? — **TAKEN (2026-11-23): NO; EACH WORKSPACE REGISTERS ITS OWN APP**

**The ask.** Slice P1.5 of `docs/ACCUKNOX_PARITY_PLAN.md` is a native SCM integration: a
GitHub App, and GitLab and Bitbucket equivalents, that start a scan when a pull request
changes and report the gate back on the pull request. The usual shape is ONE public app
that every customer installs from a marketplace listing:

* a public GitHub App (and a GitHub Marketplace listing);
* a GitLab OAuth application or a listed integration;
* an Atlassian Marketplace (Forge or Connect) app for Bitbucket Cloud.

**Why it is not engineering's to decide.** It is the D27 question again, with more serious
consequences:

* **A public app's private key and webhook secret are one key for every customer.** Who
  holds it, where, and who rotates it, is an operational commitment nobody owns today.
  A self-hosted hub cannot hold it at all without every customer's hub holding the same
  key, so a public app implies a MonitorCloud-run relay, which is egress the zero-telemetry
  charter forbids (D12, NETWORK.md).
* **Each listing needs a publisher identity** that represents the company, and Atlassian
  and GitHub both put terms on it.
* **A shared app is a shared routing key.** Every installation's events reach the same
  webhook URL, and the hub must then decide which tenant an installation belongs to from
  something the installer claims. A per-workspace app does not have that problem: a
  private GitHub App can be installed only on the account that owns it.

**What was done instead.** MonitorCloud publishes no app:

* **GitHub.** Each workspace registers its OWN GitHub App (private: installable only on
  its owner's account) from `deploy/scm/github/app-manifest.json`, and gives the hub the
  App id, the private key and the webhook secret (`POST /scm/connections`). The hub signs
  in as the App (`GET /app` with a JWT from that key) before it accepts the connection,
  so a workspace cannot claim an App it does not hold, and an App can be registered by
  one workspace only.
* **GitLab and Bitbucket Cloud.** No app at all: a project (or group / workspace) access
  token, a webhook with a secret (GitLab: a signing token), and, for GitLab, a pipeline
  trigger token, all the customer's own and all held as secret refs.
* The webhook URL names the connection (`/api/scm/{provider}/webhook?connection=…`), and
  the hub verifies each delivery with that connection's own secret.

`tests/test_decisions.py` (`test_d29_*`) and `tests/test_scm_hub.py` keep it that way.

**The options.**

* (a) Workspace-registered apps and tokens only, which is today's state.
* (b) Publish a MonitorCloud GitHub App for hubs that opt in, with a relay MonitorCloud runs:
  needs a key-custody owner and a D12-style egress decision.
* (c) Also list Atlassian and GitLab integrations under a MonitorCloud publisher.

**Recommendation:** (a). (b) only if customers ask for one-click installation strongly
enough to justify running a relay, and never as the default for an air-gapped hub.

### The decision (the owner, 2026-11-23)

**No: option (a).** MonitorCloud publishes no shared SCM app. Each workspace keeps
registering its own private GitHub App, and its own GitLab and Bitbucket tokens, as
described above. The reasons are the ones this entry records: one public app is one
private key and webhook secret for every customer, a self-hosted hub cannot hold that key
without a MonitorCloud-run relay, and a relay is egress the zero-telemetry charter does
not allow (D12, `NETWORK.md`). Reopening this needs a key-custody owner and a D12-style
egress decision first. `tests/test_decisions.py` (`test_d29_*`) checks it.
---

## D30 · Keyless (Sigstore / Fulcio) build attestations: verify them in the hub, or configured keys only? — **OPEN**

**The ask.** P1.8 of `docs/ACCUKNOX_PARITY_PLAN.md` ranks a code finding by whether the image
built from its commit is running, and that join depends on build provenance (in-toto / SLSA).
`engine/cnapp_attest.py` verifies a DSSE envelope, bare or inside a Sigstore bundle, against
public keys the operator configures (`CNAPP_ATTESTATION_TRUST`: ECDSA P-256/384/521, Ed25519,
RSA of at least 2048 bits, each optionally restricted to repository and builder globs). A
stored verdict is re-judged against the trust root on every read, so removing a key takes
effect without re-ingesting anything.

The most common provenance today is not key-signed. GitHub's artifact attestations and the
SLSA GitHub generator sign **keyless**: a ten-minute Fulcio certificate for the workflow's
OIDC identity, recorded in the Rekor transparency log. Such a bundle is recorded with its
facts and stated **UNVERIFIED** ("a keyless Sigstore bundle ... not verified by this hub").
An unverified attestation may raise a finding's tier (the risk is shown, labelled) and never
lowers it.

**Why it is a decision and not a slice.** Verifying keyless means: the certificate chain to
a configured Fulcio root; the identity in the certificate (the SAN, and the issuer and
workflow extensions under OID 1.3.6.1.4.1.57264) matched against a configured identity
policy; the Rekor inclusion proof and signed entry timestamp checked with Rekor's key; the
certificate-transparency SCT; and the integrated time inside the certificate's validity.
Every part has a known way to be wrong (an unchecked identity accepts any GitHub workflow in
the world; an unchecked log time accepts a signature made after a leaked ephemeral key
expired). That is not code to write from primitives, for the same reason D24 gives for XML
signatures.

**The options.**

| | Option | Cost | Reach |
|---|---|---|---|
| A | Pin **`sigstore`** (sigstore-python) and verify against an **operator-supplied `trusted_root.json`** (no TUF refresh: that would be egress) plus an identity policy per repository | a new dependency tree in the wheelhouse; the trusted root must be refreshed by the operator when Sigstore rotates keys | GitHub artifact attestations and the SLSA generators, directly |
| B | Implement keyless verification in-house over `cryptography`'s X.509 verifier | the full checklist above, owned here | same as A |
| C | **Keys only** (today) | none | key-signed provenance (`cosign attest --key`, in-toto signers, a pipeline that re-attests keyless provenance with its own key after `gh attestation verify`) |

**Recommendation: C now, A on the first customer whose builds are keyless only**, with the
trusted root and identity policy as configuration, never fetched.

**What enforces the current answer.** `tests/test_attest.py`:
`test_a_keyless_bundle_is_unverified_and_says_why` (a keyless bundle never verifies),
`test_without_a_trust_root_a_valid_signature_is_still_unverified`, and the
`engine/cnapp_aspm.py` rule pinned by `tests/test_aspm.py`
`test_an_unverified_claim_never_lowers_a_finding_below_unknown`.

---

## D31 · May the hub pull findings from a commercial code scanner's API? — **TAKEN: SONARQUBE AND SNYK, THROUGH THE EXISTING SEAM, OFF BY DEFAULT; THE OTHER THREE BY SARIF**

**The ask.** Parity plan P1.9: SonarQube, Checkmarx, Veracode, Snyk and Fortify findings in
MonitorCloud, "API pull or SARIF", vendor-neutral per D13.

**Why it looked like a decision.** Every connector so far SENDS. A pull is the hub reading a
third party on a schedule with a credential the operator hands it, and for two vendors the
host is a fixed SaaS name rather than something the operator types. D12 pins the egress
allowlist; D13 says an inbound connector is built against a neutral record and performs no
egress of its own.

**What D12 and D13 already decide.** Neither one makes a pull a decision for the owner.
- **D12** pins the FILES that may open a connection. `hub/cnapp_scanner_pull.py` opens none:
  every request is a GET through `cnapp_connectors.default_http_post`, the file D12 already
  lists, with its https-only rule, its metadata/private-address guard and its refusal of a
  cross-host redirect. The allowlist does not grow. The seam gained one argument,
  `max_bytes`, because a pulled page is the vendor's and a page that never ends must not be
  held in memory.
- **D13** is followed literally: `engine/cnapp_scanner_ingest.py` holds every vendor field
  name in `ALIASES` and the declared severity / status / lane tables, names no host and
  makes no call. It is the third entry in `VENDOR_NEUTRAL_INGESTS`.

**What is new, and therefore written down here.** Five host names appear in the product
that did not before: `sonarcloud.io` and Snyk's four regional API hosts. They are declared
in `tests/test_zero_telemetry.py` and in `NETWORK.md`, and `test_inbound_scanner_hosts_are_declared`
fails when the set changes. A Snyk connector takes a REGION, never a URL, so a Snyk token
can only ever be sent to Snyk. Snyk's government region is absent: Snyk documents its web
login there and not its API host, and a guessed host is a host the product connects to.

**The decision.**
1. **Pull is built for SonarQube and Snyk only.** Their read APIs were written against the
   vendors' published contracts. **Checkmarx One, Veracode and Fortify are SARIF-only**:
   their pull APIs need a tenant-specific OAuth or HMAC flow this slice could not verify
   against a live tenant, and D13's own reason applies: a connector built on an unverified
   contract compiles and does not work. Their SARIF is recognised by driver name and split
   per result into the SAST, IaC, secret and CVE lanes.
2. **Off by default, like every connector.** Reached only when an admin creates AND enables
   a connector with its own token, held as a secret reference.
3. **Read-only toward the scanner, and nothing leaves.** GETs only. An inbound connector is
   refused by every outbound path (`dispatch`, rule matching, digests, rule creation), so
   estate data is never sent to a system that was only trusted to be read.
4. **A pull may resolve a finding only when it provably read everything.** Only a complete
   FULL re-sync resolves an issue the vendor no longer reports. A delta, a partial pull, a
   failed pull, a page with a record that could not be read, a 200 without a result list and
   a project the token cannot see all resolve nothing. The last one is checked first on
   every pull, because SonarQube answers a search over an unbrowsable project with 200 and
   zero issues.
5. **Snyk package and license issues are not pulled.** A CVE row is shared by every source
   reporting it, so one connector could not resolve it without resolving it for the others.
   They arrive through `snyk test --sarif` or an SBOM.
6. **A binding names one account of the connector's own workspace**, checked when the
   connector is saved and again at every pull.

**Not verified.** No pull has run against a live SonarQube or Snyk tenant: the tests drive a
fake behind the seam. The request and response shapes are from the vendors' documentation.
The first live run should confirm `api/components/show` (SonarQube 9.9 LTA, 10.x and Cloud)
and the Snyk REST version pinned in `cnapp_connectors.SNYK_API_VERSION`.

**The owner may still reverse it.** Deleting the two types from `INBOUND_TYPES` and the five
hosts from the allowlist removes the pull and leaves the SARIF path complete.

**What enforces it.** `tests/test_scanner_pull.py` (read-only, the token in a header only,
the false-clean guards, coverage-gated resolution, tenancy, the byte cap),
`tests/test_scanner_ingest.py` (the neutral record and the SARIF lanes),
`tests/test_decisions_d11_d13.py` (D13's pattern) and `tests/test_zero_telemetry.py` (the
declared hosts).

---

## D32 · May the in-cluster runner open connections to the customer's own services, and read a node's files? — **TAKEN: YES, FROM INSIDE THEIR CLUSTER, BOUNDED; THE NODE SCAN IS OPT-IN**

**The ask.** Slice P2.4 of `docs/ACCUKNOX_PARITY_PLAN.md` (with P5.7) is a runner the customer
installs in their cluster (`deploy/helm/overwatch-cluster-runner`, `engine/cnapp_cluster_runner.py`).
Two of its collections do things no other part of MonitorCloud does: a TLS posture check is a
connection to the customer's services, and a node CIS / package scan reads a node's files.

**Answer: both, inside Plane B's rules (it pushes inbound, the hub gains no egress), and no
further.**

* **Connections, only to what the cluster itself assigned.** A Service is probed at its
  ClusterIP (a headless one at one ready pod) only when every endpoint behind it is a pod or
  node the API lists; an ExternalName, an external IP, a load balancer, loopback, link-local
  and metadata addresses are refused before any packet (`engine/k8s_probe`). The TLS probe is
  a handshake and nothing after it. An AI inference server gets at most two GETs, to the
  version and model-listing paths its own documentation names: never a prompt, never a POST,
  never a redirect followed, so D4 (no adversarial probing, no inference spend) is not affected.
  Bounded concurrency, per-connection timeouts and a run deadline. The chart's NetworkPolicy
  confines the pod to the hub, DNS, the API server and the cluster's own ranges.
* **The node scan is opt-in** (`nodeScan.enabled`), and its ask is stated exactly: read-only
  hostPath volumes of typed paths (Directory / File, so the runtime never creates one on the
  host), which Pod Security admits only at `privileged`, so its namespace must carry that
  label (`nodeScan.createNamespace` makes a namespace of its own). Nothing else: non-root (the
  schema refuses uid 0), every capability dropped, no privilege escalation, read-only root, no
  hostPID / hostIPC / hostNetwork, and no Kubernetes API token. It reads what an unprivileged
  local user of the node could read under the mounted paths, plus single files the operator
  mounts explicitly; a kubeconfig is stat'ed, never read. Control-plane nodes are not
  scanned unless the operator adds the toleration (there `/etc/kubernetes` holds the CA key).
* **The RBAC is exactly the reads.** `list` on nodes, pods, Services and EndpointSlices and
  `get` on the `kube-system` namespace alone; never Secrets, never `nodes/proxy`, never a
  write. The connector's `overwatch-reader` role is unchanged.
* **What the hub keeps** is rebuilt field by field from an allowlist
  (`engine/k8s_runner.reduce_batch`), and a pushed node or image report is used only when the
  hub's own pod list (the connector's read, not the runner's) corroborates the node.

**What enforces it.** Section H of `tests/test_zero_telemetry.py` (each primitive in its own
function; the TLS probe writes no application data; the AI probe sends only GETs to documented
paths; no probe reaches an address the cluster did not assign), `tests/test_cluster_runner.py`
(the chart's RBAC equals the declared reads; the node scan's security context and typed,
read-only mounts) and `tests/test_k8s_probe.py`.

---

## D33 · May the hub pull threat intelligence from MISP feeds and an OpenCTI platform? — **TAKEN: YES, OPT-IN, THE OPERATOR'S OWN SOURCES, THROUGH THE EXISTING SEAM**

**The ask (the owner's, 2026-11-22).** The Threat Intel screen read one curated pack
shipped with the release, so what it said about who exploits a CVE was as old as the build.
It should follow the open threat-sharing platforms: MISP and OpenCTI.

**Why it is a decision, not a refactor.** It is a new class of egress. The live signature
fetch (D14) goes to five named public hosts. This goes to hosts the OPERATOR names: a MISP
feed's URL, and their OpenCTI platform, with an API token. `aws_threatintel`'s own docstring
said "No live threat-intel API is ever called", and that is now true only of a hub that has
not opted in.

**What was decided.**
  * **Off by default, and off without a source.** `CNAPP_THREATINTEL_LIVE_FETCH=1` AND at
    least one of `CNAPP_THREATINTEL_MISP_FEEDS` / `CNAPP_THREATINTEL_OPENCTI_URL`. An
    air-gapped hub sets neither and keeps the offline pack, exactly as before.
  * **No host is written in the product.** Engine code still carries no URL literal
    (`tests/test_zero_telemetry.py` is unchanged): every host is configuration. The local
    development compose file names one public MISP feed; that is a deployment file.
  * **The egress allowlist of FILES does not grow.** The GETs use
    `aws_vulnfeed_fetch.http_get`. OpenCTI's API is POST-only, so one function was added
    to that same file, `http_post_json`, under the same guards (https only, a per-call host
    allowlist re-checked on every redirect, byte cap, timeout, TLS verified).
    `engine/cnapp_threatfeed_fetch.py` and `engine/cnapp_threatfeed.py` import no network
    primitive.
  * **A question is sent. Nothing about the estate is sent.** A MISP feed is read with plain
    GETs. OpenCTI is asked two fixed GraphQL queries (relationships whose target is a
    Vulnerability; indicators) that name no account, resource or finding. Matching against
    the estate happens in the hub.
  * **Refresh is a platform administrator's act** (`POST /org/threatintel/refresh`), or a
    timer the operator sets (`CNAPP_THREATINTEL_REFRESH_MINUTES`, never under 15). Any
    authenticated reader may see the sources and their freshness.
  * **The OpenCTI token** is read from the environment, is sent only in the request's
    `Authorization` header, and is in no status, log line or error.

**Never a false statement from a feed.**
  * A source that fails keeps its last good pull, marked `stale`, with the reason. It is
    never shown as fresh and never replaced with nothing.
  * Every bound is reported: "the 50 newest of 3,912 events", "the first 2000 of 9,400
    vulnerability relationships".
  * A MISP indicator is used only when the feed marks it actionable (`to_ids`). URLs are
    not turned into blocked hosts. "Actively exploited" is taken only from OpenCTI's
    `x_opencti_cisa_kev`; no MISP field says it.
  * Every CVE context and every indicator match says which source reported it.

**Where the wire formats were read** (none is from memory):
  * MISP core format: <https://www.misp-standard.org/rfc/misp-standard-core.html>
  * MISP attribute types: <https://www.misp-project.org/datamodels/>
  * MISP galaxy types: <https://github.com/MISP/misp-galaxy/tree/main/galaxies>
  * MISP default feeds: <https://www.misp-project.org/feeds/>
  * OpenCTI API and schema: <https://docs.opencti.io/latest/reference/api/> and
    `opencti-graphql/config/schema/opencti.graphql`, `src/modules/vulnerability`,
    `src/modules/indicator` in <https://github.com/opencti-platform/opencti>
  * STIX 2.1 patterns: <https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html>

**Not built, and why.** A MISP *instance's* REST API (`/attributes/restSearch`): its request
schema could not be read in full from the published OpenAPI document, and a MISP instance can
publish the same data as a feed. OpenCTI TAXII collections and live streams: their URL paths
are not in the documentation read. The persisted pulls are a cache this hub writes and
reads; unlike the vulnerability bundle they are not signed.

**What enforces it.** `tests/test_threatfeed.py` (parsers, the pulls over fakes, the
refresher's stale and persisted states, the token never appearing, the API's roles) and the
unchanged `tests/test_zero_telemetry.py`.

---

## D20 · Active testing: DAST and AI red teaming? — **NO: D4 STANDS**

**The ask.** `docs/ACCUKNOX_PARITY_PLAN.md` opened D20: should MonitorCloud run DAST (ZAP,
Burp, Nuclei) and AI red teaming against targets the customer registers, in the
customer-operated runner? It reopened D4 ("no, and out of scope").

**What was decided (the owner, 2026-11-25).** No. D4 stands, and it now covers DAST as
well as AI red teaming. MonitorCloud runs no active test from the hub or from the
in-cluster runner: no ZAP or Nuclei scan, no authenticated scan, no prompt-injection or
jailbreak probe.

**What stays.** Results the customer produces with their own tools are ingested, as
before: pen-test findings (`aws_ingest_pentest`), garak reports, and nmap, nuclei and httpx
output in the outside-in lane. The parity plan's P1.11 (DAST), P5.5 (AI red teaming) and
P6.4 (API DAST) are not built.

**What enforces it.** `tests/test_decisions.py::test_d20_no_active_testing_tool_is_shipped`
(no app module imports a ZAP client; no deploy file names a ZAP or Nuclei image), and the
D4 tests, unchanged.

---

## D34 · May MonitorCloud resolve the customer's DNS names (passive lookups)? — **NO: THE OUTWARD VIEW IS RECORD-ONLY**

**The ask.** The outward view and the takeover checks could resolve a customer's record
names, or ask whether a CNAME target still exists, to tell a dangling record from a live
one. Roadmap decision #16 (no active probing of customer estates) and the zero-telemetry
rule both bear on it.

**What was decided (the owner, 2026-11-25).** No. MonitorCloud sends no DNS query for a
customer's names and makes no existence probe of a target. It reads only what the clouds'
own APIs return.

**What follows.**
  * A takeover check FAILs only on facts the scan read: the record is in a public zone, it
    points at a name anyone may claim once it is free, and nothing in the scope holds that
    name, read whole (`AZ-DNS-01`, `GCP-NET-44`). It never says the name is unclaimed.
  * A target no scan holds stays "not established" or "cloud not held" in the outward view.
  * The hub's SSRF guard (`hub/cnapp_connectors`) still resolves a connector host the
    operator configured, to refuse an internal address. It never resolves a customer's
    record names.

**What enforces it.** `tests/test_decisions.py::test_d34_the_outward_modules_send_no_dns_query`.

---

## D35 · Widen the Kubernetes reader to Services and Ingresses? — **TAKEN: YES, GET AND LIST ONLY, FOR THE ATTACK SURFACE**

**The ask.** A public DNS record often points at a cluster's load balancer. The cluster
reader did not list Services or Ingresses, so the outward view could not match those
records.

**What was decided (the owner, 2026-11-25).** Yes. `deploy/kubernetes/overwatch-reader.yaml`
grants `get` and `list` on `services` (core) and `ingresses` (`networking.k8s.io`), and
nothing more.

**What follows.**
  * The cluster scan reads each load balancer's `status.loadBalancer.ingress[].ip` and
    `.hostname`. The field names are from Kubernetes' OpenAPI model, for Service and
    Ingress alike.
  * A cluster whose role was applied before this change shows "degraded" with "apply
    overwatch-reader.yaml" until it is re-applied. Its scans still run, and the two unread
    lists are named gaps, never an empty cluster.
  * Ingress routes, gateways and HTTP routes are still not read as API front doors. The API
    inventory's statement says so; it is in the AWS golden output, which was regenerated for
    that one sentence.
  * The EKS path inside the AWS scanner names its own reads, so it is unchanged.

**What enforces it.** `tests/test_k8s_plugin.py` (the role grants exactly the reads a
scan makes, and only reads) and `tests/test_k8s_outward.py`.

---

## D36 · May the Oracle Cloud reader hold `use network-security-groups`? — **OPEN: THE OWNER'S CALL**

**The ask.** OCI keeps firewall rules in two places: security lists and network security
groups. `OCI-NET-01` and `OCI-NET-02` read the security lists. To read a network security
group's rules (ListNetworkSecurityGroupSecurityRules), Oracle's Networking policy reference
requires NETWORK_SECURITY_GROUP_LIST_SECURITY_RULES, which only the `use` verb grants on
`network-security-groups`. Listing the groups themselves needs only `read`.

**Why it is not engineering's to decide.** MonitorCloud's grant grammar
(`engine/aws_checkdef._oracle_perm`) admits `inspect` and `read` only, the read-only line
docs/MULTICLOUD_ROADMAP.md §3 sets for every OCI grant. `use` is the verb above read, so
asking customers for it widens what the scanner's group may do.

**Meanwhile.** Network security group rules are not read. An SSH or RDP port opened only by a
network security group is not seen; `deploy/oracle/README.md` says so, and the scan's reads
(`engine/oracle_inventory.READS`) do not include it.

---

## D37 · Widen the Kubernetes reader to nodes? — **TAKEN: YES, GET AND LIST ONLY, FOR THE CLUSTER INVENTORY**

**The ask.** The Clusters screen shows each cluster's nodes beside its namespaces and
workloads. The cluster reader did not list nodes, so the count could only be shown as not
read.

**What was decided (the owner, 2026-11-26).** Yes: "start building 1,2,3,4 and 5", where 5
was "a `nodes` read, for node counts and kubelet or node identity", offered as an owner
decision. `deploy/kubernetes/overwatch-reader.yaml` grants `get` and `list` on `nodes`
(core), and nothing more: not `nodes/proxy`, which reaches the kubelet.

**What follows.**
  * A scan lists nodes and keeps only the count, how many report `Ready` as True, False or
    Unknown, how many are `spec.unschedulable`, and their `status.nodeInfo.kubeletVersion`
    values (`engine/k8s_inventory.py`). Since 2026-11-29 one check reads a node,
    `K8S-NI-01`, and it reads only the name and `spec.providerID`.
  * A cluster whose role was applied before this change shows "degraded" with "apply
    overwatch-reader.yaml" until it is re-applied. Its scans still run, and the node count
    is shown as not read, never as zero.
  * Node identity, the second purpose the decision named, is drawn since 2026-11-29
    (`engine/k8s_nodes.py`): each node and the cloud instance its `spec.providerID` names,
    by the shapes read from the cloud providers' own code (`docs/MULTICLOUD_ROADMAP.md`
    §13). It uses the same `get` and `list` on `nodes` and no new grant. A value that is
    not one of those shapes is reported as not established.
  * The EKS path inside the AWS scanner names its own reads, so it is unchanged.

**What enforces it.** `tests/test_k8s_plugin.py` (the role grants exactly the reads a
scan makes, and only reads) and `tests/test_clusters_fleet.py`.

---

## D39 · Take request counts from a runtime AI control? — **TAKEN: YES, COUNTS ONLY**

**The ask.** The AI dashboard shows how many requests a runtime AI control (a prompt
firewall) checked, blocked and flagged. The verdict lane (D2: MonitorCloud never inspects a
prompt) took detections only, so the number of requests checked was "not recorded".

**What was decided (the owner, 2026-11-29).** Yes: "start building 1, 3, 4, 5, 6, 7, 8, 9
and 10", where 10 named this change. Within these limits, which hold:
  * **Counts only.** A detection document may carry an optional `traffic` list: per
    target and time window, `requests`, `blocked` and `flagged`. No other field of a
    traffic row is read; a content field (prompt, response, matched text) is counted as
    skipped, exactly as in a detection.
  * **Pushed, never pulled.** The control sends the counts on the same ingest route; the
    hub calls nothing.
  * **Nothing is derived that was not sent.** With no counts, "requests checked" stays not
    recorded; a "safe" figure is never computed from detections.

**What enforces it.** `tests/test_d39_traffic.py`.

## D38 · Scan connected repositories for secrets, and import DAST results? — **TAKEN: YES, WITHIN NARROW LIMITS**

**The ask.** A dashboard shows secrets found in code and dynamic (DAST) test results.
MonitorCloud had neither: it read AWS secret posture only, and D20 keeps it from testing a
running application itself.

**What was decided (the owner, 2026-11-26).** Yes: "start building 1, 2, 3, 4, 5, 6 and 7",
where 7 was offered as an owner decision with these limits, which hold:
  * **Secrets: only in code MonitorCloud already holds.** The files of a repository an
    operator connected for code-to-cloud remediation (`iac_source`) are read by the
    existing content patterns (`engine/aws_sidescan.scan_text_secrets`). No new read, no
    new grant, no repository is fetched for this.
  * **A secret is never kept and never used.** Only its kind, file, line and a
    first-4...last-4 preview are returned. A found secret is never tried against the
    service it belongs to: "verifying" a credential is using it.
  * **DAST: import only.** An operator uploads a report their own scanner wrote (ZAP's
    Traditional JSON). MonitorCloud sends nothing to the application; D20 stands.
  * **What an imported report keeps** is what the dashboard shows: the alert, risk,
    confidence, CWE, HTTP method and the endpoint's scheme, host and path. Query strings,
    parameters, attack strings and evidence are dropped as the report is read.

**What enforces it.** `tests/test_dashboard_views.py`.