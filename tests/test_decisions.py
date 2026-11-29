"""The product decisions in docs/DECISIONS.md, enforced.

A decision recorded only in prose gets contradicted by code nobody checked against it.
These tests are the difference between "we decided not to do that" and "we haven't done
that yet" — which is exactly the distinction a sovereign buyer's security review is
probing when it asks.

Only the decisions with a testable consequence appear here:

  D2  no prompt or completion CONTENT enters the product  (Section F does the work;
      this asserts the guard the decision cites still exists)
  D4  no active adversarial probing of a customer's models, agents or guardrails
  D7  no dependency on the sibling Guardrail product

D1 and D6 are enforced by their own slices' suites (test_perm_ledger.py, test_mcp.py),
and D3 by test_cbom.py. D3 was first recorded here as deferred and then overruled — build
it — so what remains in this file for it is the BOUND rather than the deferral: that the
reversal covers cryptography only, that the CBOM emits no findings, and that it added no
API call or permission, which is the basis the slice was approved on.
"""
from __future__ import annotations

import ast
import functools
import glob
import os
import pathlib
import re
import sys

import pytest

from _layout import module_path
import _source_cache as SC                                                # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

DECISIONS = ROOT / "docs" / "DECISIONS.md"
_EXCLUDE = {".git", "node_modules", "frontend", "venv", ".venv", "__pycache__",
            "build", "dist", "htmlcov"}


@functools.lru_cache(maxsize=None)
def _app_modules():
    out = []
    for f in glob.glob(str(ROOT / "**" / "*.py"), recursive=True):
        rel = os.path.relpath(f, ROOT)
        if rel.split(os.sep)[0] in _EXCLUDE:
            continue
        out.append(f)
    return sorted(out)


@functools.lru_cache(maxsize=None)
def _src(path):
    return SC.text(path)

@functools.lru_cache(maxsize=None)
def _tree(path):
    """Each source file parsed once per run and shared by every test here: the tests only
    walk the tree, and re-parsing the whole repository per test was most of their time."""
    return SC.tree(path)


# ── the record itself ───────────────────────────────────────────────────────
def test_every_open_decision_has_a_recorded_answer():
    """The roadmap names six. A decision missing from the record is one that will be
    re-litigated in a meeting, or worse, answered accidentally by a commit."""
    doc = _src(DECISIONS)
    for d in ("D1", "D2", "D3", "D4", "D6", "D7"):
        assert re.search(rf"^## {d} ", doc, re.M), f"{d} has no entry in DECISIONS.md"
    assert "There is no D5" in doc, (
        "the roadmap skips D5; say so, or the next reader hunts for it")


def test_each_decision_states_an_answer_not_a_discussion():
    doc = _src(DECISIONS)
    for d in ("D1", "D2", "D3", "D4", "D6", "D7"):
        head = re.search(rf"^## {d} .*$", doc, re.M).group(0)
        assert "—" in head and head.rstrip().split("—")[-1].strip(), (
            f"{d}'s heading carries no verdict: {head}")


# ── D2: no prompt or completion content ─────────────────────────────────────
def test_d2_the_guard_it_cites_still_exists():
    """DECISIONS.md points at Section F. If Section F is deleted or renamed, the
    decision record becomes a claim with nothing behind it — which is worse than no
    record, because it reads as assurance."""
    tel = _src(ROOT / "tests" / "test_zero_telemetry.py")
    assert "F1. the ingest plane never reads model conversation content" in tel
    assert "def test_no_ingest_module_reads_model_conversation_content" in tel
    assert "def test_f1_rejects_the_poisoned_fixture" in tel, (
        "the tripwire must be proven to fire, or it is decoration")


# ── D4: never cross read-only into active probing ───────────────────────────
#: Method calls that would mean MonitorCloud invoked a model, agent or guardrail rather
#: than reading its configuration. Names, not substrings: `aws_aiguard` holds
#: "bedrock:invokemodel" as a STRING because it analyses policy text, and `aws_airules`
#: matches "InvokeModel" as a CloudTrail EVENT NAME. Neither is a call, and a grep
#: cannot tell the difference — an AST walk can.
_PROBING_CALLS = {
    "invoke_model", "invoke_model_with_response_stream",
    "invoke_agent", "invoke_inline_agent", "invoke_flow",
    "converse", "converse_stream",
    "apply_guardrail", "retrieve_and_generate",
    "invoke_endpoint", "invoke_endpoint_async",
    "invoke_agent_runtime",
}


def test_d4_no_module_invokes_a_model_agent_or_guardrail():
    """The written answer to "do you red-team?" is no, and this is what makes it a fact
    rather than a position. Adversarial probing spends the customer's inference budget
    and produces, in their own CloudTrail, the exact signature AITHR-01 exists to alarm
    on — we would be generating the events our own detection hunts."""
    offenders = []
    for f in _app_modules():
        if os.path.basename(f).startswith("test_"):
            continue
        try:
            tree = _tree(f)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr in _PROBING_CALLS:
                offenders.append(f"{os.path.relpath(f, ROOT)}:{node.lineno} "
                                 f"-> .{node.func.attr}()")
    assert not offenders, (
        "MonitorCloud invokes a model/agent/guardrail, crossing the read-only-of-CONFIG "
        f"charter and contradicting D4: {offenders}")


def test_d4_the_ast_check_would_actually_catch_a_call():
    """The control for the test above. An AST walk that matched nothing would pass on an
    empty codebase just as happily as on a clean one."""
    tree = ast.parse("client.invoke_model(modelId='x', body=b'')")
    hits = [n for n in ast.walk(tree)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and n.func.attr in _PROBING_CALLS]
    assert hits, "the detector does not detect"


def test_d4_string_constants_are_not_mistaken_for_calls():
    """aws_aiguard names these actions to reason about POLICY TEXT, and aws_airules
    matches them as CloudTrail event names. A substring check would flag both and force
    someone to weaken the guard to get a green suite."""
    tree = ast.parse('ACTIONS = ("bedrock:invokemodel", "bedrock:converse")\n'
                     'if ev == "InvokeModel": pass')
    hits = [n for n in ast.walk(tree)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
            and n.func.attr in _PROBING_CALLS]
    assert not hits


#: The same line in the other clouds' SDKs (D15 rule 4): calls that RUN a model rather
#: than read its configuration. Azure OpenAI / AI Inference, Vertex / Agent Platform, OCI
#: Generative AI, and the inference half of Alibaba PAI-EAS. Several are generic words
#: (``predict``, ``chat``, ``complete``), so — like D11's SDK verbs — they apply only to
#: providers/ modules, where every attribute call is an SDK call.
_SDK_PROBING_CALLS = {
    "get_chat_completions", "get_completions", "get_embeddings", "complete",
    "generate_content", "stream_generate_content", "count_tokens", "predict",
    "raw_predict", "stream_raw_predict", "direct_predict", "server_streaming_predict",
    "chat", "generate_text", "summarize_text", "embed_text", "rerank_text",
    "invoke_endpoint", "invoke_service",
}
#: ``client.chat.completions.create(...)`` — the openai-style surface Azure OpenAI uses.
_SDK_PROBING_CREATE_ON = {"completions", "responses", "embeddings"}


def _sdk_probing_calls(tree):
    out = []
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)):
            continue
        name = n.func.attr
        if name in _SDK_PROBING_CALLS or name in _PROBING_CALLS:
            out.append((name, n.lineno))
        elif name == "create" and isinstance(n.func.value, ast.Attribute) \
                and n.func.value.attr in _SDK_PROBING_CREATE_ON:
            out.append((f"{n.func.value.attr}.create", n.lineno))
    return out


def test_d4_no_provider_module_runs_a_model():
    offenders = []
    for f in sorted(glob.glob(str(ROOT / "providers" / "*.py"))):
        for name, line in _sdk_probing_calls(_tree(f)):
            offenders.append(f"{os.path.relpath(f, ROOT)}:{line} -> .{name}()")
    assert not offenders, (
        "a provider plugin runs a model/agent instead of reading its configuration, "
        f"contradicting D4 (and D15 rule 4): {offenders}")


def test_d4_the_sdk_check_would_catch_a_probing_stub_provider():
    stub = ast.parse("aoai.chat.completions.create(model='m', messages=[])\n"
                     "vertex.generate_content('hi')\n"
                     "genai.chat(chat_details)\n"
                     "client.deployments.list()\n"
                     "client.models.create(spec)\n")
    caught = {n for n, _ in _sdk_probing_calls(stub)}
    assert {"completions.create", "generate_content", "chat"} <= caught
    assert "list" not in caught and "create" not in caught


#: The same line at the REST layer: a URL path that RUNS a model or an agent, which a
#: transport that builds URLs itself (rather than calling an SDK method) would send. Each
#: from the vendor's own definition:
#:   * Azure OpenAI, data-plane inference spec (azure-rest-api-specs
#:     cognitiveservices/data-plane/OpenAIInference/stable/2024-10-21, under /openai):
#:     /deployments/{d}/chat/completions, /completions, /embeddings, /audio/transcriptions,
#:     /audio/translations, /images/generations;
#:   * Vertex AI, the aiplatform v1 discovery document's methods: :predict, :rawPredict,
#:     :streamRawPredict, :directPredict, :serverStreamingPredict, :explain,
#:     :generateContent, :streamGenerateContent, :countTokens, :computeTokens,
#:     :embedContent, and an Agent Engine's :query and :streamQuery;
#:   * Alibaba PAI-EAS: <EAS_ENDPOINT>/api/predict/<service> on *.pai-eas.aliyuncs.com;
#:   * OCI Generative AI inference (the oci SDK's generative_ai_inference client):
#:     /actions/chat, /actions/generateText, /actions/embedText, /actions/summarizeText,
#:     /actions/rerankText, /actions/applyGuardrails.
#: Scanned in providers/ and hub/, where URLs are built. Not in engine/, which names Azure
#: data actions (".../chat/completions/action") as POLICY TEXT and builds no URL (rule 8).
_REST_INFERENCE = re.compile(
    r"/(chat/completions|completions|embeddings|images/generations"
    r"|audio/(transcriptions|translations))\b"
    r"|:(predict|rawPredict|streamRawPredict|directPredict|serverStreamingPredict|explain"
    r"|generateContent|streamGenerateContent|countTokens|computeTokens|embedContent"
    r"|query|streamQuery)\b"
    r"|/api/predict/|pai-eas\.aliyuncs\.com"
    r"|/actions/(chat|generateText|embedText|summarizeText|rerankText|applyGuardrails)\b"
    r"|inference\.generativeai\.")


def _rest_inference_literals(tree):
    """(text, line) for every string literal, and every literal piece of an f-string, that
    names an inference path."""
    return [(n.value, n.lineno) for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str)
            and _REST_INFERENCE.search(n.value)]


def test_d4_no_transport_builds_an_inference_path():
    offenders = []
    for f in sorted(glob.glob(str(ROOT / "providers" / "*.py"))
                    + glob.glob(str(ROOT / "hub" / "*.py"))):
        for text, line in _rest_inference_literals(_tree(f)):
            offenders.append(f"{os.path.relpath(f, ROOT)}:{line} -> {text[:80]!r}")
    assert not offenders, (
        "a transport builds a URL that runs a model or an agent, contradicting D4: "
        f"{offenders}")


def test_d4_the_rest_check_would_catch_an_inference_url():
    stub = ast.parse(
        'a = f"https://{acct}.openai.azure.com/openai/deployments/{d}/chat/completions"\n'
        'b = "v1/projects/p/locations/l/endpoints/e:generateContent"\n'
        'c = f"{name}:streamQuery"\n'
        'd = "http://1.cn-hangzhou.pai-eas.aliyuncs.com/api/predict/svc"\n'
        'e = "/20231130/actions/chat"\n')
    assert len(_rest_inference_literals(stub)) == 5
    reads = ast.parse(
        'a = f"{acct}/deployments?api-version=2024-10-01"\n'
        'b = "v1/{parent}/reasoningEngines"\n'
        'c = "v1/organizations/1:searchAllResources"\n'
        'd = "Microsoft.CognitiveServices/accounts/deployments/read"\n')
    assert _rest_inference_literals(reads) == []


def test_d4_every_permission_we_request_is_read_shaped():
    """The other half of the same promise. A ledger entry for a mutating action would be
    the first step across the line, and it would arrive in a policy document rather than
    in code."""
    from engine import aws_perm_ledger as L
    verbs = ("Get", "List", "Describe", "BatchGet", "Simulate", "Lookup", "Search")
    bad = sorted({r.action for reqs in L.REQUIREMENTS.values() for r in reqs
                  if ":" in r.action
                  and not r.action.split(":", 1)[1].startswith(verbs)})
    assert not bad, f"the permission ledger requests non-read actions: {bad}"


def test_d4_is_recorded_as_scope_not_merely_as_an_answer():
    """"We answered no" and "that is out of scope" are different artifacts. The first is
    a position; the second lets a buyer plan, and is the honest form when the truthful
    version is that we will never build it."""
    doc = _src(DECISIONS)
    assert "## Declared non-goals" in doc
    assert "Out of scope" in doc.split("| **D4**")[1].split("|")[2]


def test_d4_covers_the_agentic_form_and_not_only_endpoint_probing():
    """The first draft of this record named endpoint probing alone, which answers the
    easier half. Agentic red teaming — driving the customer's OWN tool-executing agent —
    causes real WRITES by construction: the agent under test does not know the
    instruction is a drill, and neither does whatever it writes to. The roadmap calls it
    the highest-consequence item on its skip list, and an entry that omits it would let
    somebody build it while believing D4 permitted it."""
    body = _src(DECISIONS).split("## Declared non-goals")[1].split("### Also out of")[0]
    assert "Agentic red teaming" in body
    assert "writes" in body.lower()
    assert "not behind a flag" in body.lower(), (
        "a flag would make it a supported capability with a support burden and an "
        "incident path; the record has to close that door explicitly")


def test_d4_states_what_we_offer_instead():
    """A non-goal that only says no reads as a gap. The alternative is the reason this
    is a stronger answer than the capability would have been."""
    # Whitespace-collapsed: the doc is hard-wrapped, so "pen-test ingest" legitimately
    # spans a line break. A test that fails on where a paragraph wrapped is testing the
    # formatter, not the content, and the temptation on seeing it red is to reflow the
    # prose to satisfy it.
    body = re.sub(r"\s+", " ", _src(DECISIONS).split("## Declared non-goals")[1]).lower()
    for alt in ("toxic flow", "exploitability", "pen-test ingest"):
        assert alt in body, f"the scope statement never names {alt}"


def test_the_non_goals_do_not_silently_rule_on_the_rest_of_the_skip_list():
    """The roadmap recommends declining several further items. Promoting a
    recommendation to a ruling nobody made is how a scope document stops being worth
    reading, so those are referenced and explicitly NOT recorded as decided."""
    body = _src(DECISIONS).split("## Declared non-goals")[1]
    assert "not** recorded as decisions here" in body or            "not recorded as decisions here" in body
    assert "AI_CNAPP_ROADMAP.md" in body


# ── D7: no dependency on the sibling Guardrail ──────────────────────────────
_SIBLING_MARKERS = ("ai_runtime_guardrail", "ai-runtime-guardrail",
                    "prompt_firewall", "prompt-firewall")


def test_d7_nothing_depends_on_the_sibling_product():
    """Measured, not assumed: 11 commits, no Dockerfile, no console entry point, no
    release workflow. A promising prototype is not something another product's roadmap
    can be made contingent on."""
    offenders = []
    for f in _app_modules():
        if os.path.relpath(f, ROOT).startswith("tests" + os.sep):
            continue
        low = _src(f).lower()
        for m in _SIBLING_MARKERS:
            if m in low:
                offenders.append(f"{os.path.relpath(f, ROOT)} -> {m}")
    assert not offenders, (
        f"MonitorCloud references the sibling Guardrail product: {offenders}. D7 says it "
        f"may only ever be an OPTIONAL detection source behind the connector plane, "
        f"never a prerequisite.")


def test_d7_the_ai_detection_story_stands_alone():
    """The reason D7 costs nothing: the detections it might have depended on derive from
    CloudTrail, which every account already has."""
    import ast as _ast
    src = _src(module_path("aws_airules.py"))
    imported = set()
    for node in _ast.walk(_ast.parse(src)):
        if isinstance(node, _ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, _ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    external = {m for m in imported if m.startswith("aws_")} - {"aws_cdr",
                                                                "aws_deepplane"}
    assert not external, (
        f"the LLMjacking rule pack grew a dependency beyond CloudTrail-derived "
        f"sources: {external}")


# ── D3 is deliberately unenforced, and says why ─────────────────────────────
def test_d3_is_recorded_as_built_and_bounded():
    """D3 was first recorded as deferred and then overruled: build it. What the record
    must still carry is the BOUND — reversing the xBOM skip for cryptography is not
    reversing it for AIBOM/HBOM/QBOM, and an entry that omits that reopens the whole
    question every time someone reads it."""
    doc = _src(DECISIONS)
    body = doc.split("## D3")[1].split("## D4")[0]
    assert "BUILT" in body
    assert "AIBOM" in body and "stay skipped" in body
    assert "inventory, not a verdict" in body, (
        "the record must say the CBOM emits no findings, or someone will add one")


def test_d3_added_no_api_call_and_no_permission():
    """The decision was approved on the basis that the material is already read. If a
    future edit adds a dedicated fetch or an IAM action for the CBOM, the justification
    for the slice no longer holds and this is where that surfaces."""
    from engine import aws_perm_ledger as L
    acts = {r.action for reqs in L.REQUIREMENTS.values() for r in reqs}
    assert not any("cbom" in a.lower() for a in acts)
    src = _src(module_path("aws_cbom.py"))
    assert "boto3" not in src.replace("no boto3", "")


# ── D16: one hub serves every sovereign partition, without crossing them ─────
def test_d16_one_hub_serves_every_partition_without_crossing_them(monkeypatch):
    """Clients for all three Azure partitions, built and used in ONE process in
    interleaved order, each reach only their own hosts. A shared cache, a process-wide
    SDK default or a reused client would show up here as a host from another partition."""
    pytest.importorskip("azure.identity")
    import time
    from _egress_replay import egress_replay
    from engine import cnapp_endpoints
    from providers import azure_client as C
    monkeypatch.setattr(time, "sleep", lambda s: None)        # the SDK's retry backoff
    tenant, app = "72f988bf-86f1-41af-91ab-2d7cd011db47", "11111111-2222-3333-4444-555555555555"
    scope = "azure.sub.0b1f6471-1bf0-4dda-aec3-111122223333"
    creds = {env: C.credential(env, tenant, app, "client_secret", secret="s")
             for env in C.CLOUDS}
    sources = {env: C.ResourceGraphSource(creds[env], env, scope) for env in C.CLOUDS}
    assert len({s.base_url for s in sources.values()}) == len(C.CLOUDS)
    for env in ("usgov", "public", "china", "usgov", "china", "public"):
        hosts = cnapp_endpoints.get("azure", env)
        assert sources[env].base_url == f"https://{hosts.inventory[0]}/"
        with egress_replay() as seen:
            with pytest.raises(Exception):
                creds[env].get_token(f"https://{hosts.inventory[0]}/.default")
        assert {h for _how, h in seen} == {hosts.token[0]}, env



# ── D25: the AGPL dissect readers are not shipped while the decision is open ────
def test_d25_no_agpl_dissect_in_the_shipped_tree():
    """D25 is the owner's: shipping Fox-IT's AGPL-3.0 dissect readers would change the
    hub's distribution terms. Until it is answered, nothing MonitorCloud ships imports them
    or pins them, and the side-scan's filesystem readers stay stdlib-only."""
    offenders = []
    for f in _app_modules():
        for node in ast.walk(_tree(f)):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            if any(n == "dissect" or n.startswith("dissect.") for n in names):
                offenders.append(os.path.relpath(f, ROOT))
    for req in glob.glob(str(ROOT / "requirements*.txt")):
        for line in open(req, encoding="utf-8"):
            if line.split("#", 1)[0].strip().lower().startswith("dissect"):
                offenders.append(os.path.relpath(req, ROOT))
    assert not offenders, f"dissect (AGPL-3.0) imported or pinned, D25 is open: {offenders}"
    doc = _src(DECISIONS)
    head = re.search(r"^## D25 .*$", doc, re.M).group(0)
    assert "—" in head and "OPEN" in head
    assert "AGPL-3.0-or-later" in doc.split("## D25")[1]


# ── D27: no CI wrapper defaults to an image MonitorCloud publishes ─────────────────
def test_d27_no_wrapper_defaults_to_a_runner_image():
    """D27 was the owner's, and is TAKEN (2026-11-23): publish a signed runner image and
    list the wrappers, once a release owner, a signing key, the redistribution review and
    a publisher identity exist. The decision keeps option (b)'s rule: every CI wrapper
    takes the image as an input the customer fills, pinned by digest, with no default --
    before publication and after it."""
    yaml = pytest.importorskip("yaml")

    def load(rel, split=False):
        text = (ROOT / rel).read_text(encoding="utf-8")
        return yaml.safe_load(text.split("\n---\n", 1)[0] if split else text)
    gh = load(".github/actions/overwatch-scan/action.yml")["inputs"]["runner-image"]
    gl = load("deploy/ci/gitlab/templates/overwatch-scan.yml", split=True)["spec"]["inputs"]
    ado = {p["name"]: p for p in load("deploy/ci/azure-devops/overwatch-scan.yml")["parameters"]}
    orb = load("deploy/ci/circleci/orb.yml")
    cb = load("deploy/ci/aws-codebuild/buildspec.yml")["env"]["variables"]
    gcb = load("deploy/ci/google-cloud-build/cloudbuild.yaml")["substitutions"]
    harness = load("deploy/ci/harness/overwatch-scan-step.yaml")["template"]["spec"]["spec"]
    groovy = (ROOT / "deploy/ci/jenkins/vars/overwatchScan.groovy").read_text(encoding="utf-8")
    assert "default" not in gh and "default" not in gl["runner-image"]
    assert "default" not in ado["runnerImage"]
    assert "default" not in orb["commands"]["scan"]["parameters"]["runner-image"]
    assert "default" not in orb["jobs"]["scan"]["parameters"]["runner-image"]
    assert cb["OW_RUNNER_IMAGE"] == "" and gcb["_OW_RUNNER_IMAGE"] == ""
    assert harness["image"].startswith("<+input>")
    assert "(config.runnerImage ?: '')" in groovy
    doc = _src(DECISIONS)
    head = re.search(r"^## D27 .*$", doc, re.M).group(0)
    assert "—" in head and "TAKEN" in head and "OPEN" not in head
    body = doc.split("## D27", 1)[1].split("\n## D28", 1)[0]
    for duty in ("release owner", "signing key", "redistribution review",
                 "publisher identity"):
        assert duty in body, duty


# ── D29: no shared SCM app; each workspace registers its own ────────────────────
def test_d29_no_shared_scm_app_is_published_or_assumed():
    """D29 was the owner's, and is TAKEN (2026-11-23) as NO: one public GitHub App is one
    private key for every customer and a relay MonitorCloud would have to run. The shipped
    manifest stays a PRIVATE app the customer registers, it asks for no contents
    permission, and the hub holds no app identity of its own: every credential arrives
    with a connection."""
    import json as _json
    from hub import cnapp_scm as H
    manifest = _json.loads(_src(ROOT / "deploy" / "scm" / "github" / "app-manifest.json"))
    assert manifest["public"] is False
    assert manifest["default_permissions"] == H.GITHUB_REQUIRED
    assert "contents" not in manifest["default_permissions"]
    assert manifest["default_events"] == ["pull_request"]
    assert "<" in manifest["name"] and "example" in manifest["hook_attributes"]["url"]
    # No app id, installation id or key is baked into the product.
    for rel in ("hub/cnapp_scm.py", "engine/cnapp_scm.py", "hub/cnapp_api.py"):
        src = _src(ROOT / rel)
        assert "BEGIN RSA PRIVATE KEY" not in src and "BEGIN PRIVATE KEY" not in src, rel
        assert not re.search(r"app_id\s*=\s*[\"']?\d{3,}", src), rel
    doc = _src(DECISIONS)
    head = re.search(r"^## D29 .*$", doc, re.M).group(0)
    assert "—" in head and "TAKEN" in head and "NO" in head and "OPEN" not in head


# ── D20: no active testing; D34: no DNS lookups of the customer's names ──────────────
def test_d20_no_active_testing_tool_is_shipped():
    """The owner kept D4 (2026-11-25): no DAST or red-team tool runs from the hub or the
    runner. Results the customer runs are still ingested."""
    for f in _app_modules():
        for node in ast.walk(_tree(f)):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            else:
                continue
            assert not [n for n in names if n.split(".")[0] in ("zapv2", "zap")], f
    for f in glob.glob(str(ROOT / "deploy" / "**" / "*"), recursive=True):
        if os.path.isfile(f) and f.endswith((".yaml", ".yml", ".json", ".tf", "Dockerfile")):
            text = _src(f).lower()
            assert "zaproxy" not in text and "projectdiscovery/nuclei" not in text, f


_OUTWARD = ("engine/cnapp_outward.py", "engine/azure_dns.py", "engine/gcp_dns.py",
            "engine/k8s_checks.py")


def test_d34_the_outward_modules_send_no_dns_query():
    """The owner decided (2026-11-25): the outward view is record-only. No module that
    reads DNS records resolves a name, and nothing in the app imports a DNS resolver."""
    for rel in _OUTWARD:
        src = _src(ROOT / rel)
        tree = ast.parse(src, rel)
        imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import)
                    for a in n.names}
        imported |= {(n.module or "").split(".")[0] for n in ast.walk(tree)
                     if isinstance(n, ast.ImportFrom)}
        assert not imported & {"socket", "dns"}, rel
        assert "getaddrinfo" not in src and "gethostbyname" not in src, rel
    for f in _app_modules():
        for node in ast.walk(_tree(f)):
            if isinstance(node, ast.Import):
                assert not [a for a in node.names if a.name.split(".")[0] == "dns"], f
            elif isinstance(node, ast.ImportFrom):
                assert (node.module or "").split(".")[0] != "dns", f


def test_d20_d34_d35_d37_d38_d39_are_on_record():
    doc = _src(DECISIONS)
    for d, word in (("D20", "NO"), ("D34", "NO"), ("D35", "TAKEN"), ("D37", "TAKEN"), ("D38", "TAKEN"),
                    ("D39", "TAKEN")):
        head = re.search(rf"^## {d} .*$", doc, re.M).group(0)
        assert "—" in head and word in head.split("—")[-1], head
