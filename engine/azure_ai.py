#!/usr/bin/env python3
"""azure_ai.py — AI-SPM on Azure: Azure OpenAI / AI Foundry accounts, their model
deployments' content filters, Azure Machine Learning workspaces and Azure AI Search, the
vector store a RAG application retrieves from (AccuKnox parity P5.1).

``AZ-AI-01`` (``engine/azure_checks``) is the toxic pair on an AI services account: keys
accepted from every network. This module holds the posture around it, ``AZ-AI-02`` to
``AZ-AI-12``. The AI blast radius, an AI resource's managed identity reaching Owner or a
classified store, is decided on the access graph (``AZ-AI-13`` / ``AZ-AI-14`` in
``engine/azure_graph``), because it is a question of reachability, not of one record.

WHAT IS READ
------------
* Resource Graph: the AI services accounts (``ai_account``), Machine Learning workspaces
  (``ml_workspace``, a Foundry hub is one) and AI Search services (``search_service``).
* Resource Manager, declared in ``engine/azure_arm.READS`` (the allowlist the reader
  enforces): an OpenAI / Foundry account's ``deployments`` and ``raiPolicies``, and its
  ``diagnosticSettings``. Every one is a ``.../read`` that Reader carries.

WHAT IS NEVER READ (D2, D8)
--------------------------
No prompt, completion, log line, document or vector. The diagnostic check reads the
SETTING that decides where request logs go, never the logs. The AI Search checks read the
service's configuration; the index contents are not read, and every AI Search message says
so, because a vector-store finding silent on contents reads as "contents checked, clean".

THE CONTENT FILTER IS JUDGED AS CONFIGURED, NEVER AS EFFECTIVE
-------------------------------------------------------------
A deployment's filter is named on the DEPLOYMENT (``raiPolicyName``), never on its account,
so each deployment is judged against the account's own listing of that policy. A harm
category (hate, sexual, self-harm, violence) switched off or set not to block, a prompt
shield switched off, or completion filtering made asynchronous is a FAIL. A PASS states
that the policy is configured to block; it is not a claim about how well the classifier
catches anything, which no configuration read can establish (the AI roadmap's refusal
list: no guardrail-efficacy claims). A deployment that names no policy, or a policy the
listing does not hold, is a WARN naming what would settle it.

CLASSIFICATION
--------------
The customer-managed-key and high-business-impact checks apply to a resource tagged as
holding classified data, by the tag vocabulary every other store uses
(``azure_public_data.crown``); an untagged resource is not judged by them.

The gap rules are ``engine/azure_cis``'s: a read with a gap is NOT EVALUATED, nothing in a
family is INFO, an unreported property is a WARN unless Azure documents its absence.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

import re
from typing import Dict, List, Mapping, Optional, Tuple

from engine import aws_checkdef as D
from engine import azure_arm as A
from engine import azure_cis as CIS
from engine import azure_graph
from engine import azure_public_data as PD
from engine.azure_inventory import QUERIES, ResourceRecord, Snapshot

SECTION = "AZ-AI"

#: Every AI-search message carries this: configuration only, never the corpus (D8).
CONTENTS_NOT_READ = "configuration only; the index's documents and vectors are not read"

_NETWORK = {"PCI-DSS": "1.3.1", "HIPAA": "164.312(e)(1)", "SOC2": "CC6.6", "NIST": "SC-7"}
_SHARED_CRED = {"PCI-DSS": "8.2.2", "HIPAA": "164.312(d)", "SOC2": "CC6.1", "NIST": "IA-2"}
_CMK = {"PCI-DSS": "3.6.4", "HIPAA": "164.312(a)(2)(iv)", "SOC2": "CC6.1", "NIST": "SC-12(1)"}
_AT_REST = {"PCI-DSS": "3.4", "HIPAA": "164.312(a)(2)(iv)", "SOC2": "CC6.1", "NIST": "SC-28"}
_LOGGING = {"PCI-DSS": "10.2", "HIPAA": "164.312(b)", "SOC2": "CC7.2", "NIST": "AU-2"}
#: The AWS guardrail checks' tuple (AIGRD-01/02): a content filter is configuration.
_GUARDRAIL = {"PCI-DSS": "6.4.1", "HIPAA": "164.312(c)(1)", "SOC2": "CC6.8", "NIST": "CM-6"}


def _perm(name: str, why: str) -> D.Perm:
    if name in QUERIES:
        return D.Perm(QUERIES[name].action, why, provider="azure")
    return D.Perm(A.READS[name].action, why, provider="azure")


def _def(cid, severity, compliance, remediation, risk, impact, steps, reads):
    return D.CheckDef(id=cid, section=SECTION, severity=severity, compliance=compliance,
                      remediation=remediation, risk=risk, impact=impact, steps=tuple(steps),
                      permissions=tuple(_perm(n, why) for n, why in reads), provider="azure")


_ACCT = ("ai_account", "read each AI services account's settings")
_ML = ("ml_workspace", "read each Machine Learning workspace's settings")
_SEARCH = ("search_service", "read each AI Search service's settings")

DEFS: Dict[str, D.CheckDef] = {d.id: d for d in (
    _def("AZ-AI-02", "MEDIUM", _SHARED_CRED,
         "az resource update --ids <ACCOUNT_ID> --set properties.disableLocalAuth=true",
         "The Azure AI services account (a Foundry resource, Azure OpenAI or a single-service "
         "account) still accepts its two API keys. A key is a long-lived shared secret that "
         "is not tied to a person and works without Entra ID, Conditional Access or MFA. "
         "Every holder can call the account's model deployments at its owner's expense and "
         "read what the account stores (agents, threads, uploaded files, fine-tuning data). "
         "Nothing in the sign-in logs says who did it. AZ-AI-01 reports the account whose keys "
         "also work from every network.",
         "Anyone holding a key can use the account's models and read its data without an "
         "identity.",
         ["Move every client to Entra ID (a managed identity with a Cognitive Services role).",
          "Set properties.disableLocalAuth to true on the account.",
          "Regenerate both keys, then re-scan and confirm AZ-AI-02 passes."],
         [_ACCT]),
    _def("AZ-AI-03", "MEDIUM", _NETWORK,
         "az resource update --ids <ACCOUNT_ID> --set properties.publicNetworkAccess=Disabled",
         "The AI services account accepts connections from every network. Public network "
         "access is not disabled and its firewall's default action is not Deny (an account "
         "with no network rules accepts every network, as Azure documents). Authentication "
         "still applies. But a leaked key or a stolen token works from anywhere, and the "
         "endpoint is open to credential stuffing and to model abuse that the owner pays for.",
         "A leaked credential for the account is usable from any network.",
         ["Create a private endpoint, or add the virtual networks and IP ranges that need "
          "the account.",
          "Set the network default action to Deny, or disable public network access.",
          "Re-scan and confirm AZ-AI-03 passes."],
         [_ACCT]),
    _def("AZ-AI-04", "MEDIUM", _CMK,
         "az resource update --ids <ACCOUNT_ID> --set properties.encryption.keySource="
         "Microsoft.KeyVault properties.encryption.keyVaultProperties.keyName=<KEY> "
         "properties.encryption.keyVaultProperties.keyVaultUri=<VAULT_URI>",
         "The AI services account is tagged as holding classified data but its data at rest "
         "(uploaded files, fine-tuning data, agent threads, stored completions) is encrypted "
         "with Microsoft-managed keys. A customer-managed key is the organization's own "
         "way to revoke access to that data and puts every use of it in the vault's audit "
         "log. Without one, nothing the organization holds can make the stored data "
         "unreadable.",
         "Classified AI data cannot be revoked or audited through a key the organization "
         "holds.",
         ["Create a key in a vault with purge protection and grant the account's managed "
          "identity wrap and unwrap rights on it.",
          "Set the account's encryption to Microsoft.KeyVault with that key.",
          "Re-scan and confirm AZ-AI-04 passes."],
         [_ACCT]),
    _def("AZ-AI-05", "MEDIUM", _LOGGING,
         "az monitor diagnostic-settings create --name <NAME> --resource <ACCOUNT_ID> "
         "--workspace <WORKSPACE_ID> --logs '[{\"category\":\"Audit\",\"enabled\":true},"
         "{\"category\":\"RequestResponse\",\"enabled\":true}]'",
         "No diagnostic setting exports the AI services account's Audit or RequestResponse "
         "logs. Those categories record who called which deployment, when and with what "
         "result. An LLMjacking investigation, the scoping of a key leak or a sudden cost "
         "increase needs this evidence. The platform keeps none of it unless a setting sends "
         "it somewhere. This check reads only the setting, never the logs. It asks for "
         "operation metadata, not prompt or completion text.",
         "Model use on the account leaves no audit record to investigate.",
         ["Create a diagnostic setting that sends the Audit and RequestResponse categories "
          "(or the audit category group) to a Log Analytics workspace or storage account.",
          "Confirm the destination's retention meets your investigation window.",
          "Re-scan and confirm AZ-AI-05 passes."],
         [_ACCT, ("ai_diagnostics", "read each AI services account's diagnostic settings")]),
    _def("AZ-AI-06", "HIGH", _GUARDRAIL,
         "az rest --method put --url \"<ACCOUNT_ID>/raiPolicies/<POLICY>?api-version="
         "2024-10-01\" --body @blocking-content-filter.json",
         "A model deployment's content-filter policy, as configured, turns a harm category "
         "(hate, sexual, self-harm, violence) or a prompt shield off, sets it to annotate "
         "instead of block, or filters completions asynchronously. In the last case, streamed "
         "output reaches the caller before the filter decides on it. The filter is named on "
         "the deployment, not the account, and one deployment's policy says nothing about "
         "another's. This check judges the configuration only. It makes no claim about how "
         "well a filter that is on catches anything.",
         "Content the organization's policy says to block can reach users and downstream "
         "tools through this deployment.",
         ["Confirm whether the relaxed filter was approved (modified content filtering is "
          "an approval Microsoft grants per subscription) and for which use case.",
          "Point the deployment at a policy whose harm categories and prompt shields block, "
          "in Default or Blocking mode.",
          "Re-scan and confirm AZ-AI-06 passes."],
         [_ACCT, ("ai_deployments", "list each OpenAI / Foundry account's model deployments"),
          ("ai_rai_policies", "read each OpenAI / Foundry account's content-filter policies")]),
    _def("AZ-AI-07", "MEDIUM", _NETWORK,
         "az ml workspace update --name <WORKSPACE> --resource-group <RG> "
         "--public-network-access Disabled",
         "The Azure Machine Learning workspace (or Foundry hub) accepts requests from the "
         "public network. The workspace is the entry point to its datastores, models, compute "
         "and connection secrets. With public access on, a stolen token for anyone with a role "
         "on it can be used from any network. Private endpoints protect nothing while the "
         "public path stays open.",
         "The workspace and what it gives access to are reachable from any network.",
         ["Create private endpoints for the workspace and its dependent resources.",
          "Set the workspace's public network access to Disabled.",
          "Re-scan and confirm AZ-AI-07 passes."],
         [_ML]),
    _def("AZ-AI-08", "LOW", _AT_REST,
         "az ml workspace create --name <WORKSPACE> --resource-group <RG> --file "
         "workspace-hbi.yml",
         "The Machine Learning workspace is tagged as holding classified data but was not "
         "created with the high-business-impact flag (hbiWorkspace). The flag reduces the "
         "diagnostic data the service collects and encrypts the local scratch disks of the "
         "workspace's compute, where training data is staged. The flag can be set only when "
         "the workspace is created.",
         "Classified training data is staged on unencrypted scratch disks and in diagnostic "
         "telemetry.",
         ["Create a replacement workspace with hbi_workspace: true and a customer-managed "
          "key.",
          "Move the datastores, models and jobs to it, then retire the old workspace.",
          "Re-scan and confirm AZ-AI-08 passes."],
         [_ML]),
    _def("AZ-AI-09", "MEDIUM", _CMK,
         "az ml workspace create --name <WORKSPACE> --resource-group <RG> --file "
         "workspace-cmk.yml",
         "The Machine Learning workspace is tagged as holding classified data but its "
         "encryption does not use a customer-managed key. Its metadata, job artifacts and "
         "the service-side copies of its data are then encrypted with Microsoft-managed keys "
         "only, so the organization cannot revoke access to them or audit their use. The "
         "key is chosen when the workspace is created.",
         "Classified ML data cannot be revoked or audited through a key the organization "
         "holds.",
         ["Create a replacement workspace with a customer_managed_key in a vault with purge "
          "protection.",
          "Migrate the workload, then retire the old workspace.",
          "Re-scan and confirm AZ-AI-09 passes."],
         [_ML]),
    _def("AZ-AI-10", "MEDIUM", _NETWORK,
         "az resource update --ids <SERVICE_ID> --set properties.publicNetworkAccess=Disabled",
         "The Azure AI Search service is the vector and keyword index a RAG application "
         "retrieves from. It accepts requests from every network. Public network access is on "
         "and no IP rule narrows it. The index holds the corpus the application answers "
         "from. A leaked query or admin key, or a stolen token, can read or rewrite it from "
         "anywhere. This check reads configuration only and does not read the index.",
         "The retrieval corpus is reachable from any network.",
         ["Create a private endpoint, or add IP rules for the clients that need the service.",
          "Disable public network access once clients use the private path.",
          "Re-scan and confirm AZ-AI-10 passes."],
         [_SEARCH]),
    _def("AZ-AI-11", "MEDIUM", _SHARED_CRED,
         "az search service update --name <SERVICE> --resource-group <RG> "
         "--disable-local-auth true",
         "The AI Search service accepts API keys. An admin key creates, rewrites and deletes "
         "indexes and reads every document. A query key reads every document in every index. "
         "Keys are shared secrets embedded in apps and notebooks. They are not tied to a person "
         "and leave no identity in the logs. So one leaked key allows a read of the whole "
         "corpus without any warning, or a write that poisons what the application retrieves.",
         "A leaked key reads, or poisons, the retrieval corpus without an identity.",
         ["Move clients to Entra ID with Search Index Data Reader / Contributor roles.",
          "Disable local (key) authentication on the service.",
          "Regenerate the admin keys, then re-scan and confirm AZ-AI-11 passes."],
         [_SEARCH]),
    _def("AZ-AI-12", "MEDIUM", _CMK,
         "az resource update --ids <SERVICE_ID> --set "
         "properties.encryptionWithCmk.enforcement=Enabled",
         "The AI Search service is tagged as holding classified data and does not enforce "
         "customer-managed-key encryption. Without enforcement an index can be created on "
         "Microsoft-managed keys, and the corpus it holds (the documents a RAG application "
         "answers from) cannot be revoked or audited through a key the organization holds. "
         "This check reads the service's policy, not the index definitions.",
         "Classified retrieval data can be encrypted with keys the organization cannot revoke.",
         ["Encrypt every index with a customer-managed key.",
          "Set the service's encryptionWithCmk enforcement to Enabled.",
          "Re-scan and confirm AZ-AI-12 passes."],
         [_SEARCH]),
)}

D.register(*DEFS.values())


# ── evaluation ───────────────────────────────────────────────────────────────
_low = CIS._low
_prop = CIS._prop
_unstated = CIS._unstated


def _ai_keys(ctx, r):
    # Azure documents the absence: local (key) auth is on unless disableLocalAuth is true.
    if _prop(r, "disableLocalAuth") is True:
        return "PASS", "Key authentication is disabled; only Entra ID tokens are accepted"
    return "FAIL", "The account accepts its API keys (disableLocalAuth is not true)"


def _ai_network(ctx, r):
    # The same verdict AZ-AI-01's network half reaches (azure_checks judges
    # publicNetworkAccess and the firewall's default action this way); imported here, not
    # at the top, because azure_checks imports this module.
    from engine import azure_checks
    got = azure_checks._open_to_all_networks(r, "account")
    if got is None:
        return "FAIL", "The account has no network rules, so it accepts every network"
    if got[0] == "PASS" and _low(_prop(r, "publicNetworkAccess")) != "disabled":
        # A Deny default with an IP rule admitting the whole internet is not a restriction.
        rules = [str((x or {}).get("value") or "")
                 for x in ((_prop(r, "networkAcls") or {}).get("ipRules") or [])]
        wide = [x for x in rules if x and azure_graph.internet_source(x)]
        if wide:
            return "FAIL", f"The firewall's IP rule {wide[0]} admits the whole internet"
    return got


def _ai_cmk(ctx, r):
    crown = PD.crown(r)
    if crown is None:
        return None
    enc = _prop(r, "encryption")
    if enc is None:
        return "FAIL", (f"Classified ({crown['sensitivity']}) but encrypted with Microsoft-"
                        f"managed keys (no customer key is configured)")
    src = _low((enc or {}).get("keySource"))
    if not src:
        return "WARN", _unstated("encryption.keySource")
    if src != "microsoft.keyvault":
        return "FAIL", f"Classified ({crown['sensitivity']}) but encrypted with {enc['keySource']}"
    if not ((enc.get("keyVaultProperties") or {}).get("keyName")):
        return "WARN", ("NOT EVALUATED — the key source is Microsoft.KeyVault but no key is "
                        "named (encryption.keyVaultProperties.keyName)")
    return "PASS", "Classified data is encrypted with a customer-managed key"


#: The diagnostic categories that record operation metadata on an AI services account.
_AI_LOG_CATEGORIES = {"audit", "requestresponse"}


def _ai_logging(ctx, r):
    items, gap = ctx.arm("ai_diagnostics", r.id)
    if gap:
        return "WARN", f"NOT EVALUATED — the diagnostic settings could not be read ({gap})"
    if items is None:
        return "WARN", "NOT EVALUATED — the diagnostic settings were not read"
    for s in items:
        if not CIS._exports(s):
            continue
        cats, groups = CIS._enabled_logs(s)
        if cats & _AI_LOG_CATEGORIES or groups & {"audit", "alllogs"}:
            return "PASS", f"Request audit logs are exported by {s.get('name', '?')}"
    return "FAIL", "No diagnostic setting exports the Audit or RequestResponse logs"


# ── content filters ──────────────────────────────────────────────────────────
_HARMS = ("hate", "sexual", "selfharm", "violence")
_SHIELDS = ("jailbreak", "indirectattack")
#: The platform's own policies: what a deployment uses unless it names a custom one.
_DEFAULT_POLICIES = ("microsoft.default", "microsoft.defaultv2")
_ASYNC_MODES = ("asynchronous_filter", "deferred")


def _norm(name) -> str:
    return re.sub(r"[\s_\-]", "", str(name or "").lower())


def judge_policy(policy: Mapping) -> Tuple[str, str]:
    """(status, message) for one content-filter (RAI) policy, AS CONFIGURED."""
    props = policy.get("properties") or {}
    name = str(policy.get("name") or "?")
    filters = props.get("contentFilters")
    system = (_low(props.get("type")) == "systemmanaged" or _low(name) in _DEFAULT_POLICIES)
    if not filters:
        if system:
            return "PASS", (f"uses the platform default content filter {name}, as configured "
                            f"(not a measure of how well it filters)")
        return "WARN", (f"NOT EVALUATED — content-filter policy {name} states no filters "
                        f"(contentFilters), so what it blocks is not established")
    index = {(_norm(f.get("name")), _low(f.get("source"))): f
             for f in filters if isinstance(f, Mapping)}
    off, unstated = [], []
    for harm in _HARMS:
        for source in ("prompt", "completion"):
            f = index.get((harm, source))
            if f is None:
                unstated.append(f"{harm} on the {source}")
            elif f.get("enabled") is False:
                off.append(f"{harm} on the {source} is off")
            elif f.get("blocking") is False:
                off.append(f"{harm} on the {source} annotates instead of blocking")
            elif f.get("enabled") is None or f.get("blocking") is None:
                unstated.append(f"{harm} on the {source}")
    for shield in _SHIELDS:
        f = index.get((shield, "prompt"))
        if f is not None and (f.get("enabled") is False or f.get("blocking") is False):
            off.append(f"the {shield} prompt shield is "
                       f"{'off' if f.get('enabled') is False else 'not blocking'}")
    if _low(props.get("mode")) in _ASYNC_MODES:
        off.append(f"completion filtering is {props.get('mode')}: streamed output reaches the "
                   f"caller before the filter rules on it")
    if off:
        return "FAIL", f"content-filter policy {name}, as configured: " + "; ".join(off)
    if unstated:
        return "WARN", (f"NOT EVALUATED — content-filter policy {name} does not state "
                        f"{', '.join(unstated)}")
    return "PASS", (f"content-filter policy {name} is configured to block every harm "
                    f"category on prompts and completions (as configured; not a measure of "
                    f"how well it filters)")


def _content_filters(ctx) -> List[Tuple[str, str, str]]:
    recs = ctx.inv.get("ai_account", [])
    if not recs:
        return [("INFO", ctx.scope, f"No {QUERIES['ai_account'].noun} in scope")]
    out = []
    for r in recs:
        if _low(r.kind) not in A.DEPLOYMENT_KINDS:
            continue
        deps, gap = ctx.arm("ai_deployments", r.id)
        if gap or deps is None:
            out.append(("WARN", r.id, f"NOT EVALUATED — the model deployments could not be "
                                      f"read ({gap or 'not read'}) | {r.name}"))
            continue
        policies, pgap = ctx.arm("ai_rai_policies", r.id)
        by_name = {_low(p.get("name")): p for p in policies or [] if isinstance(p, Mapping)}
        for d in deps:
            name = str(d.get("name") or "?")
            rid = str(d.get("id") or f"{r.id}/deployments/{name}")
            props = d.get("properties") or {}
            model = (props.get("model") or {}).get("name")
            label = f"{r.name}/{name}" + (f" ({model})" if model else "")
            pol = props.get("raiPolicyName")
            if not pol:
                status, msg = "WARN", ("NOT EVALUATED — the deployment names no content-"
                                       "filter policy (raiPolicyName), so which filter applies "
                                       "is not stated in the record")
            elif _low(pol) in by_name:
                status, msg = judge_policy(by_name[_low(pol)])
            elif pgap or policies is None:
                status, msg = "WARN", (f"NOT EVALUATED — the deployment uses content-filter "
                                       f"policy {pol}, and the account's policies could not "
                                       f"be read ({pgap or 'not read'})")
            elif _low(pol) in _DEFAULT_POLICIES:
                status, msg = "PASS", (f"uses the platform default content filter {pol}, as "
                                       f"configured (not a measure of how well it filters)")
            else:
                status, msg = "WARN", (f"NOT EVALUATED — the deployment names content-filter "
                                       f"policy {pol}, which the account's policy listing "
                                       f"does not hold")
            out.append((status, rid, f"{msg} | {label}"))
    return out or [("INFO", ctx.scope, "No model deployments in scope")]


# ── Machine Learning workspaces ──────────────────────────────────────────────
def _ml_public(ctx, r):
    v = _prop(r, "publicNetworkAccess")
    if v is None:
        return "WARN", _unstated("publicNetworkAccess")
    if _low(v) == "disabled":
        return "PASS", "Public network access is disabled"
    return "FAIL", f"Public network access is {v}"


def _ml_hbi(ctx, r):
    crown = PD.crown(r)
    if crown is None:
        return None
    # The API documents the default: false.
    if _prop(r, "hbiWorkspace") is True:
        return "PASS", "The high-business-impact flag is set"
    return "FAIL", (f"Classified ({crown['sensitivity']}) but not created as a high-business-"
                    f"impact workspace")


def _ml_cmk(ctx, r):
    crown = PD.crown(r)
    if crown is None:
        return None
    enc = _prop(r, "encryption")
    if enc is None:
        return "FAIL", (f"Classified ({crown['sensitivity']}) but no customer-managed key is "
                        f"configured (Microsoft-managed keys)")
    status = _low((enc or {}).get("status"))
    if not status:
        return "WARN", _unstated("encryption.status")
    if status != "enabled":
        return "FAIL", f"Classified ({crown['sensitivity']}) but customer-key encryption is {enc['status']}"
    if not ((enc.get("keyVaultProperties") or {}).get("keyIdentifier")):
        return "WARN", ("NOT EVALUATED — encryption is enabled but no key is named "
                        "(encryption.keyVaultProperties.keyIdentifier)")
    return "PASS", "Encrypted with a customer-managed key"


# ── AI Search ────────────────────────────────────────────────────────────────
def _search_network(ctx, r):
    pna = _low(_prop(r, "publicNetworkAccess"))
    if pna == "disabled":
        return "PASS", f"Public network access is disabled ({CONTENTS_NOT_READ})"
    if pna not in ("", "enabled"):
        return "WARN", (f"NOT EVALUATED — public network access is "
                        f"{_prop(r, 'publicNetworkAccess')}, which this check does not model "
                        f"({CONTENTS_NOT_READ})")
    # Unset is the API's documented default, Enabled: the IP rules alone decide.
    rules = [str((x or {}).get("value") or "")
             for x in ((_prop(r, "networkRuleSet") or {}).get("ipRules") or [])]
    rules = [x for x in rules if x]
    if azure_graph.internet_sources(rules):
        return "FAIL", (f"An IP rule admits the whole internet ({CONTENTS_NOT_READ})")
    if rules:
        return "PASS", (f"Restricted to {len(rules)} IP rule(s) ({CONTENTS_NOT_READ})")
    return "FAIL", (f"Public network access is on and no IP rule narrows it "
                    f"({CONTENTS_NOT_READ})")


def _search_keys(ctx, r):
    disabled = _prop(r, "disableLocalAuth")
    if disabled is True:
        return "PASS", f"API keys are disabled; only Entra ID is accepted ({CONTENTS_NOT_READ})"
    if disabled is False:
        return "FAIL", f"API keys are accepted (disableLocalAuth is false) ({CONTENTS_NOT_READ})"
    opts = _prop(r, "authOptions") or {}
    if isinstance(opts, Mapping) and opts:
        return "FAIL", (f"API keys are accepted ({', '.join(sorted(opts))}) "
                        f"({CONTENTS_NOT_READ})")
    return "WARN", _unstated("disableLocalAuth or authOptions")


def _search_cmk(ctx, r):
    crown = PD.crown(r)
    if crown is None:
        return None
    enforcement = (_prop(r, "encryptionWithCmk") or {}).get("enforcement")
    if _low(enforcement) == "enabled":
        return "PASS", f"Customer-managed-key encryption is enforced ({CONTENTS_NOT_READ})"
    return "FAIL", (f"Classified ({crown['sensitivity']}) but customer-managed-key encryption "
                    f"is not enforced ({enforcement or 'not set'}) ({CONTENTS_NOT_READ})")


def _each(family, fn, applies=""):
    return lambda c: CIS._each(c, family, fn, applies=applies)


#: check id -> (the snapshot reads it needs, its evaluation): engine/azure_cis's shape, so
#: the same gap rules apply.
CHECKS = {
    "AZ-AI-02": (("ai_account",), _each("ai_account", _ai_keys)),
    "AZ-AI-03": (("ai_account",), _each("ai_account", _ai_network)),
    "AZ-AI-04": (("ai_account",), _each("ai_account", _ai_cmk,
                                        "classified AI services accounts")),
    "AZ-AI-05": (("ai_account", "ai_diagnostics"), _each("ai_account", _ai_logging)),
    "AZ-AI-06": (("ai_account", "ai_deployments", "ai_rai_policies"), _content_filters),
    "AZ-AI-07": (("ml_workspace",), _each("ml_workspace", _ml_public)),
    "AZ-AI-08": (("ml_workspace",), _each("ml_workspace", _ml_hbi,
                                          "classified Machine Learning workspaces")),
    "AZ-AI-09": (("ml_workspace",), _each("ml_workspace", _ml_cmk,
                                          "classified Machine Learning workspaces")),
    "AZ-AI-10": (("search_service",), _each("search_service", _search_network)),
    "AZ-AI-11": (("search_service",), _each("search_service", _search_keys)),
    "AZ-AI-12": (("search_service",), _each("search_service", _search_cmk,
                                            "classified AI Search services")),
}


def evaluate(snap: Snapshot) -> Tuple[List[Tuple[str, str, str, str]], Dict[str, str],
                                      Dict[str, str], set]:
    """Every AI posture check over ``snap``, through ``engine/azure_cis``'s driver (a read
    with a gap, or one that never ran, is NOT EVALUATED and names its cause)."""
    return CIS.evaluate(snap, None, CHECKS)
