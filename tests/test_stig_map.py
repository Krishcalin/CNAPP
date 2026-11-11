"""P0.9 — the DISA STIG mapping (engine/cnapp_stig_map.py) is held to its source and to
the checks that cite it.

The discipline is the CIS one, and the reason for it is a history: this product once removed
30 CIS citations that pointed at nothing. So every assertion here is about a citation being
TRUE, not merely present:

* each STIG is pinned at the edition, release and rule count DISA's XCCDF carries;
* a K8S- check carries a ``DISA-STIG-K8S`` id only when the mapping records it as deciding
  that rule, and every owning rule names a check that exists and cites it back;
* no cloud check cites the Kubernetes STIG, and nothing cites the operating-system STIGs,
  which decide nothing and are therefore not registered at all;
* a check that is BROADER than a rule (K8S-POD-11 against the host-port rule) does not cite
  it, because its FAIL would fail compliant pods;
* the generated document is what the mapping renders.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import aws_checkdef as D                                    # noqa: E402
from engine import aws_cis_al2_map, cnapp_stig_map as M                  # noqa: E402
from engine import compliance_crosswalk as cx                            # noqa: E402
from engine import k8s_checks as K                                       # noqa: E402

#: (key, edition, rule count, STIG-id prefix) — read from each XCCDF on 2026-11-10.
EXPECTED = (
    ("KUBERNETES", "V2R6", 92, "CNTR-K8-"),
    ("RHEL_9", "V2R10", 445, "RHEL-09-"),
    ("RHEL_8", "V2R9", 371, "RHEL-08-"),
    ("AMAZON_LINUX_2023", "V1R5", 187, "AZLX-23-"),
)


def _registry():
    return cx.get_crosswalk()[1]


# ── the STIGs as DISA published them ─────────────────────────────────────────────
@pytest.mark.parametrize("key,edition,count,prefix", EXPECTED)
def test_each_stig_is_pinned_at_its_published_edition(key, edition, count, prefix):
    s = M.by_key(key)
    assert s.edition == edition and len(s.rules) == count
    assert s.source.startswith("dl.dod.cyber.mil/") and s.edition in s.source
    for vid, (sid, sev, src, verdict, checks, detail) in s.rules.items():
        assert re.fullmatch(r"V-\d{6}", vid), vid
        assert sid.startswith(prefix), (vid, sid)
        assert sev in ("high", "medium", "low"), (vid, sev)
        assert src in M.SOURCES and verdict in M.VERDICTS, vid


def test_the_kubernetes_stig_is_the_v2r6_disa_published():
    k = M.by_key("KUBERNETES")
    assert k.title == "Kubernetes Security Technical Implementation Guide"
    assert (k.version, k.release, k.benchmark_date) == (2, 6, "01 Apr 2026")
    assert set(M.KUBERNETES_TITLES) == set(k.rules)
    # two rules a reader is most likely to look up, at the ids DISA gives them
    assert k.rules["V-242415"][0] == "CNTR-K8-001160"
    assert M.KUBERNETES_TITLES["V-242415"].startswith("Secrets in Kubernetes must not be")
    assert k.rules["V-242383"][0] == "CNTR-K8-000290"


def test_stig_ids_and_v_ids_are_unique_within_each_stig():
    for s in M.STIGS:
        sids = [r[0] for r in s.rules.values()]
        assert len(sids) == len(set(sids)), s.key


# ── every row says what it is ───────────────────────────────────────────────────
def test_every_row_has_a_reason_unless_a_check_covers_it_exactly():
    for s in M.STIGS:
        for vid, (_sid, _sev, _src, verdict, checks, detail) in s.rules.items():
            if verdict in M.OWNING:
                assert checks, (s.key, vid)
            else:
                assert not checks, (s.key, vid)
            if verdict != M.COVERED:
                assert detail in M.REASONS, (s.key, vid, detail)
            if verdict == M.BLOCKED:
                assert detail in M.BLOCKERS, (s.key, vid, detail)


def test_every_reason_is_used_and_says_something():
    used = {r[5] for s in M.STIGS for r in s.rules.values() if r[5]}
    assert used == set(M.REASONS)
    assert all(len(text) > 60 for text in M.REASONS.values())


def test_the_os_blockers_are_the_cis_amazon_linux_2_capabilities():
    """The same missing capabilities, by the same names, so lifting one in plan P2.1 is
    visible in both mappings at once."""
    assert {"FILESYSTEM", "RUNTIME", "SERVICE_INVENTORY"} <= set(aws_cis_al2_map.BLOCKERS)
    assert {"FILESYSTEM", "RUNTIME", "SERVICE_INVENTORY"} <= set(M.BLOCKERS)


# ── the citations are true ──────────────────────────────────────────────────────
def test_every_owning_rule_names_a_kubernetes_check_that_cites_it():
    k8s = D.for_provider("kubernetes")
    for cid, vid in M.homes().items():
        assert cid in k8s, cid
        assert k8s[cid].compliance.get(M.FRAMEWORK_K8S) == vid, cid
        assert vid in M.cited_by(cid)
    cited = {cid: d.compliance[M.FRAMEWORK_K8S] for cid, d in k8s.items()
             if M.FRAMEWORK_K8S in d.compliance}
    assert cited == M.homes(), "a K8S- check cites a STIG id the mapping does not give it"


def test_the_decided_rules_are_exactly_these_three_and_all_narrowed():
    decided = {vid: row for vid, row in M.KUBERNETES.items() if row[3] in M.OWNING}
    assert set(decided) == {"V-242383", "V-242415", "V-274884"}
    assert {row[3] for row in decided.values()} == {M.NARROWED}
    assert decided["V-242383"][4] == ("K8S-NS-01",)
    assert decided["V-242415"][4] == ("K8S-SEC-01",)
    assert set(decided["V-274884"][4]) == {"K8S-RBAC-03", "K8S-RBAC-02"}


def test_a_check_broader_than_the_rule_does_not_cite_it():
    """V-242414 fails a user pod on a host port BELOW 1024. K8S-POD-11 fails every
    hostPort, so citing the rule on it would fail a compliant pod bound to 8080."""
    assert M.KUBERNETES["V-242414"][3] == M.GAP
    assert M.FRAMEWORK_K8S not in K.DEFS["K8S-POD-11"].compliance


def test_no_cloud_check_cites_the_kubernetes_stig():
    from engine.aws_live_scanner import COMPLIANCE_MAP
    assert not [c for c, m in COMPLIANCE_MAP.items() if M.FRAMEWORK_K8S in (m or {})]
    for provider in ("aws", "azure", "gcp"):
        assert not [c for c, d in D.for_provider(provider).items()
                    if M.FRAMEWORK_K8S in d.compliance], provider


def test_the_operating_system_stigs_decide_nothing_and_are_not_registered():
    """The package rules are decidable from SSM Inventory, but the checks that read it
    apply the CIS Amazon Linux 2 lists to every Linux host and never ask the distribution:
    a RHEL citation on them would fail the RHEL STIG because of an AL2 host."""
    for key in ("RHEL_9", "RHEL_8", "AMAZON_LINUX_2023"):
        c = M.counts(key)
        assert c[M.COVERED] == c[M.NARROWED] == 0, key
        assert M.by_key(key).framework is None
    natives = {fid for fid, m in _registry().items() if m.get("native")}
    assert {fid for fid in natives if fid.startswith("DISA")} == {M.FRAMEWORK_K8S}


def test_package_rows_carry_the_package_and_its_required_state():
    for key, packages in M.PACKAGES.items():
        rules = M.by_key(key).rules
        pkg_rows = {vid for vid, row in rules.items() if row[2] == M.PKG}
        assert pkg_rows == set(packages), key
        for vid, (state, names) in packages.items():
            assert state in ("present", "absent") and names, (key, vid)
            assert rules[vid][3] == M.GAP and rules[vid][5] == "PACKAGE"
    # one prohibited package each STIG names, checked against the parsed text
    assert M.PACKAGES["RHEL_9"]["V-257831"] == ("absent", ("telnet-server",))
    assert M.PACKAGES["RHEL_8"]["V-230487"] == ("absent", ("telnet-server",))
    assert M.PACKAGES["AMAZON_LINUX_2023"]["V-274010"] == ("absent", ("telnet-server",))


def test_the_rules_the_stig_scopes_to_old_kubernetes_are_not_applicable():
    for vid in ("V-242399", "V-242436", "V-242437"):
        assert M.KUBERNETES[vid][3] == M.NOT_APPLICABLE, vid


def test_there_is_no_aws_stig_and_the_mapping_says_so():
    assert "no STIG for Amazon Web Services" in M.AWS_STATEMENT
    assert not [s for s in M.STIGS if "AWS" in s.key or "Web Services" in s.title]


# ── the registry and the citation ───────────────────────────────────────────────
def test_the_framework_is_registered_native_at_the_mapped_edition():
    fw = _registry()[M.FRAMEWORK_K8S]
    k = M.by_key("KUBERNETES")
    assert fw["native"] is True and fw["version"] == k.edition
    assert fw["catalog_size"] == len(k.rules) and fw["authority"] == "DISA"
    c = M.counts("KUBERNETES")
    assert f"{c[M.COVERED] + c[M.NARROWED]} rules are decided" in fw["description"]
    assert f"{c[M.BLOCKED]} are blocked" in fw["description"]
    assert M.FRAMEWORK_K8S in cx._NATIVE_IDS


def test_a_stig_citation_names_the_document_and_release():
    assert (cx.framework_citation(M.FRAMEWORK_K8S, "V-242383")
            == "DISA Kubernetes STIG V2R6/V-242383")


def test_the_k8s_finding_carries_the_v_id():
    assert K.DEFS["K8S-NS-01"].compliance[M.FRAMEWORK_K8S] == "V-242383"
    assert K.DEFS["K8S-SEC-01"].compliance[M.FRAMEWORK_K8S] == "V-242415"
    # the CIS citation each already carried is untouched
    assert K.DEFS["K8S-NS-01"].compliance["CIS-K8S"] == "5.6.4"


# ── the document, and what the repository does not carry ────────────────────────
def test_the_document_is_what_the_mapping_renders():
    out = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "stig_benchmark.py"),
                          "--check"], capture_output=True, text=True, cwd=ROOT)
    assert out.returncode == 0, out.stdout + out.stderr


def test_the_mapping_carries_no_url_and_no_stig_text():
    src = open(os.path.join(ROOT, "engine", "cnapp_stig_map.py"), encoding="utf-8").read()
    assert "http://" not in src and "https://" not in src
    # no check or fix procedure from the OS STIGs (their prose would carry commands)
    for marker in ("$ sudo", "dnf list --installed", "If the command returns"):
        assert marker not in src, marker


def test_no_stig_archive_is_in_the_repository():
    hits = []
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "__pycache__", ".venv")]
        for f in files:
            low = f.lower()
            if low.endswith("-xccdf.xml") or (low.startswith("u_") and low.endswith("_stig.zip")):
                hits.append(os.path.join(base, f))
    assert not hits, hits
