"""GET /org/cves/{cve}: one CVE, from the signature database, the threat feed and the estate.

The Threat Intel screen listed a CVE with its actors and nothing else. This is the page
behind it: what the vulnerability is, who exploits it, and which resources in the caller's
accounts carry it. Every field is one of three things the hub already holds, and the tests
pin the ways the page could say more than they do:

  * a CVE nothing knows answering with an empty page instead of a 404
  * "NVD has no entry" and "this hub holds no NVD data" reading the same
  * a suppressed (VEX not-affected) row counted as an affected resource
  * another workspace's resources listed, or counted
  * a CVSS score with no word on where it came from
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hub import cnapp_api
from hub.cnapp_api import Principal

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

from store import aws_state  # noqa: E402
from hub.cnapp_registry import AccountRegistry  # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService  # noqa: E402
from hub.cnapp_workspace import WorkspaceStore  # noqa: E402

SUPER = Principal(subject="root", is_superadmin=True)
T0 = 1_700_000_000
A1, A2 = "111111111111", "222222222222"
WS, OTHER = "ws-a", "ws-b"
LOG4SHELL = "CVE-2021-44228"
PLAIN = "CVE-2024-0001"

OSV = {
    "id": "GHSA-jfh8-c2jp-5v3q", "aliases": [LOG4SHELL],
    "summary": "Remote code injection in Log4j", "details": "x" * 5000,
    "published": "2021-12-10T00:00:00Z", "modified": "2022-01-01T00:00:00Z",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
    "affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0"}, {"fixed": "2.15.0"}]}]}],
    "references": [{"type": "ADVISORY", "url": "https://example.test/advisory"},
                   {"type": "WEB", "url": "https://example.test/advisory"}],
}


def _bundle(nvd=True):
    return {
        "records": [OSV], "epss": {LOG4SHELL: 0.97}, "kev": [LOG4SHELL], "exploits": [],
        "nvd": ({LOG4SHELL: {"cvss_base": 10.0, "cwe": ["CWE-502", "CWE-9999"],
                             "description": "Apache Log4j2 JNDI features do not protect ..."}}
                if nvd else {}),
        "cwe": {"CWE-502": "Deserialization of Untrusted Data"},
    }


def _svc(bundle=None):
    reg = AccountRegistry.open(":memory:")
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
        cfn_template_url="b", secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
        state=aws_state.StateStore(reg._be), workspaces=WorkspaceStore(reg._be),
        vuln_bundle=_bundle() if bundle is None else bundle, clock=lambda: T0)
    c = _client(svc)
    for ws in (WS, OTHER):
        c.post("/workspaces", json={"workspace_id": ws, "name": ws})
    return svc


def _client(svc, principal=SUPER):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    return TestClient(cnapp_api.create_app(svc, current_principal=lambda: principal))


def _account(svc, acct, ws=WS):
    svc.registry.upsert_account(acct, now_epoch=T0)
    svc.registry.set_onboarding_status(acct, "active", T0)
    svc.registry.bind_account(acct, ws, T0)


def _vuln(svc, acct, node, cve=LOG4SHELL, *, suppressed=False, fixed="2.15.0", cvss=9.0,
          verdict=None):
    svc.state.upsert_ingested_vuln({
        "account": acct, "node_id": node, "cve": cve, "node_kind": "EC2Instance",
        "package": "log4j-core", "installed_version": "2.14.1", "fixed_version": fixed,
        "severity": "CRITICAL", "cvss_base": cvss, "kev": True, "suppressed": suppressed,
        "last_seen_epoch": T0, "sources": ["ingest:trivy"]})
    if verdict:
        svc.state.write_ingested_verdict(acct, node, cve, {
            "reachable_from_internet": 1, "on_attack_path": 1, "reaches_crown": 1,
            "terminal_kinds": ["data"], "priority_score": 95, "priority_band": "CRITICAL",
            "driving_path": None, **verdict})


def _get(svc, cve=LOG4SHELL, ws=WS):
    return _client(svc).get(f"/org/cves/{cve}", headers={"X-Workspace-Id": ws})


# ── what the vulnerability is ───────────────────────────────────────────────

def test_the_page_carries_what_the_signature_database_says():
    d = _get(_svc()).json()
    assert d["cve"] == LOG4SHELL
    assert d["description"].startswith("Apache Log4j2 JNDI")
    assert d["cvss"] == {"value": 10.0, "source": "NVD"}
    assert d["epss"] == 0.97 and d["kev"] is True and d["exploit_available"] is False
    # a weakness the catalogue does not name keeps its id and no invented name
    assert d["cwe"] == [{"id": "CWE-502", "name": "Deserialization of Untrusted Data"},
                        {"id": "CWE-9999", "name": None}]
    adv = d["advisories"][0]
    assert adv["id"] == "GHSA-jfh8-c2jp-5v3q" and adv["summary"] == "Remote code injection in Log4j"
    assert len(adv["details"]) == 4000 and adv["details_truncated"] is True
    assert d["packages"] == [{"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core",
                              "introduced": ["2.0"], "fixed": ["2.15.0"]}]
    assert d["references"] == [{"type": "ADVISORY", "url": "https://example.test/advisory"}]
    assert d["held"] == {"nvd": True, "epss": True, "kev": True, "advisories": True}


def test_the_threat_feed_says_who_exploits_it():
    ti = _get(_svc()).json()["threat_intel"]
    assert ti["actively_exploited"] is True and ti["actors"] and ti["name"]
    assert _get(_svc()).json()["name"] == ti["name"]


def test_a_hub_with_no_nvd_data_says_so_rather_than_no_description():
    svc = _svc(_bundle(nvd=False))
    _account(svc, A1)
    _vuln(svc, A1, "i-1")
    d = _get(svc).json()
    assert d["description"] is None and d["cwe"] == []
    assert d["held"]["nvd"] is False
    # the only score held is the one the reporting scan carried, and it says so
    assert d["cvss"] == {"value": 9.0, "source": "the scan or document that reported it"}


def test_a_cve_nothing_knows_is_a_404_not_an_empty_page():
    svc = _svc()
    assert _get(svc, "CVE-1999-0000").status_code == 404
    assert _get(svc, "not a cve").status_code == 404
    assert _get(svc, "x").status_code == 404


def test_the_id_is_read_in_any_case():
    assert _get(_svc(), LOG4SHELL.lower()).json()["cve"] == LOG4SHELL


# ── where it is in the estate ───────────────────────────────────────────────

def test_the_affected_resources_carry_their_reachability():
    svc = _svc()
    _account(svc, A1)
    _vuln(svc, A1, "i-exposed", verdict={"priority_score": 95})
    _vuln(svc, A1, "i-quiet", fixed=None)
    d = _get(svc).json()
    assert [r["node_id"] for r in d["affected"]] == ["i-exposed", "i-quiet"]
    top = d["affected"][0]
    assert top["reachable_from_internet"] and top["on_attack_path"] and top["reaches_crown"]
    assert top["installed_version"] == "2.14.1" and top["fixed_version"] == "2.15.0"
    assert d["summary"] == {"resources": 2, "suppressed": 0, "accounts": 1,
                            "reachable_from_internet": 1, "on_attack_path": 1,
                            "reaches_crown": 1, "with_fix": 1}
    assert d["affected_total"] == 2 and d["affected_truncated"] is False


def test_a_suppressed_row_is_listed_and_not_counted_as_affected():
    svc = _svc()
    _account(svc, A1)
    _vuln(svc, A1, "i-1")
    _vuln(svc, A1, "i-vex", suppressed=True)
    d = _get(svc).json()
    assert d["summary"]["resources"] == 1 and d["summary"]["suppressed"] == 1
    assert [r["node_id"] for r in d["affected"]] == ["i-1", "i-vex"]
    assert d["affected"][1]["suppressed"] is True


def test_a_cve_only_the_estate_knows_still_has_a_page():
    svc = _svc()
    _account(svc, A1)
    _vuln(svc, A1, "i-1", cve=PLAIN, cvss=None)
    d = _get(svc, PLAIN).json()
    assert d["description"] is None and d["threat_intel"] is None and d["cvss"] is None
    assert d["advisories"] == [] and d["epss"] is None and d["kev"] is False
    assert d["summary"]["resources"] == 1


def test_another_workspaces_resources_are_neither_listed_nor_counted():
    svc = _svc()
    _account(svc, A1)
    _account(svc, A2, ws=OTHER)
    _vuln(svc, A1, "i-1")
    _vuln(svc, A2, "i-other")
    mine = _get(svc).json()
    assert [r["account"] for r in mine["affected"]] == [A1] and mine["summary"]["accounts"] == 1
    theirs = _get(svc, ws=OTHER).json()
    assert [r["node_id"] for r in theirs["affected"]] == ["i-other"]


def test_an_auditor_may_read_it_and_a_non_member_may_not():
    svc = _svc()
    hdr = {"X-Workspace-Id": WS}
    auditor = Principal(subject="al", memberships={WS: "auditor"})
    assert _client(svc, auditor).get(f"/org/cves/{LOG4SHELL}", headers=hdr).status_code == 200
    stranger = Principal(subject="st", memberships={OTHER: "admin"})
    assert _client(svc, stranger).get(f"/org/cves/{LOG4SHELL}", headers=hdr).status_code in (403, 404)
