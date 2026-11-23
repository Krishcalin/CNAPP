"""SBOM documents: what a CycloneDX bill of materials states is kept, served and exported.

The ingest kept four things per component (name, version, purl, license) and dropped the
rest of the document. This covers `engine/cnapp_cyclonedx.py` (the reader and the
exporter), the two side tables of schema v46, and the two routes that serve one snapshot
as a document and as a CycloneDX 1.6 file.

THE WAYS IT COULD LIE, EACH PINNED BELOW
----------------------------------------
  * a field the document did not state appearing in the record or in the export
  * a malformed value (a hash that is not hex, a type outside the enum) repaired and kept
  * an exported component whose type was never stated passing as a stated "library"
  * an export that is not a CycloneDX document a validator would accept: the required
    keys, the enums and the patterns are asserted against the schema's own values
  * a snapshot stored before v46 served with empty metadata instead of "not stated"
  * another account's snapshot readable by its id
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_ingest, cnapp_cyclonedx as CDX
from engine.aws_graph import SecurityGraph
from hub import cnapp_api
from hub import cnapp_connectors as cc
from hub.cnapp_api import Principal
from hub.cnapp_registry import AccountRegistry
from hub.cnapp_service import InMemoryResultStore, PlatformService
from store import aws_state

ACCT, OTHER = "111122223333", "999988887777"
INST = f"arn:aws:ec2:us-east-1:{ACCT}:instance/i-1"
BUNDLE = {"records": [], "epss": {}, "kev": set(), "exploits": set()}
SHA256 = "a" * 64
SERIAL = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"


def _bom():
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "serialNumber": SERIAL, "version": 3,
        "metadata": {
            "timestamp": "2026-11-20T10:00:00Z",
            "tools": {"components": [{"type": "application", "name": "syft", "version": "1.2.0"}]},
            "component": {"type": "container", "bom-ref": "root", "name": "shop/api",
                          "version": "1.4.0", "purl": "pkg:oci/api@sha256:abc"},
            "lifecycles": [{"phase": "build"}]},
        "components": [
            {"type": "library", "bom-ref": "c1", "group": "org.apache.logging.log4j",
             "name": "log4j-core", "version": "2.14.1",
             "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
             "supplier": {"name": "The Apache Software Foundation"},
             "description": "The Apache Log4j Implementation", "scope": "required",
             "cpe": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*",
             "hashes": [{"alg": "SHA-256", "content": SHA256.upper()},
                        {"alg": "SHA-256", "content": "not-hex"},
                        {"alg": "CRC32", "content": "abcd1234"}],
             "licenses": [{"license": {"id": "Apache-2.0"}}]},
            {"type": "operating-system", "bom-ref": "c2", "name": "alpine", "version": "3.19",
             "purl": "pkg:generic/alpine@3.19"},
            {"type": "gizmo", "bom-ref": "c3", "name": "odd", "version": "1",
             "purl": "pkg:npm/odd@1", "scope": "sometimes", "supplier": "ACME",
             "licenses": [{"expression": "MIT OR Apache-2.0"}]},
            {"bom-ref": "c4", "name": "bare", "version": "0.1", "purl": "pkg:npm/bare@0.1"},
        ],
        "dependencies": [{"ref": "root", "dependsOn": ["c1", "c2"]},
                         {"ref": "c1", "dependsOn": ["c4", "ghost"]},
                         {"ref": "c4"}],
    }


# ── the reader ──────────────────────────────────────────────────────────────

def test_a_component_keeps_what_it_states_and_nothing_else():
    d = CDX.component_detail(_bom()["components"][0])
    assert d["type"] == "library" and d["bom_ref"] == "c1"
    assert d["supplier"] == "The Apache Software Foundation"
    assert d["group"] == "org.apache.logging.log4j" and d["scope"] == "required"
    assert d["cpe"].startswith("cpe:2.3:a:apache:log4j")
    assert d["licenses"] == [{"id": "Apache-2.0"}]
    assert CDX.component_detail({"name": "x"}) == {}, "a field not stated is not a key"


def test_a_malformed_value_is_dropped_and_counted_never_repaired():
    d = CDX.component_detail(_bom()["components"][0])
    assert d["hashes"] == [{"alg": "SHA-256", "content": SHA256}]
    assert d["dropped"] == {"hash": 2}
    odd = CDX.component_detail(_bom()["components"][2])
    assert "type" not in odd and "scope" not in odd and "supplier" not in odd
    assert odd["dropped"] == {"type": 1, "scope": 1, "supplier": 1}
    assert odd["licenses"] == [{"expression": "MIT OR Apache-2.0"}]


def test_a_long_description_is_cut_and_says_so():
    d = CDX.component_detail({"name": "x", "description": "d" * (CDX.MAX_DESCRIPTION + 5)})
    assert len(d["description"]) == CDX.MAX_DESCRIPTION and d["description_truncated"] is True
    assert "description_truncated" not in CDX.component_detail({"description": "short"})


def test_the_document_states_itself():
    m = CDX.document_meta(_bom())
    assert (m["spec_version"], m["serial_number"], m["bom_version"]) == ("1.5", SERIAL, 3)
    assert m["timestamp"] == "2026-11-20T10:00:00Z" and m["lifecycles"] == ["build"]
    assert m["tools"] == [{"name": "syft", "version": "1.2.0"}]
    assert m["subject"] == {"type": "container", "name": "shop/api", "version": "1.4.0",
                            "purl": "pkg:oci/api@sha256:abc", "bom_ref": "root"}
    assert m["dependencies"][1] == {"ref": "c1", "depends_on": ["c4", "ghost"]}


def test_the_deprecated_tools_array_is_read_too():
    m = CDX.document_meta({"metadata": {"tools": [{"vendor": "aquasecurity", "name": "trivy",
                                                    "version": "0.50"}]}})
    assert m["tools"] == [{"name": "trivy", "version": "0.50", "vendor": "aquasecurity"}]


def test_a_document_that_states_nothing_about_itself_has_no_metadata():
    assert CDX.document_meta({"components": []}) == {}
    assert "serial_number" not in CDX.document_meta({"serialNumber": "urn:uuid:NOT-A-UUID"})
    assert "bom_version" not in CDX.document_meta({"version": True})
    assert "dependencies" not in CDX.document_meta({})
    assert CDX.document_meta({"dependencies": []})["dependencies"] == []


def test_the_parser_carries_both_to_the_ingest():
    parsed = aws_ingest.parse_cyclonedx(_bom())
    assert parsed.lane == "inventory" and parsed.sbom_meta["serial_number"] == SERIAL
    by = {c.name: c for c in parsed.components}
    assert by["log4j-core"].detail["type"] == "library"
    assert by["bare"].detail == {"bom_ref": "c4"}
    spdx = aws_ingest.parse_spdx({"spdxVersion": "SPDX-2.3", "packages": []})
    assert spdx.sbom_meta is None


# ── the hub: stored, served, exported ───────────────────────────────────────

def _svc():
    reg = AccountRegistry.open(":memory:")
    state = aws_state.StateStore(reg._be)
    results = InMemoryResultStore()
    for acct in (ACCT, OTHER):
        g = SecurityGraph()
        g.add_node(INST.replace(ACCT, acct), "EC2Instance", instance_id="i-1")
        results.put(acct, {"account": acct, "graph_full": g.to_dict(),
                           "attack_paths": [], "finding_catalog": [], "results": []})
        reg.upsert_account(acct, now_epoch=1000, role_arn="r", external_id_ref="ssm://x")
        reg.set_onboarding_status(acct, "active", 1000)
    return PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
        connectors=cc.ConnectorStore(reg._be), state=state, vuln_bundle=BUNDLE,
        clock=lambda: 1_800_000_000)


def _ingest(svc, doc=None, acct=ACCT):
    svc.ingest_document(acct, doc=doc or _bom(), target_resource=INST.replace(ACCT, acct))
    return svc.state.list_sbom_snapshots(acct)[0]["snapshot_id"]


def test_the_document_view_serves_what_was_stated():
    svc = _svc()
    sid = _ingest(svc)
    d = svc.sbom_document(ACCT, sid)
    assert d["meta"]["serial_number"] == SERIAL and "dependencies" not in d["meta"]
    assert d["dependencies"] == {"entries": 3, "edges": 4}
    assert d["components_total"] == 4 and d["components_truncated"] is False
    by = {c["name"]: c for c in d["components"]}
    assert by["log4j-core"]["detail"]["supplier"] == "The Apache Software Foundation"
    assert by["alpine"]["detail"]["type"] == "operating-system"
    cov = {f["field"]: (f["with"], f["without"]) for f in d["coverage"]["fields"]}
    assert cov == {"version": (4, 0), "purl": (4, 0), "license": (2, 2), "type": (2, 2),
                   "supplier": (1, 3), "hashes": (1, 3), "cpe": (1, 3)}
    assert d["coverage"]["types"] == {"library": 1, "operating-system": 1}
    assert d["coverage"]["type_not_stated"] == 2


def test_a_snapshot_with_nothing_kept_says_not_stated_rather_than_empty():
    """A snapshot stored before v46, or from a source that states none of it."""
    svc = _svc()
    sid = _ingest(svc)
    svc.state.put_sbom_document(sid, None, {})
    d = svc.sbom_document(ACCT, sid)
    assert d["meta"] is None and d["dependencies"] is None
    assert all(c["detail"] is None for c in d["components"])
    assert d["coverage"]["type_not_stated"] == 4


def test_a_reingest_replaces_what_was_kept():
    svc = _svc()
    sid = _ingest(svc)
    svc.state.put_sbom_document(sid, {"spec_version": "1.4"}, {"pkg:npm/bare": {"type": "file"}})
    assert svc.state.get_sbom_meta(sid) == {"spec_version": "1.4"}
    assert svc.state.get_component_details(sid) == {"pkg:npm/bare": {"type": "file"}}


def test_another_accounts_snapshot_is_not_found():
    svc = _svc()
    sid = _ingest(svc)
    assert svc.sbom_document(OTHER, sid) is None and svc.sbom_cyclonedx(OTHER, sid) is None
    assert svc.sbom_document(ACCT, "nope") is None
    svc.state.purge_ingest(ACCT)
    assert svc.state.get_sbom_meta(sid) is None and svc.state.get_component_details(sid) == {}


def _export(svc=None):
    svc = svc or _svc()
    return svc.sbom_cyclonedx(ACCT, _ingest(svc))


def test_the_export_is_a_cyclonedx_document():
    doc = _export()
    # the top level: the two required keys, and the schema's patterns and ranges
    assert doc["bomFormat"] == "CycloneDX" and doc["specVersion"] == "1.6"
    assert CDX.SERIAL_NUMBER.match(doc["serialNumber"])
    assert isinstance(doc["version"], int) and doc["version"] >= 1
    assert set(doc) <= {"bomFormat", "specVersion", "serialNumber", "version", "metadata",
                        "components", "dependencies", "vulnerabilities"}
    assert set(doc["metadata"]) <= {"timestamp", "tools", "component", "properties"}
    assert doc["metadata"]["timestamp"] == "2027-01-15T08:00:00Z"
    refs = set()
    allowed = {"type", "bom-ref", "supplier", "publisher", "group", "name", "version",
               "description", "scope", "hashes", "licenses", "copyright", "cpe", "purl",
               "properties"}
    for c in doc["components"]:
        assert set(c) <= allowed and {"type", "name"} <= set(c)     # the schema's required
        assert c["type"] in CDX.COMPONENT_TYPES
        assert c.get("scope", "required") in CDX.SCOPES
        assert c["bom-ref"] not in refs
        refs.add(c["bom-ref"])
        for h in c.get("hashes", []):
            assert h["alg"] in CDX.HASH_ALGS and CDX.HASH_CONTENT.match(h["content"])
        lic = c.get("licenses", [])
        if any("expression" in x for x in lic):
            assert len(lic) == 1 and set(lic[0]) == {"expression"}
        for x in lic:
            if "license" in x:
                assert len(x["license"]) == 1 and set(x["license"]) <= {"id", "name"}
    subject = doc["metadata"]["component"]
    assert subject["type"] == "container" and subject["bom-ref"] == "root"
    for dep in doc["dependencies"]:
        assert dep["ref"] in refs | {"root"}
        assert set(dep["dependsOn"]) <= refs | {"root"}


def test_the_export_says_only_what_is_held():
    doc = _export()
    by = {c["name"]: c for c in doc["components"]}
    log4j = by["log4j-core"]
    assert log4j["supplier"] == {"name": "The Apache Software Foundation"}
    assert log4j["licenses"] == [{"license": {"id": "Apache-2.0"}}]
    assert log4j["hashes"] == [{"alg": "SHA-256", "content": SHA256}]
    assert "properties" not in log4j, "a stated type carries no marker"
    assert by["odd"]["licenses"] == [{"expression": "MIT OR Apache-2.0"}]
    bare = by["bare"]
    assert bare["type"] == CDX.UNSTATED_TYPE
    assert bare["properties"] == [{"name": CDX.PROPERTY_TYPE_NOT_STATED, "value": "true"}]
    assert not {"supplier", "hashes", "cpe", "scope", "licenses", "description"} & set(bare)
    # a dependency on something the document never listed is not carried over
    assert {"ref": "c1", "dependsOn": ["c4"]} in doc["dependencies"]
    tools = [t["name"] for t in doc["metadata"]["tools"]["components"]]
    assert tools == ["MonitorCloud", "syft"]
    props = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
    assert props["overwatch:source-serial-number"] == SERIAL
    assert props["overwatch:source-spec-version"] == "1.5"


def test_the_same_snapshot_exports_under_the_same_serial_number():
    svc = _svc()
    sid = _ingest(svc)
    a, b = svc.sbom_cyclonedx(ACCT, sid), svc.sbom_cyclonedx(ACCT, sid)
    assert a == b and a["serialNumber"] == CDX.serial_for(sid)
    assert CDX.serial_for("x") != CDX.serial_for("y")


def test_an_export_of_a_snapshot_with_nothing_kept_is_still_valid_and_marks_every_type():
    svc = _svc()
    sid = _ingest(svc)
    svc.state.put_sbom_document(sid, None, {})
    doc = svc.sbom_cyclonedx(ACCT, sid)
    assert "component" not in doc["metadata"] and "dependencies" not in doc
    assert len(doc["components"]) == 4
    for c in doc["components"]:
        assert c["type"] == "library" and c["properties"][0]["name"] == CDX.PROPERTY_TYPE_NOT_STATED
    # the license the snapshot kept is given as a name, which asserts no SPDX id
    by = {c["name"]: c for c in doc["components"]}
    assert by["log4j-core"]["licenses"] == [{"license": {"name": "Apache-2.0"}}]


def test_vulnerabilities_point_at_components_and_carry_the_vex_state():
    snap = {"snapshot_id": "s", "subject_key": "k", "source_format": "cyclonedx",
            "ingested_epoch": 10}
    comps = [{"purl_identity": "pkg:npm/a", "name": "a", "version": "1", "purl": "pkg:npm/a@1",
              "detail": {"bom_ref": "ra", "type": "library"}}]
    cves = [{"cve": "CVE-2024-1", "purl_identity": "pkg:npm/a", "fixed_version": "2"},
            {"cve": "CVE-2024-2", "purl_identity": "*", "fixed_version": None},
            {"cve": "CVE-2024-3", "purl_identity": "pkg:npm/a", "fixed_version": None}]
    vex = [{"cve": "CVE-2024-1", "purl_identity": "*", "status": "not_affected",
            "justification": "vulnerable_code_not_present"},
           {"cve": "CVE-2024-3", "purl_identity": "pkg:npm/a", "status": "affected"}]
    doc = CDX.export(snap, None, comps, cves, vex, now_epoch=20)
    by = {v["id"]: v for v in doc["vulnerabilities"]}
    assert by["CVE-2024-1"]["affects"] == [{"ref": "ra"}]
    assert by["CVE-2024-1"]["analysis"] == {"state": "not_affected",
                                            "detail": "vulnerable_code_not_present"}
    assert by["CVE-2024-1"]["properties"] == [{"name": "overwatch:fixed-version", "value": "2"}]
    assert "affects" not in by["CVE-2024-2"], "matched to no listed component: not asserted"
    assert by["CVE-2024-3"]["analysis"] == {"state": "exploitable"}
    for v in doc["vulnerabilities"]:
        assert v.get("analysis", {}).get("state", "in_triage") in CDX.ANALYSIS_STATES
    assert set(CDX.VEX_STATE.values()) <= set(CDX.ANALYSIS_STATES)


# ── the routes ──────────────────────────────────────────────────────────────

pytest.importorskip("fastapi")


def _client(svc):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    return TestClient(cnapp_api.create_app(
        svc, current_principal=lambda: Principal(subject="root", is_superadmin=True)))


def test_the_routes_serve_the_document_and_the_file():
    svc = _svc()
    sid = _ingest(svc)
    c = _client(svc)
    d = c.get(f"/accounts/{ACCT}/sbom/document", params={"snapshot": sid})
    assert d.status_code == 200 and d.json()["snapshot"]["snapshot_id"] == sid
    f = c.get(f"/accounts/{ACCT}/sbom/cyclonedx", params={"snapshot": sid})
    assert f.status_code == 200 and f.json()["bomFormat"] == "CycloneDX"


def test_a_missing_or_foreign_snapshot_is_a_404_on_both_routes():
    svc = _svc()
    sid = _ingest(svc)
    c = _client(svc)
    for route in ("document", "cyclonedx"):
        assert c.get(f"/accounts/{ACCT}/sbom/{route}").status_code == 404
        assert c.get(f"/accounts/{ACCT}/sbom/{route}", params={"snapshot": "x"}).status_code == 404
        assert c.get(f"/accounts/{OTHER}/sbom/{route}", params={"snapshot": sid}).status_code == 404
