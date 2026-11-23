#!/usr/bin/env python3
"""
cnapp_cyclonedx.py -- what a CycloneDX bill of materials states, kept and given back.

The supply-chain ingest read a CycloneDX document for three things (name, version, purl)
and one derived one (a license), and dropped the rest. A bill of materials says more than
that about each component: what kind of thing it is, who supplies it, the hashes that
identify the exact file, how it is identified to a vulnerability database (CPE), whether
it is required at run time, and which other components it depends on. This module reads
those, bounded and shape-checked, and writes a stored snapshot back out as a CycloneDX
document.

PURE: stdlib only, no I/O, no clock. Every enum and pattern below is copied from the
CycloneDX 1.6 JSON schema (``bom-1.6.schema.json`` in the CycloneDX specification
repository); nothing here is a recollection of it.

THREE RULES
-----------
1. **A field is kept only as the document stated it.** A value of the wrong type, or one
   outside the schema's enum or pattern, is dropped and counted in ``dropped``; it is
   never repaired into something the document did not say.
2. **An export states only what is held.** The one field the schema requires and a stored
   component may not hold is ``type``. The schema's own text for an unknown type is to
   specify ``library``, so the export does that and marks the component with the property
   ``overwatch:type-not-stated``, so a reader can tell a stated type from a defaulted one.
3. **A cut is declared.** A description longer than the limit is truncated and flagged.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Mapping, Optional, Sequence

SPEC_VERSION = "1.6"

#: component.type enum (bom-1.6.schema.json, definitions.component.properties.type)
COMPONENT_TYPES = (
    "application", "framework", "library", "container", "platform", "operating-system",
    "device", "device-driver", "firmware", "file", "machine-learning-model", "data",
    "cryptographic-asset")
#: The schema's recommendation for a component whose type is not known.
UNSTATED_TYPE = "library"
#: component.scope enum. The schema says a consumer SHOULD assume ``required`` when absent;
#: this module does not write that assumption into the record.
SCOPES = ("required", "optional", "excluded")
#: hash.alg enum (definitions.hash-alg)
HASH_ALGS = ("MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384",
             "SHA3-512", "BLAKE2b-256", "BLAKE2b-384", "BLAKE2b-512", "BLAKE3")
#: hash.content pattern (definitions.hash-content)
HASH_CONTENT = re.compile(
    r"^([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}|[a-fA-F0-9]{96}|[a-fA-F0-9]{128})$")
#: serialNumber pattern
SERIAL_NUMBER = re.compile(
    r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
#: vulnerability.analysis.state enum (definitions.impactAnalysisState)
ANALYSIS_STATES = ("resolved", "resolved_with_pedigree", "exploitable", "in_triage",
                   "false_positive", "not_affected")
#: The stored VEX status (OpenVEX's four) as the CycloneDX analysis state that means the same.
VEX_STATE = {"not_affected": "not_affected", "affected": "exploitable",
             "fixed": "resolved", "under_investigation": "in_triage"}

MAX_TEXT = 512            # an identifier, a name, a version
MAX_DESCRIPTION = 1000    # a component's description; longer is cut and flagged
MAX_HASHES = 16           # per component (the schema has twelve algorithms)
MAX_TOOLS = 32
PROPERTY_TYPE_NOT_STATED = "overwatch:type-not-stated"


def _text(v, limit: int = MAX_TEXT) -> Optional[str]:
    """A non-empty string no longer than ``limit``, else None. Never a coerced number or list."""
    if not isinstance(v, str):
        return None
    s = v.strip()
    return s if s and len(s) <= limit else None


def _drop(dropped: Dict[str, int], what: str) -> None:
    dropped[what] = dropped.get(what, 0) + 1


def _licenses(comp: Mapping, dropped: Dict[str, int]) -> List[dict]:
    """``licenses[]`` as stated, reduced to the three ways the schema lets a license be
    named: an SPDX id, a free-text name, or one SPDX expression."""
    out: List[dict] = []
    raw = comp.get("licenses")
    if not isinstance(raw, list):
        return out
    for item in raw:
        if not isinstance(item, Mapping):
            _drop(dropped, "license")
            continue
        expr = _text(item.get("expression"), MAX_DESCRIPTION)
        lic = item.get("license") if isinstance(item.get("license"), Mapping) else {}
        lid, name = _text(lic.get("id")), _text(lic.get("name"))
        if expr:
            out.append({"expression": expr})
        elif lid:
            out.append({"id": lid})
        elif name:
            out.append({"name": name})
        else:
            _drop(dropped, "license")
    return out


def component_detail(comp: Mapping) -> dict:
    """What one CycloneDX component states beyond name, version and purl.

    Only keys the component actually carries are returned, so an absent key means "the
    document did not say", never an empty value. ``dropped`` counts what was present and
    not kept, by field."""
    out: dict = {}
    dropped: Dict[str, int] = {}
    ctype = comp.get("type")
    if ctype in COMPONENT_TYPES:
        out["type"] = ctype
    elif ctype is not None:
        _drop(dropped, "type")
    for key, field in (("bom-ref", "bom_ref"), ("group", "group"), ("cpe", "cpe"),
                       ("publisher", "publisher"), ("copyright", "copyright")):
        if comp.get(key) is None:
            continue
        v = _text(comp.get(key), MAX_DESCRIPTION if key == "copyright" else MAX_TEXT)
        if v:
            out[field] = v
        else:
            _drop(dropped, field)
    scope = comp.get("scope")
    if scope in SCOPES:
        out["scope"] = scope
    elif scope is not None:
        _drop(dropped, "scope")
    desc = comp.get("description")
    if isinstance(desc, str) and desc.strip():
        d = desc.strip()
        out["description"] = d[:MAX_DESCRIPTION]
        if len(d) > MAX_DESCRIPTION:
            out["description_truncated"] = True
    elif desc is not None:
        _drop(dropped, "description")
    supplier = comp.get("supplier")
    if isinstance(supplier, Mapping):
        name = _text(supplier.get("name"))
        if name:
            out["supplier"] = name
        else:
            _drop(dropped, "supplier")
    elif supplier is not None:
        _drop(dropped, "supplier")
    hashes: List[dict] = []
    raw_hashes = comp.get("hashes")
    if isinstance(raw_hashes, list):
        for h in raw_hashes:
            alg = h.get("alg") if isinstance(h, Mapping) else None
            content = h.get("content") if isinstance(h, Mapping) else None
            if (alg in HASH_ALGS and isinstance(content, str) and HASH_CONTENT.match(content)
                    and len(hashes) < MAX_HASHES):
                hashes.append({"alg": alg, "content": content.lower()})
            else:
                _drop(dropped, "hash")
    elif raw_hashes is not None:
        _drop(dropped, "hash")
    if hashes:
        out["hashes"] = hashes
    licenses = _licenses(comp, dropped)
    if licenses:
        out["licenses"] = licenses
    if dropped:
        out["dropped"] = dropped
    return out


def _tools(meta: Mapping) -> List[dict]:
    """The tools that made the document: ``metadata.tools`` in its current object form
    (``{components: [...]}``) or the deprecated array form."""
    tools = meta.get("tools")
    rows = []
    if isinstance(tools, Mapping):
        rows = tools.get("components") if isinstance(tools.get("components"), list) else []
    elif isinstance(tools, list):
        rows = tools
    out: List[dict] = []
    for t in rows[:MAX_TOOLS]:
        if not isinstance(t, Mapping):
            continue
        name = _text(t.get("name"))
        if not name:
            continue
        row = {"name": name}
        version = _text(t.get("version"))
        vendor = _text(t.get("vendor")) or _text(t.get("publisher")) or _text(t.get("group"))
        if version:
            row["version"] = version
        if vendor:
            row["vendor"] = vendor
        out.append(row)
    return out


#: CycloneDX 1.6 ``metadata.lifecycles`` items, from the schema
#: (the CycloneDX/specification repository, tag 1.6, schema/bom-1.6.schema.json; engine code
#: holds no URL, rule 8 of CLAUDE.md,
#: definitions.metadata.properties.lifecycles): ``oneOf`` a "Pre-Defined Phase" ``{phase}``,
#: whose value is one of these, or a "Custom Phase" ``{name, description?}``. Each branch
#: sets ``additionalProperties: false``, so an item with both ``phase`` and ``name`` is
#: neither (review 2026-11-22 follow-up, SB-4: the custom form was dropped unseen).
LIFECYCLE_PHASES = ("design", "pre-build", "build", "post-build", "operations",
                    "discovery", "decommission")


def _lifecycle(item) -> Optional[str]:
    """One lifecycle item as the text shown for it, or None when it is neither form."""
    if not isinstance(item, Mapping):
        return None
    has_phase, has_name = "phase" in item, "name" in item
    if has_phase and not has_name:
        phase = _text(item.get("phase"), 64)
        return phase if phase in LIFECYCLE_PHASES else None
    if has_name and not has_phase:
        return _text(item.get("name"), 64)
    return None


def document_meta(doc: Mapping) -> dict:
    """What a CycloneDX document states about itself: its spec version, serial number and
    version, when and by what it was made, what it describes, and the dependency graph.
    Only stated, well-formed values are returned."""
    out: dict = {}
    spec = _text(doc.get("specVersion"), 16)
    if spec:
        out["spec_version"] = spec
    serial = doc.get("serialNumber")
    if isinstance(serial, str) and SERIAL_NUMBER.match(serial):
        out["serial_number"] = serial
    version = doc.get("version")
    if isinstance(version, int) and not isinstance(version, bool) and version >= 1:
        out["bom_version"] = version
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), Mapping) else {}
    ts = _text(meta.get("timestamp"), 64)
    if ts:
        out["timestamp"] = ts
    tools = _tools(meta)
    if tools:
        out["tools"] = tools
    subject = meta.get("component")
    if isinstance(subject, Mapping):
        s: dict = {}
        if subject.get("type") in COMPONENT_TYPES:
            s["type"] = subject["type"]
        for key, field in (("name", "name"), ("version", "version"), ("purl", "purl"),
                           ("bom-ref", "bom_ref")):
            v = _text(subject.get(key))
            if v:
                s[field] = v
        if s:
            out["subject"] = s
    lifecycles = meta.get("lifecycles")
    if isinstance(lifecycles, list):
        phases = [p for p in (_lifecycle(item) for item in lifecycles) if p]
        if phases:
            out["lifecycles"] = phases
        if len(phases) < len(lifecycles):
            # what the schema does not allow is left out, and counted, never guessed at
            out["lifecycles_dropped"] = len(lifecycles) - len(phases)
    deps: List[dict] = []
    raw = doc.get("dependencies")
    if isinstance(raw, list):
        for d in raw:
            ref = _text(d.get("ref")) if isinstance(d, Mapping) else None
            if not ref:
                continue
            on = d.get("dependsOn") if isinstance(d.get("dependsOn"), list) else []
            deps.append({"ref": ref, "depends_on": [r for r in (_text(x) for x in on) if r]})
        out["dependencies"] = deps
    return out


# ── what a stored snapshot carries, field by field ────────────────────────────

#: The fields the field-coverage table counts, in the order it lists them.
COVERAGE_FIELDS = ("version", "purl", "license", "type", "supplier", "hashes", "cpe")


def field_coverage(components: Sequence[Mapping]) -> dict:
    """How many of a snapshot's components carry each field. A count, not a grade: a
    component without a hash is not wrong, it is a component whose file cannot be
    verified from this document."""
    n = len(components)
    have = dict.fromkeys(COVERAGE_FIELDS, 0)
    types: Dict[str, int] = {}
    for c in components:
        d = c.get("detail") or {}
        if c.get("version"):
            have["version"] += 1
        if c.get("purl"):
            have["purl"] += 1
        if c.get("license_raw"):
            have["license"] += 1
        for f in ("type", "supplier", "hashes", "cpe"):
            if d.get(f):
                have[f] += 1
        if d.get("type"):
            types[d["type"]] = types.get(d["type"], 0) + 1
    return {"components": n,
            "fields": [{"field": f, "with": have[f], "without": n - have[f]}
                       for f in COVERAGE_FIELDS],
            "types": dict(sorted(types.items())),
            "type_not_stated": n - have["type"]}


# ── export ───────────────────────────────────────────────────────────────────

def _iso(epoch: int) -> str:
    return datetime.fromtimestamp(int(epoch), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def serial_for(snapshot_id: str) -> str:
    """A serial number for a snapshot's export: the same snapshot always exports under the
    same one. A name-based UUID over the snapshot id, in the schema's ``urn:uuid:`` form."""
    return "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, "overwatch:sbom:" + snapshot_id))


def _export_licenses(c: Mapping) -> List[dict]:
    """The licenses as the source stated them where that is held; otherwise the one raw
    license string the snapshot kept, as a free-text name (which asserts no SPDX id)."""
    stated = (c.get("detail") or {}).get("licenses") or []
    exprs = [l for l in stated if l.get("expression")]
    if exprs:                                   # the schema allows an expression only alone
        return [{"expression": exprs[0]["expression"]}]
    out = [{"license": {k: l[k]}} for l in stated for k in ("id", "name") if l.get(k)]
    if out:
        return out
    raw = c.get("license_raw")
    return [{"license": {"name": str(raw)}}] if raw else []


def export(snapshot: Mapping, meta: Optional[Mapping], components: Sequence[Mapping],
           cves: Iterable[Mapping], vex: Iterable[Mapping], *,
           now_epoch: int, producer: str = "MonitorCloud", producer_version: str = "") -> dict:
    """A stored snapshot as a CycloneDX 1.6 document.

    ``components`` are the stored rows, each with its ``detail`` (or none). ``cves`` are
    the snapshot's own CVE rows; ``vex`` are the VEX statements held for the snapshot's
    resource. The document says only what those hold: see the module rules."""
    meta = meta or {}
    refs: Dict[str, str] = {}                   # purl_identity -> bom-ref in this document
    used: set = set()
    by_stated: Dict[str, str] = {}              # the source's bom-ref -> ours
    out_components: List[dict] = []
    for c in components:
        d = c.get("detail") or {}
        pid = str(c.get("purl_identity") or "")
        ref = d.get("bom_ref") if d.get("bom_ref") and d["bom_ref"] not in used else pid
        if not pid and not ref:
            continue                            # no identity to reference: cannot be stated
        if ref in used:
            # Its identity is already another component's bom-ref (a document may name a
            # component's bom-ref after a different package). It was dropped from the
            # export, which says it holds every component (review 2026-11-22 follow-up,
            # SB-2): it gets a fresh reference instead.
            n = 2
            while f"{pid}#{n}" in used:
                n += 1
            ref = f"{pid}#{n}"
        used.add(ref)
        refs[pid] = ref
        if d.get("bom_ref"):
            by_stated.setdefault(d["bom_ref"], ref)
        row: dict = {"type": d.get("type") or UNSTATED_TYPE, "bom-ref": ref,
                     "name": str(c.get("name") or pid)}
        if d.get("supplier"):
            row["supplier"] = {"name": d["supplier"]}
        for field, key in (("publisher", "publisher"), ("group", "group")):
            if d.get(field):
                row[key] = d[field]
        if c.get("version"):
            row["version"] = str(c["version"])
        if d.get("description"):
            row["description"] = d["description"]
        if d.get("scope"):
            row["scope"] = d["scope"]
        if d.get("hashes"):
            row["hashes"] = [{"alg": h["alg"], "content": h["content"]} for h in d["hashes"]]
        licenses = _export_licenses(c)
        if licenses:
            row["licenses"] = licenses
        if d.get("copyright"):
            row["copyright"] = d["copyright"]
        if d.get("cpe"):
            row["cpe"] = d["cpe"]
        if c.get("purl"):
            row["purl"] = str(c["purl"])
        if not d.get("type"):
            row["properties"] = [{"name": PROPERTY_TYPE_NOT_STATED, "value": "true"}]
        if d.get("description_truncated"):
            # rule 3 of this module: a cut is declared. The stored flag did not reach the
            # export, so the cut description read as the whole (review 2026-11-22
            # follow-up, SB-3).
            row.setdefault("properties", []).append(
                {"name": "overwatch:description-truncated", "value": "true"})
        out_components.append(row)

    properties = [
        {"name": "overwatch:snapshot-id", "value": str(snapshot.get("snapshot_id") or "")},
        {"name": "overwatch:subject", "value": str(snapshot.get("subject_key") or "")},
        {"name": "overwatch:source-format", "value": str(snapshot.get("source_format") or "")},
        {"name": "overwatch:ingested", "value": _iso(snapshot.get("ingested_epoch") or 0)},
    ]
    for key, name in (("spec_version", "overwatch:source-spec-version"),
                      ("serial_number", "overwatch:source-serial-number"),
                      ("timestamp", "overwatch:source-timestamp")):
        if meta.get(key):
            properties.append({"name": name, "value": str(meta[key])})

    tools = [{"type": "application", "name": producer,
              **({"version": producer_version} if producer_version else {})}]
    stated_tools = list(meta.get("tools") or [])
    if not stated_tools and snapshot.get("source_tool"):
        stated_tools = [{"name": str(snapshot["source_tool"])}]
    for t in stated_tools:
        tools.append({"type": "application", "name": t["name"],
                      **({"version": t["version"]} if t.get("version") else {})})
    metadata: dict = {"timestamp": _iso(now_epoch), "tools": {"components": tools},
                      "properties": properties}
    subject = meta.get("subject") or {}
    subject_ref = None
    if subject.get("name") and subject.get("type"):
        subject_ref = subject.get("bom_ref") or "overwatch:subject"
        if subject_ref in used:
            subject_ref = "overwatch:subject"
        metadata["component"] = {
            "type": subject["type"], "bom-ref": subject_ref, "name": subject["name"],
            **({"version": subject["version"]} if subject.get("version") else {}),
            **({"purl": subject["purl"]} if subject.get("purl") else {})}
        if subject.get("bom_ref"):
            by_stated.setdefault(subject["bom_ref"], subject_ref)

    doc: dict = {"bomFormat": "CycloneDX", "specVersion": SPEC_VERSION,
                 "serialNumber": serial_for(str(snapshot.get("snapshot_id") or "")),
                 "version": 1, "metadata": metadata, "components": out_components}

    # the dependency graph, between the components this document actually lists
    deps: List[dict] = []
    for dep in meta.get("dependencies") or []:
        ref = by_stated.get(dep.get("ref"))
        if not ref:
            continue
        on = sorted({by_stated[r] for r in dep.get("depends_on") or [] if r in by_stated})
        deps.append({"ref": ref, "dependsOn": on})
    if deps:
        doc["dependencies"] = deps

    # the snapshot's CVEs, each against the component it was matched to
    vex_by: Dict[tuple, Mapping] = {}
    for v in vex:
        vex_by[(v.get("cve"), v.get("purl_identity") or "*")] = v
    vulns: Dict[str, dict] = {}
    for row in sorted(cves, key=lambda r: (str(r.get("cve")), str(r.get("purl_identity")))):
        cve = str(row.get("cve") or "")
        if not cve:
            continue
        v = vulns.setdefault(cve, {"id": cve, "affects": []})
        pid = row.get("purl_identity") or "*"
        ref = refs.get(pid) if pid != "*" else subject_ref
        if ref and {"ref": ref} not in v["affects"]:
            v["affects"].append({"ref": ref})
        if row.get("fixed_version"):
            v.setdefault("properties", []).append(
                {"name": "overwatch:fixed-version", "value": str(row["fixed_version"])})
        st = vex_by.get((cve, pid)) or vex_by.get((cve, "*"))
        if st and VEX_STATE.get(st.get("status")):
            v["analysis"] = {"state": VEX_STATE[st["status"]],
                             **({"detail": str(st["justification"])}
                                if st.get("justification") else {})}
    out_vulns = []
    for v in vulns.values():
        if not v["affects"]:
            del v["affects"]                    # matched to no listed component: not asserted
        out_vulns.append(v)
    if out_vulns:
        doc["vulnerabilities"] = out_vulns
    return doc
