#!/usr/bin/env python3
"""Re-fetch the machine-readable Azure schemas the Azure audit-log rule pack's field reads
are resolved against (tests/test_cloud_audit_rules.py), and vendor them condensed, the way
``tests/_gcp_discovery_refresh.py`` vendors Google's discovery documents.

    python tests/_azure_schemas_refresh.py

Developer-host tooling: it runs on a connected machine by hand, and what it writes is test
data. Nothing in the product, and no test, reaches the network (``tests/conftest.py``
refuses). NETWORK.md lists the hosts.

* ``activitylog.rest.json``: ``EventData`` and what it references, from the Activity Log
  REST specification in azure-rest-api-specs, pinned to a commit.
* ``graph.v1.0.json`` / ``graph.beta.json``: ``signIn`` and ``directoryAudit`` and what they
  reference, from Microsoft Graph's ``$metadata`` (CSDL), the ``microsoft.graph`` namespace
  only (another namespace reuses some type names).

``documented.json`` is NOT refreshed here: it is condensed by hand from documentation pages
that publish no machine-readable schema, and names its page per root.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import urllib.request
import xml.etree.ElementTree as ET

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "azure_schemas")
SPEC = ("https://raw.githubusercontent.com/Azure/azure-rest-api-specs/"
        "f05d9ee6113a6536cc39c374608c8daf007b1d38/specification/monitor/resource-manager/"
        "Microsoft.Insights/Insights/stable/2015-04-01/activityLogs_API.json")
GRAPH = "https://graph.microsoft.com/{ver}/$metadata"
#: signIn and directoryAudit for the audit-log rule pack; userRegistrationDetails for the
#: MFA-registration check's directory read (tests/test_azure_field_shapes's static sweep).
ROOTS = ["signIn", "directoryAudit", "userRegistrationDetails",
         # the directory reads (engine/azure_directory): every entity a query returns
         "identitySecurityDefaultsEnforcementPolicy", "authorizationPolicy",
         "conditionalAccessPolicy", "unifiedRoleAssignment",
         "unifiedRoleEligibilityScheduleInstance", "application", "servicePrincipal",
         "appRoleAssignment", "federatedIdentityCredential", "directoryObject", "user",
         "group"]
_E = "{http://docs.oasis-open.org/odata/ns/edm}"
_EDM = {"Edm.String": "string", "Edm.Boolean": "boolean", "Edm.Int32": "integer",
        "Edm.Int64": "integer", "Edm.DateTimeOffset": "string", "Edm.Guid": "string",
        "Edm.Double": "number"}


def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "overwatch-schema-refresh"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        return resp.read()


def _write(name: str, doc: dict) -> None:
    with open(os.path.join(OUT, name), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(doc, fh, sort_keys=True, separators=(",", ":"))
        fh.write("\n")


def activity_log(spec: dict) -> dict:
    defs = spec["definitions"]

    def conv(p):
        if "$ref" in p:
            return {"$ref": p["$ref"].rsplit("/", 1)[-1]}
        out = {"type": p.get("type", "object")}
        for k in ("additionalProperties", "items"):
            if k in p:
                out[k] = conv(p[k])
        return out
    keep, todo = {}, ["EventData"]
    while todo:
        n = todo.pop()
        if n in keep:
            continue
        props = {k: conv(v) for k, v in defs[n].get("properties", {}).items()}
        keep[n] = {"type": "object", "properties": props}
        for v in props.values():
            r = v.get("$ref") or (v.get("items") or {}).get("$ref")
            if r and r not in keep:
                todo.append(r)
    return keep


def graph(csdl: bytes) -> dict:
    root = ET.fromstring(csdl)
    types, enums = {}, set()
    for schema in root.iter(_E + "Schema"):
        if schema.get("Namespace") != "microsoft.graph":
            continue
        for el in schema:
            if el.tag in (_E + "EntityType", _E + "ComplexType"):
                types[el.get("Name")] = el
            elif el.tag == _E + "EnumType":
                enums.add(el.get("Name"))

    def spec(t):
        coll = t.startswith("Collection(")
        inner = t[11:-1] if coll else t
        if inner.startswith("Edm."):
            s = {"type": _EDM.get(inner, "string")}
        else:
            name = inner.split(".", 1)[1] if inner.startswith("graph.") else inner
            s = {"type": "string"} if name in enums else (
                {"$ref": name} if name in types else {"type": "any"})
        return {"type": "array", "items": s} if coll else s
    keep, todo = {}, list(ROOTS)
    while todo:
        n = todo.pop()
        if n in keep or n not in types:
            continue
        props, el = {}, types[n]
        while el is not None:
            for p in el:
                # a navigation property too: $expand returns it inline (roleAssignments?
                # $expand=principal)
                if p.tag in (_E + "Property", _E + "NavigationProperty"):
                    props.setdefault(p.get("Name"), spec(p.get("Type")))
            base = el.get("BaseType")
            el = types.get(base.split(".", 1)[1]) if base and base.startswith("graph.") else None
        keep[n] = {"type": "object", "properties": props}
        for v in props.values():
            r = v.get("$ref") or (v.get("items") or {}).get("$ref")
            if r and r not in keep:
                todo.append(r)
    return keep


def main() -> int:
    today = _dt.date.today().isoformat()
    os.makedirs(OUT, exist_ok=True)
    _write("activitylog.rest.json", {
        "source": SPEC.replace("raw.githubusercontent.com/Azure/azure-rest-api-specs/",
                               "github.com/Azure/azure-rest-api-specs/blob/"),
        "fetched": today, "roots": ["EventData"],
        "schemas": activity_log(json.loads(_fetch(SPEC)))})
    for ver in ("v1.0", "beta"):
        url = GRAPH.format(ver=ver)
        _write(f"graph.{ver}.json", {"source": url, "fetched": today, "roots": ROOTS,
                                     "schemas": graph(_fetch(url))})
        print(f"[ OK ] graph {ver}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
