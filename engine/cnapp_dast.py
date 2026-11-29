"""Imported DAST results (D38): a ZAP "Traditional JSON Report", a Nuclei JSON export or a
Burp Scanner XML export, parsed into findings.

MonitorCloud never probes an application itself (D20): this reads a report the operator's
own scanner wrote. The format is ZAP's report-generation documentation (template id
``traditional-json``): a top-level ``site`` list; each site has ``@name`` and ``alerts``;
each alert has ``alert``/``name``, ``pluginid``, ``riskdesc``, ``cweid`` and ``instances``;
each instance has ``uri`` and ``method``.

SEVERITY comes from ``riskdesc``, which ZAP documents as "a combination identifier,
showing Risk followed by Confidence (in brackets)", for example "High (Medium)". The
numeric ``riskcode`` is not used: ZAP's documentation does not state its scale. A risk word
this module does not know is kept as written and counted as unrated, never guessed.

WHAT IS KEPT, AND WHAT IS NOT. Only what the dashboard shows: the alert, its plugin id,
risk and confidence, CWE, the HTTP method, and the endpoint's scheme, host and path. The
query string and fragment are dropped (they can carry session tokens), and so are
``param``, ``attack``, ``evidence`` and ``otherinfo`` (they can carry the data the scan
found). Pure: no I/O.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

#: ZAP's risk words, as ``riskdesc`` writes them, to MonitorCloud's severities.
RISKS = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW", "informational": "INFO"}
#: Nuclei's severities (pkg/model/types/severity: info, low, medium, high, critical, and
#: unknown, which is kept as unrated) to MonitorCloud's.
NUCLEI_SEVERITIES = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
                     "low": "LOW", "info": "INFO"}
#: Burp Scanner's severities, as its XML export writes them (High, Medium, Low,
#: Information), to MonitorCloud's.
BURP_SEVERITIES = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW", "information": "INFO"}
#: The largest Burp XML export read. Its requests and responses are base64 inside it, so it
#: is larger than what is kept; past this it is refused, never read in part.
MAX_BURP_CHARS = 64 * 1024 * 1024
SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
#: The most findings one report keeps; past it the import says it was cut.
MAX_FINDINGS = 5000


class DastError(ValueError):
    """The document is not a report this module reads."""


def _endpoint(uri) -> Optional[str]:
    u = str(uri or "").strip()
    if not u:
        return None
    try:
        parts = urlsplit(u)
    except ValueError:
        return None
    if not parts.scheme or not parts.netloc:
        return None
    return f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"


def _risk(riskdesc) -> Tuple[Optional[str], str, str]:
    """(severity or None, the risk word as written, the confidence in brackets)."""
    text = str(riskdesc or "").strip()
    word, _, rest = text.partition("(")
    return RISKS.get(word.strip().lower()), word.strip(), rest.rstrip(")").strip()


def _cwe(v) -> Optional[str]:
    s = str(v or "").strip()
    return f"CWE-{s}" if s.isdigit() and int(s) > 0 else None


def parse_zap_traditional(doc) -> dict:
    """Findings from a ZAP Traditional JSON report; DastError when it is not one."""
    if not isinstance(doc, dict) or "site" not in doc:
        raise DastError("not a ZAP Traditional JSON report: it has no 'site' list "
                        "(generate it with the traditional-json template)")
    sites = doc["site"]
    if isinstance(sites, dict):
        sites = [sites]
    if not isinstance(sites, list):
        raise DastError("not a ZAP Traditional JSON report: 'site' is not a list")
    findings: List[dict] = []
    total = 0
    for site in sites:
        if not isinstance(site, dict):
            continue
        for alert in site.get("alerts") or ():
            if not isinstance(alert, dict):
                continue
            sev, word, confidence = _risk(alert.get("riskdesc"))
            base = {"site": str(site.get("@name") or ""),
                    "alert": str(alert.get("alert") or alert.get("name") or "unnamed alert"),
                    "plugin_id": str(alert.get("pluginid") or ""),
                    "severity": sev, "risk": word, "confidence": confidence,
                    "cwe": _cwe(alert.get("cweid"))}
            instances = [i for i in (alert.get("instances") or ()) if isinstance(i, dict)]
            for inst in instances or [{}]:
                total += 1
                if len(findings) < MAX_FINDINGS:
                    findings.append({**base, "endpoint": _endpoint(inst.get("uri")),
                                     "method": (str(inst.get("method") or "").upper()
                                                or None)})
    return {"tool": "ZAP", "generated": str(doc.get("@generated") or ""),
            "version": str(doc.get("@version") or ""), "findings": findings,
            "findings_total": total, "findings_truncated": total > len(findings),
            "unrated": sum(1 for f in findings if f["severity"] is None)}


def parse_nuclei(doc) -> dict:
    """Findings from a Nuclei JSON export (``-json-export``: a list of result objects).

    The field names are Nuclei's own (``pkg/output/output.go`` ``ResultEvent``):
    ``template-id``, ``info`` (``name``, ``severity``), ``type``, ``host``, ``url``,
    ``matched-at`` and ``timestamp``. Kept: the template id and name, the severity, the
    type, the host, and the endpoint's scheme, host and path. Dropped, as the report is
    read: ``request``, ``response``, ``curl-command``, ``extracted-results``, ``meta``,
    ``interaction`` and the encoded template (they can carry what the scan found), and every
    query string. Nuclei states no HTTP method in a result, so the method is not stated."""
    if not isinstance(doc, list):
        raise DastError("not a Nuclei JSON export: it is not a list of results "
                        "(export it with -json-export)")
    findings: List[dict] = []
    total = 0
    for r in doc:
        if not isinstance(r, dict) or not r.get("template-id"):
            continue
        total += 1
        info = r.get("info") if isinstance(r.get("info"), dict) else {}
        word = str(info.get("severity") or "").strip().lower()
        if len(findings) < MAX_FINDINGS:
            findings.append({
                "site": str(r.get("host") or ""),
                "alert": str(info.get("name") or r.get("template-id")),
                "plugin_id": str(r.get("template-id")),
                "severity": NUCLEI_SEVERITIES.get(word), "risk": word, "confidence": "",
                "cwe": None, "type": str(r.get("type") or "") or None,
                "endpoint": _endpoint(r.get("url") or r.get("matched-at")),
                "method": None})
    if not total:
        raise DastError("not a Nuclei JSON export: no result carries a template-id")
    return {"tool": "Nuclei", "generated": "", "version": "", "findings": findings,
            "findings_total": total, "findings_truncated": total > len(findings),
            "unrated": sum(1 for f in findings if f["severity"] is None)}


_DOCTYPE = re.compile(r"<!DOCTYPE\s+[\w:.-]+\s*(\[|>|SYSTEM\b|PUBLIC\b)", re.I)
_CWE = re.compile(r"\bCWE-(\d+)\b")


def _text(node, tag: str) -> str:
    found = node.find(tag)
    return (found.text or "").strip() if found is not None else ""


def parse_burp(xml_text) -> dict:
    """Findings from a Burp Scanner XML export ("Report selected issues", XML).

    The shape is the DTD Burp writes into every export: ``<issues burpVersion exportTime>``
    of ``<issue>``, each with ``serialNumber``, ``type``, ``name``, ``host`` (with an ``ip``
    attribute), ``path``, ``location``, ``severity`` (High, Medium, Low, Information) and
    ``confidence`` (Certain, Firm, Tentative), then optional ``issueBackground``,
    ``vulnerabilityClassifications``, ``issueDetail``, ``remediationDetail`` and
    ``requestresponse`` (``request`` with a ``method`` attribute, ``response``). Kept: the
    name, the type, the severity and confidence, the CWE named in the classifications, the
    request method, and the endpoint's scheme, host and path. Dropped, as the report is
    read: every request and response (they carry what the scan found), the issue detail and
    backgrounds, ``location`` (it names parameters), the IP, and every query string.

    A document that declares an entity, or a DOCTYPE that points outside itself, is refused
    before it is parsed: Burp's own exports have neither, and either is how an XML document
    reaches a file or a host."""
    if not isinstance(xml_text, str) or not xml_text.strip():
        raise DastError("not a Burp XML export: 'burp_xml' must hold the exported XML text")
    if len(xml_text) > MAX_BURP_CHARS:
        raise DastError(f"the Burp XML export is larger than {MAX_BURP_CHARS} characters; "
                        f"export fewer issues at a time")
    if "<!entity" in xml_text.lower():
        raise DastError("refused: the XML declares an entity, which a Burp export never does")
    m = _DOCTYPE.search(xml_text[:4096])
    if m and m.group(1).upper() in ("SYSTEM", "PUBLIC"):
        raise DastError("refused: the XML's DOCTYPE points to an external document")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as e:
        raise DastError(f"not a Burp XML export: the XML does not parse ({e})") from None
    if root.tag != "issues":
        raise DastError("not a Burp XML export: its root element is not <issues>")
    findings: List[dict] = []
    total = 0
    for issue in root.findall("issue"):
        total += 1
        if len(findings) >= MAX_FINDINGS:
            continue
        word = _text(issue, "severity")
        host = _text(issue, "host").rstrip("/")
        path = _text(issue, "path")
        cwe = _CWE.search(_text(issue, "vulnerabilityClassifications"))
        req = issue.find("requestresponse/request")
        method = str(req.get("method") or "").upper() if req is not None else ""
        findings.append({
            "site": host, "alert": _text(issue, "name") or "unnamed issue",
            "plugin_id": _text(issue, "type"),
            "severity": BURP_SEVERITIES.get(word.lower()), "risk": word,
            "confidence": _text(issue, "confidence"),
            "cwe": f"CWE-{cwe.group(1)}" if cwe and int(cwe.group(1)) > 0 else None,
            "endpoint": _endpoint(f"{host}{path}" if path.startswith("/") else host),
            "method": method or None})
    return {"tool": "Burp", "generated": str(root.get("exportTime") or ""),
            "version": str(root.get("burpVersion") or ""), "findings": findings,
            "findings_total": total, "findings_truncated": total > len(findings),
            "unrated": sum(1 for f in findings if f["severity"] is None)}


def parse_report(doc) -> dict:
    """A ZAP Traditional JSON report (an object with ``site``), a Nuclei JSON export (a
    list of results) or a Burp XML export (``{"burp_xml": "<issues ..."}``); DastError for
    anything else."""
    if isinstance(doc, list):
        return parse_nuclei(doc)
    if isinstance(doc, dict) and "site" in doc:
        return parse_zap_traditional(doc)
    if isinstance(doc, dict) and "burp_xml" in doc:
        return parse_burp(doc["burp_xml"])
    raise DastError("not a report this hub reads: a ZAP Traditional JSON report (an object "
                    "with 'site'), a Nuclei JSON export (a list of results) or a Burp XML "
                    "export (an object with 'burp_xml')")


def summarize(reports: Iterable[Tuple[str, dict]], top: int = 10) -> dict:
    """Counts by severity and by HTTP method, the endpoints with the most findings, and
    the alerts raised most, over every scope's latest imported report."""
    by_sev = {s: 0 for s in SEVERITY_ORDER}
    by_sev["unrated"] = 0
    by_method: Dict[str, int] = {}
    endpoints: Dict[str, dict] = {}
    alerts: Dict[str, dict] = {}
    rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    n = 0
    for scope_uid, rep in reports:
        for f in rep.get("findings") or ():
            n += 1
            sev = f.get("severity")
            by_sev[sev if sev in by_sev else "unrated"] += 1
            m = f.get("method") or "not stated"
            by_method[m] = by_method.get(m, 0) + 1
            if f.get("endpoint"):
                e = endpoints.setdefault(f["endpoint"], {"endpoint": f["endpoint"],
                                                         "scope_uid": scope_uid, "count": 0,
                                                         "worst": None})
                e["count"] += 1
                if sev and (e["worst"] is None or rank[sev] < rank[e["worst"]]):
                    e["worst"] = sev
            a = alerts.setdefault(f.get("alert") or "", {"alert": f.get("alert"),
                                                          "severity": sev, "cwe": f.get("cwe"),
                                                          "count": 0})
            a["count"] += 1
    ep = sorted(endpoints.values(), key=lambda e: (-e["count"], e["endpoint"]))
    al = sorted(alerts.values(), key=lambda a: (rank.get(a["severity"], 9), -a["count"],
                                                str(a["alert"])))
    return {"findings": n, "by_severity": by_sev, "by_method": dict(sorted(by_method.items())),
            "top_endpoints": ep[:top], "top_endpoints_total": len(ep),
            "top_endpoints_truncated": len(ep) > top,
            "top_alerts": al[:top], "top_alerts_total": len(al),
            "top_alerts_truncated": len(al) > top}
