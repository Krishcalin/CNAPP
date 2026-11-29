"""Burp Scanner XML exports, imported beside ZAP and Nuclei (D38: import only, never a probe).

What must hold:

* the shape is the DTD Burp writes into every export; the four severities map, an unknown
  word is kept and counted unrated, never guessed;
* what the scan found is dropped as the report is read: no request, response, issue detail,
  location, IP or query string reaches the stored report;
* a document that declares an entity, or whose DOCTYPE points outside it, is refused before
  it is parsed; an oversized export is refused whole, never read in part;
* ``parse_report`` routes ``{"burp_xml": ...}`` to it, and the hub's import stores it.
"""
import base64
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from engine import cnapp_dast as D                                       # noqa: E402

#: A shortened copy of the DTD Burp writes at the top of an export.
_DTD = """<?xml version="1.0"?>
<!DOCTYPE issues [
<!ELEMENT issues (issue*)>
<!ATTLIST issues burpVersion CDATA "">
<!ATTLIST issues exportTime CDATA "">
<!ELEMENT issue (serialNumber, type, name, host, path, location, severity, confidence, issueBackground?, vulnerabilityClassifications?, issueDetail?, requestresponse*)>
<!ELEMENT host (#PCDATA)>
<!ATTLIST host ip CDATA "">
<!ELEMENT requestresponse (request?, response?)>
<!ATTLIST request method CDATA "">
<!ATTLIST request base64 (true|false) "false">
<!ATTLIST response base64 (true|false) "false">
]>
"""
SECRET = "session=abc123-secret"


def _issue(name, sev, *, path="/login?next=/admin", cwe=None, method="POST", conf="Firm"):
    req = base64.b64encode(f"{method} {path} HTTP/1.1\r\nCookie: {SECRET}\r\n".encode()).decode()
    classes = (f"<vulnerabilityClassifications><![CDATA[<ul><li><a href=\"https://cwe.mitre.org/"
               f"data/definitions/{cwe}.html\">CWE-{cwe}: x</a></li></ul>]]>"
               f"</vulnerabilityClassifications>" if cwe else "")
    return (f"<issue><serialNumber>1</serialNumber><type>1049088</type>"
            f"<name>{name}</name><host ip=\"10.0.0.7\">https://shop.example</host>"
            f"<path><![CDATA[{path}]]></path><location><![CDATA[{path} [password parameter]]]>"
            f"</location><severity>{sev}</severity><confidence>{conf}</confidence>"
            f"<issueBackground>bg</issueBackground>{classes}"
            f"<issueDetail>The payload ' or 1=1 -- returned {SECRET}</issueDetail>"
            f"<requestresponse><request method=\"{method}\" base64=\"true\"><![CDATA[{req}]]>"
            f"</request><response base64=\"true\"><![CDATA[{req}]]></response>"
            f"</requestresponse></issue>")


def _export(*issues):
    return (_DTD + '<issues burpVersion="2024.1.1" exportTime="Mon Jan 01 10:00:00 UTC 2024">'
            + "".join(issues) + "</issues>")


def test_the_fields_kept_and_the_severities():
    rep = D.parse_report({"burp_xml": _export(
        _issue("SQL injection", "High", cwe=89),
        _issue("Cookie without HttpOnly", "Medium", method="GET"),
        _issue("Strict transport security not enforced", "Low"),
        _issue("Cacheable HTTPS response", "Information"),
        _issue("Odd one", "Severe"))})
    assert rep["tool"] == "Burp" and rep["version"] == "2024.1.1"
    assert rep["findings_total"] == 5 and rep["unrated"] == 1
    sev = [f["severity"] for f in rep["findings"]]
    assert sev == ["HIGH", "MEDIUM", "LOW", "INFO", None]
    first = rep["findings"][0]
    assert first == {"site": "https://shop.example", "alert": "SQL injection",
                     "plugin_id": "1049088", "severity": "HIGH", "risk": "High",
                     "confidence": "Firm", "cwe": "CWE-89",
                     "endpoint": "https://shop.example/login", "method": "POST"}
    assert rep["findings"][1]["method"] == "GET" and rep["findings"][1]["cwe"] is None


def test_what_the_scan_found_is_never_kept():
    rep = D.parse_report({"burp_xml": _export(_issue("SQL injection", "High"))})
    text = repr(rep)
    for leaked in (SECRET, "or 1=1", "10.0.0.7", "next=", "password parameter", "bg",
                   base64.b64encode(b"POST").decode()[:4] + "IC9"):
        assert leaked not in text, leaked


@pytest.mark.parametrize("doc, why", [
    (_DTD.replace("]>", '<!ENTITY x SYSTEM "file:///etc/passwd">\n]>') + "<issues/>", "entity"),
    ('<?xml version="1.0"?>\n<!DOCTYPE issues SYSTEM "http://evil.example/burp.dtd">\n<issues/>',
     "external document"),
    ("<report><issue/></report>", "root element"),
    ("<issues><issue>", "does not parse"),
    ("", "burp_xml"),
])
def test_unsafe_or_wrong_documents_are_refused(doc, why):
    with pytest.raises(D.DastError, match=why):
        D.parse_report({"burp_xml": doc})


def test_an_oversized_export_is_refused_whole(monkeypatch):
    monkeypatch.setattr(D, "MAX_BURP_CHARS", 100)
    with pytest.raises(D.DastError, match="larger than 100"):
        D.parse_burp(_export(_issue("x", "High")))


def test_a_long_export_is_cut_and_says_so(monkeypatch):
    monkeypatch.setattr(D, "MAX_FINDINGS", 2)
    rep = D.parse_burp(_export(*[_issue(f"i{n}", "Low") for n in range(5)]))
    assert len(rep["findings"]) == 2 and rep["findings_total"] == 5 and rep["findings_truncated"]


def test_the_hub_imports_it():
    from test_clusters_fleet import Hub
    from test_dashboard_views import ACCT, _aws
    hub = Hub()
    _aws(hub)
    out = hub.svc.import_dast(ACCT, {"burp_xml": _export(_issue("SQL injection", "High"))},
                              imported_by="t", workspace_id="ws-a")
    assert out["tool"] == "Burp" and out["findings"] == 1
    org = hub.svc.org_dast(workspace_id="ws-a")
    assert org["by_severity"]["HIGH"] == 1
