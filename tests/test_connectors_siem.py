"""AccuKnox parity P0.2 — SIEM destinations: syslog over TLS (CEF / LEEF / JSON), QRadar,
Microsoft Sentinel, Sumo Logic and Elastic.

The failure modes pinned here are the silent ones:

* a CEF/LEEF value that breaks its own framing (an unescaped ``|``, ``=`` or tab splits
  the event into garbage the SIEM files under the wrong fields);
* an RFC 5425 frame whose length counts characters instead of bytes, which desyncs the
  collector for every event after the first non-ASCII one;
* a US Government Sentinel workspace sent to the commercial Entra authority (D16);
* a Sentinel record carrying a column its data collection rule does not declare, which
  Azure drops without an error;
* an Elastic retry that writes a duplicate, or an escalation that a retry-safe id hides.
"""
from __future__ import annotations

import json
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hub import cnapp_connectors as C  # noqa: E402

NOW = 1_700_000_000
TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT = "66666666-7777-8888-9999-000000000000"
DCR = "dcr-" + "a" * 32

CONFIGS = {
    "syslog": {"host": "siem.acme.example"},
    "qradar": {"host": "qradar.acme.example"},
    "sentinel": {"tenant_id": TENANT, "client_id": CLIENT,
                 "dce_endpoint": "https://ow-dce.eastus-1.ingest.monitor.azure.com",
                 "dcr_immutable_id": DCR, "stream_name": "Custom-OverWatchFindings"},
    "sumologic": {},
    "elastic": {"base_url": "https://es.acme.example:9243"},
}


def finding(**kw):
    base = dict(check_id="S3-01", section="S3", severity="CRITICAL", status="FAIL",
                compliance={"CIS": "2.1.5", "PCI-DSS": "1.3"},
                remediation_cmd="aws s3api put-public-access-block",
                risk="The bucket is public. Anyone can list it.", impact="Data exposure.",
                steps=["Enable Block Public Access"], affected=["arn:aws:s3:::a"], count=1,
                distinct=1, account="111111111111", on_attack_path=True)
    base.update(kw)
    return C.EnrichedFinding(**base)


def conn(t, cid="c1", **cfg):
    base = dict(CONFIGS.get(t, {}))
    base.update(cfg)
    return C.Connector(connector_id=cid, type=t, name=t, enabled=True, config=base,
                       secret_ref="ssm://k")


class FakeHttp:
    def __init__(self, *responses):
        self.calls = []
        self.responses = list(responses) or [C.HttpResp(200, "")]

    def __call__(self, url, *, headers, json_body=None, data=None, timeout=8.0,
                 method="POST"):
        self.calls.append({"url": url, "headers": dict(headers), "json": json_body,
                           "data": data, "method": method})
        return self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]


@pytest.fixture(autouse=True)
def _fresh_token_cache():
    C._TOKEN_CACHE.clear()
    yield
    C._TOKEN_CACHE.clear()


# ── validation ───────────────────────────────────────────────────────────────

def test_every_siem_type_accepts_its_documented_config():
    for t, cfg in CONFIGS.items():
        C.validate_config(t, cfg)


@pytest.mark.parametrize("t,cfg,needle", [
    ("syslog", {"host": "siem.acme.example", "tls": False}, "plaintext syslog"),
    ("syslog", {"host": "siem.acme.example", "format": "xml"}, "format"),
    ("qradar", {"host": "q.acme.example", "format": "cef"}, "LEEF"),
    ("syslog", {"host": "siem acme"}, "host"),
    ("syslog", {"host": "siem.acme.example", "facility": 24}, "facility"),
    ("syslog", {"host": "siem.acme.example", "port": 70000}, "port"),
    ("syslog", {"host": "siem.acme.example", "ca_pem": "not a cert"}, "ca_pem"),
    ("sentinel", {**CONFIGS["sentinel"], "environment": "germany"}, "environment"),
    ("sentinel", {**CONFIGS["sentinel"], "dcr_immutable_id": "dcr-xyz"}, "dcr"),
    ("sentinel", {**CONFIGS["sentinel"], "stream_name": "Microsoft-Syslog"}, "stream"),
    ("sentinel", {**CONFIGS["sentinel"], "tenant_id": "acme.onmicrosoft.com"}, "tenant"),
    ("elastic", {"base_url": "https://es.acme.example", "index": "Findings"}, "index"),
    ("elastic", {"base_url": "https://es.acme.example", "op_type": "upsert"}, "op_type"),
    ("elastic", {"base_url": "http://es.acme.example"}, "https"),
])
def test_bad_siem_configs_are_refused_with_a_reason(t, cfg, needle):
    with pytest.raises(C.ConnectorConfigError) as e:
        C.validate_config(t, cfg)
    assert needle.lower() in str(e.value).lower()


# ── CEF ──────────────────────────────────────────────────────────────────────

def test_cef_escapes_header_pipes_and_extension_equals_and_newlines():
    f = finding(check_id="X|Y", risk="a=b\nc\\d|e. tail", affected=["k=v|w"])
    ev = C.cef_event(f, event_id="ow_evt_1", now_epoch=NOW)
    head, ext = ev.rsplit("|", 1)[0], ev.split("|", 7)[7]
    assert ev.startswith("CEF:0|MonitorCloud|CNAPP|1|X\\|Y|")
    assert "msg=a\\=b\\nc\\\\d|e. tail" in ext
    assert "cs5=k\\=v|w" in ext
    assert "\n" not in ev and "\r" not in ev
    assert ev.split("|")[0] == "CEF:0"
    # severity is the 7th header field (0-10)
    assert re.search(r"\|10\|rt=1700000000000 ", ev)


def test_cef_carries_the_finding_and_its_labels():
    ev = C.cef_event(finding(), event_id="ow_evt_1", now_epoch=NOW,
                     hub_base="https://ow.acme.example")
    for kv in ("externalId=ow_evt_1", "act=trigger", "cat=S3", "cs1Label=accountId",
               "cs1=111111111111", "cs4=true", "cn1=1", "cnt=1",
               "cs3=CIS 2.1.5; PCI-DSS 1.3"):
        assert kv in ev, kv
    assert "cs6=https://ow.acme.example/findings/S3-01?account\\=111111111111" in ev


# ── LEEF ─────────────────────────────────────────────────────────────────────

def test_leef_is_tab_delimited_and_a_tab_in_a_value_cannot_split_it():
    f = finding(risk="first\tsecond\r\nthird. x")
    ev = C.leef_event(f, event_id="e1", now_epoch=NOW)
    assert ev.startswith("LEEF:2.0|MonitorCloud|CNAPP|1|S3-01|x09|")
    attrs = ev.split("|", 6)[6].split("\t")
    keys = [a.split("=", 1)[0] for a in attrs]
    assert keys[:3] == ["devTime", "sev", "cat"]
    assert dict(a.split("=", 1) for a in attrs)["msg"] == "first second third. x"
    assert dict(a.split("=", 1) for a in attrs)["sev"] == "10"


# ── RFC 5424 / 5425 ──────────────────────────────────────────────────────────

def test_the_frame_length_counts_bytes_not_characters():
    f = finding(risk="Données exposées — 公開. x", affected=["arn:aws:s3:::café"])
    frame = C.render_syslog(conn("syslog"), f, event_id="e1", now_epoch=NOW)
    n, rest = frame.split(b" ", 1)
    assert int(n) == len(rest), "octet counting is in BYTES (RFC 5425 §4.3)"
    assert len(rest.decode("utf-8")) < len(rest)


def test_pri_and_header_fields():
    frame = C.render_syslog(conn("syslog"), finding(), event_id="e1", now_epoch=NOW)
    msg = frame.split(b" ", 1)[1].decode()
    assert msg.startswith("<106>1 2023-11-14T22:13:20Z overwatch overwatch - finding - CEF:0|")
    low = C.render_syslog(conn("syslog", facility=4, hostname="ow-hub-1"),
                          finding(severity="LOW"), event_id="e1", now_epoch=NOW)
    assert low.split(b" ", 1)[1].startswith(b"<37>1 2023-11-14T22:13:20Z ow-hub-1 ")


def test_qradar_is_leef_and_json_format_is_the_envelope():
    q = C.render_syslog(conn("qradar"), finding(), event_id="e1", now_epoch=NOW)
    assert b" - finding - LEEF:2.0|" in q
    j = C.render_syslog(conn("syslog", format="json"), finding(), event_id="e1", now_epoch=NOW)
    payload = j.split(b" - finding - ", 1)[1]
    assert json.loads(payload)["specversion"] == "overwatch/v1"


def test_resolve_events_are_labelled():
    frame = C.render_syslog(conn("syslog"), finding(), event_id="e1", now_epoch=NOW,
                            event_action="resolve")
    assert b" - finding-resolved - " in frame and b"act=resolve" in frame


def test_syslog_dispatch_uses_its_own_seam_and_says_what_success_means():
    seen = {}

    def syslog(**kw):
        seen.update(kw)
        return sum(len(x) for x in kw["frames"])
    http = FakeHttp()
    pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
    res = C.dispatch(conn("syslog", ca_pem=pem, port=10514), finding(), http_post=http,
                     secret_reader=lambda r: None, now_epoch=NOW, event_id="e1",
                     syslog_send=syslog)
    assert res.ok and http.calls == [], "syslog never goes through http_post"
    assert seen["host"] == "siem.acme.example" and seen["port"] == 10514
    assert seen["ca_pem"] == pem and len(seen["frames"]) == 1
    assert "no application-level acknowledgement" in res.detail
    res = C.dispatch(conn("syslog"), finding(), http_post=http, secret_reader=lambda r: None,
                     now_epoch=NOW)
    assert not res.ok and "no syslog transport" in res.error


def test_the_default_syslog_seam_refuses_a_metadata_host():
    with pytest.raises(ValueError, match="blocked"):
        C.default_syslog_send(host="169.254.169.254", port=6514, frames=[b"x"])


# ── Sentinel ─────────────────────────────────────────────────────────────────

def test_the_token_authority_follows_the_sovereign_environment():
    pub = C.sentinel_token_request(CONFIGS["sentinel"], "s3cr3t")
    assert pub.url == f"https://login.microsoftonline.com/{TENANT}/oauth2/v2.0/token"
    assert b"scope=https%3A%2F%2Fmonitor.azure.com%2F%2F.default" in pub.raw_body
    gov = C.sentinel_token_request({**CONFIGS["sentinel"], "environment": "usgov"}, "s")
    assert gov.url.startswith("https://login.microsoftonline.us/")
    assert b"monitor.azure.us" in gov.raw_body
    cn = C.sentinel_token_request({**CONFIGS["sentinel"], "environment": "china"}, "s")
    assert cn.url.startswith("https://login.chinacloudapi.cn/") and b"monitor.azure.cn" in cn.raw_body
    assert b"grant_type=client_credentials" in pub.raw_body


def _token(tok="eyJ.tok", ttl=3599):
    return C.HttpResp(200, json.dumps({"token_type": "Bearer", "expires_in": ttl,
                                       "access_token": tok}))


def test_sentinel_exchanges_the_secret_then_posts_the_record():
    http = FakeHttp(_token(), C.HttpResp(204, ""))
    res = C.dispatch(conn("sentinel"), finding(), http_post=http,
                     secret_reader=lambda r: "client-secret-xyz", now_epoch=NOW, event_id="e1")
    assert res.ok, res.error
    tok_call, ingest = http.calls
    assert b"client_secret=client-secret-xyz" in tok_call["data"]
    assert ingest["url"] == ("https://ow-dce.eastus-1.ingest.monitor.azure.com/"
                             f"dataCollectionRules/{DCR}/streams/Custom-OverWatchFindings"
                             "?api-version=2023-01-01")
    assert ingest["headers"]["Authorization"] == "Bearer eyJ.tok"
    assert b"client-secret-xyz" not in ingest["data"]
    records = json.loads(ingest["data"])
    assert isinstance(records, list) and records[0]["CheckId"] == "S3-01"


def test_the_token_is_cached_until_it_nears_expiry_and_a_rotated_secret_misses():
    http = FakeHttp(_token(ttl=3600), C.HttpResp(204, ""), C.HttpResp(204, ""),
                    _token("eyJ.new", 3600), C.HttpResp(204, ""))
    c = conn("sentinel")
    for _ in range(2):
        assert C.dispatch(c, finding(), http_post=http, secret_reader=lambda r: "s1",
                          now_epoch=NOW).ok
    assert len(http.calls) == 3, "the second delivery reused the token"
    assert C.dispatch(c, finding(), http_post=http, secret_reader=lambda r: "rotated",
                      now_epoch=NOW).ok
    assert http.calls[-1]["headers"]["Authorization"] == "Bearer eyJ.new"


def test_a_refused_token_sends_nothing_and_leaks_nothing():
    http = FakeHttp(C.HttpResp(401, json.dumps({
        "error": "invalid_client",
        "error_description": "AADSTS7000215: Invalid client secret provided client-secret-xyz"})))
    res = C.dispatch(conn("sentinel"), finding(), http_post=http,
                     secret_reader=lambda r: "client-secret-xyz", now_epoch=NOW)
    assert not res.ok and len(http.calls) == 1
    assert "invalid_client" in res.error and "client-secret-xyz" not in res.error


def test_an_ingestion_error_never_shows_the_access_token():
    http = FakeHttp(_token("eyJ.secret-token"),
                    C.HttpResp(403, json.dumps({"error": {
                        "code": "OperationFailed",
                        "message": "token eyJ.secret-token lacks Monitoring Metrics Publisher"}})))
    res = C.dispatch(conn("sentinel"), finding(), http_post=http, secret_reader=lambda r: "s",
                     now_epoch=NOW)
    assert not res.ok and "OperationFailed" in res.error
    assert "eyJ.secret-token" not in res.error


def test_every_sentinel_record_matches_the_declared_stream_columns():
    cols = [c for c, _t in C.SENTINEL_STREAM_COLUMNS]
    rec = json.loads(C.render_sentinel(conn("sentinel"), finding(), event_id="e",
                                       now_epoch=NOW))[0]
    assert sorted(rec) == sorted(cols)
    dig = json.loads(C.render_digest(conn("sentinel"), _digest(), event_id="d",
                                     now_epoch=NOW))[0]
    assert sorted(dig) == sorted(cols)


def test_the_shipped_data_collection_rule_declares_the_same_stream():
    """Azure drops a column the stream does not declare, silently. The template the
    operator deploys and the record this module sends are held together here."""
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "deploy", "sentinel", "overwatch-dcr.json")
    with open(path, encoding="utf-8") as fh:
        tpl = json.load(fh)
    dcr = [r for r in tpl["resources"]
           if r["type"] == "Microsoft.Insights/dataCollectionRules"][0]
    decl = dcr["properties"]["streamDeclarations"]["Custom-OverWatchFindings"]["columns"]
    assert [(c["name"], c["type"]) for c in decl] == list(C.SENTINEL_STREAM_COLUMNS)
    table = [r for r in tpl["resources"] if r["type"].endswith("/tables")][0]
    tcols = {c["name"]: c["type"] for c in table["properties"]["schema"]["columns"]}
    assert set(tcols) == {c for c, _t in C.SENTINEL_STREAM_COLUMNS}


@pytest.mark.parametrize("sc,ok", [(204, True), (200, True), (400, False), (413, False)])
def test_sentinel_responses(sc, ok):
    assert C.interpret_response(conn("sentinel"), C.HttpResp(sc, "")).ok is ok


# ── Sumo Logic ───────────────────────────────────────────────────────────────

def test_sumo_posts_the_envelope_to_the_secret_url():
    url = "https://endpoint4.collection.us2.sumologic.com/receiver/v1/http/ZaVnC4dhaV2"
    http = FakeHttp(C.HttpResp(200, ""))
    res = C.dispatch(conn("sumologic", category="sec/ow"), finding(), http_post=http,
                     secret_reader=lambda r: url, now_epoch=NOW, event_id="e1")
    assert res.ok and http.calls[0]["url"] == url
    assert http.calls[0]["headers"]["X-Sumo-Category"] == "sec/ow"
    assert json.loads(http.calls[0]["data"])["id"] == "e1"
    bad = C.dispatch(conn("sumologic"), finding(), http_post=FakeHttp(C.HttpResp(401, url)),
                     secret_reader=lambda r: url, now_epoch=NOW)
    assert not bad.ok and url not in bad.error


# ── Elastic ──────────────────────────────────────────────────────────────────

def test_elastic_puts_a_document_with_a_delivery_state_id():
    http = FakeHttp(C.HttpResp(201, json.dumps({"_id": "x", "result": "created"})))
    res = C.dispatch(conn("elastic", index="logs-overwatch-default"), finding(),
                     http_post=http, secret_reader=lambda r: "apikey==", now_epoch=NOW,
                     event_id="ow_evt_9", fingerprint="abcdef0123456789")
    assert res.ok
    call = http.calls[0]
    assert call["method"] == "PUT"
    assert call["url"] == ("https://es.acme.example:9243/logs-overwatch-default/_doc/"
                           "ow_evt_9%3Aabcdef012345%3Atrigger")
    assert call["headers"]["Authorization"] == "ApiKey apikey=="
    assert call["json"]["@timestamp"] == "2023-11-14T22:13:20Z"
    assert call["json"]["rule"]["id"] == "S3-01"


def test_retry_is_idempotent_and_escalation_or_resolve_is_a_new_document():
    a = C.render_elastic(conn("elastic"), finding(), event_id="e", now_epoch=NOW,
                         fingerprint="f1")["event"]["id"]
    b = C.render_elastic(conn("elastic"), finding(), event_id="e", now_epoch=NOW + 900,
                         fingerprint="f1")["event"]["id"]
    esc = C.render_elastic(conn("elastic"), finding(), event_id="e", now_epoch=NOW,
                           fingerprint="f2")["event"]["id"]
    res = C.render_elastic(conn("elastic"), finding(), event_id="e", now_epoch=NOW,
                           fingerprint="f1", event_action="resolve")["event"]["id"]
    assert a == b and len({a, esc, res}) == 3


def test_data_streams_use_create_and_a_conflict_means_already_delivered():
    c = conn("elastic", op_type="create")
    req = C.request_for(c, C.render_elastic(c, finding(), event_id="e", now_epoch=NOW), "k")
    assert "/overwatch-findings/_create/" in req.url
    dup = C.interpret_response(c, C.HttpResp(409, json.dumps({"error": {
        "type": "version_conflict_engine_exception", "reason": "document already exists"}})))
    assert dup.ok and "idempotent" in dup.detail
    other = C.interpret_response(c, C.HttpResp(400, json.dumps({"error": {
        "type": "mapper_parsing_exception", "reason": "failed to parse"}})))
    assert not other.ok and "mapper_parsing_exception" in other.error


# ── digests ──────────────────────────────────────────────────────────────────

def _digest():
    return C.build_drift_digest(
        account="111111111111", scan_id="s1", scan_epoch=NOW,
        drift={"new": ["S3-01|arn:aws:s3:::a"], "resolved": [], "reopened": [],
               "mutated": []},
        trend=[], mttr={}, catalog_by_check={"S3-01": {"severity": "CRITICAL"}},
        onpath={"S3-01"}, window_id="s1")


@pytest.mark.parametrize("t", ["syslog", "qradar", "sentinel", "sumologic", "elastic"])
def test_every_siem_type_renders_a_digest(t):
    out = C.render_digest(conn(t), _digest(), event_id="ow_dig_1", now_epoch=NOW)
    text = out.decode() if isinstance(out, bytes) else json.dumps(out)
    assert "111111111111" in text


def test_a_syslog_digest_is_framed_and_labelled():
    frame = C.render_digest(conn("syslog"), _digest(), event_id="d1", now_epoch=NOW)
    n, rest = frame.split(b" ", 1)
    assert int(n) == len(rest) and b" - digest - CEF:0|MonitorCloud|CNAPP|1|DRIFT-DIGEST|" in rest
    q = C.render_digest(conn("qradar"), _digest(), event_id="d1", now_epoch=NOW)
    assert b"LEEF:2.0|MonitorCloud|CNAPP|1|DRIFT-DIGEST|x09|" in q


def test_an_elastic_digest_goes_through_put():
    http = FakeHttp(C.HttpResp(201, json.dumps({"_id": "d", "result": "created"})))
    res = C.dispatch_digest(conn("elastic"), _digest(), http_post=http,
                            secret_reader=lambda r: "k", now_epoch=NOW, event_id="ow_dig_1")
    assert res.ok and http.calls[0]["method"] == "PUT"
    assert http.calls[0]["url"].endswith("/overwatch-findings/_doc/ow_dig_1")


# ── the finding that leaves the estate is still the closed set ───────────────

def test_siem_payloads_carry_only_enriched_finding_fields():
    """The zero-telemetry test pins EnrichedFinding's fields; every SIEM renderer is
    built from that object alone, so nothing else can leave."""
    import inspect
    for fn in (C.cef_event, C.leef_event, C.render_sentinel, C.render_elastic):
        params = list(inspect.signature(fn).parameters)
        assert "finding" not in params[1:] and params[0] in ("f", "connector")
