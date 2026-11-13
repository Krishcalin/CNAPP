"""AccuKnox parity P7.4 — firewall and proxy logs as detection sources (engine/cnapp_netlog).

The lines here are built from the vendors' documented field names and positions (FortiOS
Log Message Reference; PAN-OS "Syslog Field Descriptions" for TRAFFIC and THREAT; Squid's
``logformat squid``), with the values of the documented examples where there is one. They
are NOT captures from a running device.

What is pinned:
  * each parser reads what its format documents and nothing free-text;
  * only a security verdict becomes a detection; allowed traffic never does;
  * a line that is not read is counted, never clean, and makes the batch partial;
  * a smuggled quote cannot rewrite a verdict or move a detection to another workload;
  * a detection carries no URL, user name, host or raw line, and its title is inert;
  * an address maps through the scope's own index only, and never by a guess.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import cnapp_netlog as N                                     # noqa: E402
from engine import cnapp_signals                                         # noqa: E402

T0 = 1793000000                       # 2026-10-26T07:33:20Z
DAY = "2026-10-26"
WIN = dict(start=T0 - 60, end=T0 + 600)


# ── line builders ────────────────────────────────────────────────────────────
def fgt(**over) -> str:
    """A FortiOS utm/ips signature log: the fields of message 16384 (7.6.2 reference),
    the values of the reference's own example (6.0.9, "IPS log support for CEF")."""
    f = {"date": "2026-10-26", "time": "07:33:20", "logid": '"0419016384"', "type": '"utm"',
         "subtype": '"ips"', "eventtype": '"signature"', "level": '"alert"', "vd": '"root"',
         "eventtime": str(T0 * 10 ** 9), "tz": '"+0000"', "severity": '"high"',
         "srcip": "172.16.200.55", "srccountry": '"Reserved"', "dstip": "10.1.100.11",
         "srcintf": '"port11"', "srcintfrole": '"wan"', "dstintf": '"port12"',
         "dstintfrole": '"lan"', "sessionid": "901", "action": '"dropped"', "proto": "6",
         "service": '"HTTP"', "policyid": "1", "attack": '"Eicar.Virus.Test.File"',
         "srcport": "80", "dstport": "44362", "hostname": '"172.16.200.55"',
         "url": '"/eicar.com"', "direction": '"incoming"', "attackid": "29844",
         "profile": '"test-ips"', "ref": '"http://www.fortinet.com/ids/VID29844"',
         "user": '"bob"', "incidentserialno": "877326946",
         "msg": '"file_transfer: Eicar.Virus.Test.File,"', "devid": '"FG100FTK19000001"'}
    for k, v in over.items():
        if v is None:
            f.pop(k, None)
        else:
            f[k] = v
    return "<189>" + " ".join(f"{k}={v}" for k, v in f.items())


def fgt_traffic(**over) -> str:
    base = {"type": '"traffic"', "subtype": '"forward"', "eventtype": None, "level": '"notice"',
            "action": '"deny"', "srcip": "185.220.101.23", "dstip": "52.0.0.1", "dstport": "22",
            "attack": None, "attackid": None, "url": None, "hostname": None, "msg": None,
            "ref": None, "profile": None, "incidentserialno": None, "severity": None,
            "logid": '"0000000013"', "service": '"SSH"'}
    base.update(over)
    return fgt(**base)


def _csv(fields, always=()) -> str:
    """PAN-OS's escaping ("Escape Sequences" in the guide): a field holding a comma or a
    quote is quoted, a quote inside doubled; the fields in ``always`` (the threat log's
    Misc field) are quoted whatever they hold."""
    def one(i, v):
        v = str(v)
        if i in always or "," in v or '"' in v:
            return '"' + v.replace('"', '""') + '"'
        return v
    return ",".join(one(i, v) for i, v in enumerate(fields))


def pan_threat(*, subtype="vulnerability", src="203.0.113.7", dst="52.0.0.1",
               natdst="10.0.1.10", dport="443", action="reset-both",
               threat="Apache Log4j Remote Code Execution Vulnerability(91991)",
               category="any", severity="critical", direction="client-to-server",
               url="www.example.com/index.html", generated="2026/10/26 07:33:20",
               header="<14>Oct 26 09:33:21 PA-VM ", seqno="7212", flags="0x8000000000000000"):
    """A PAN-OS THREAT log, every column where the Threat Log Fields Format line puts it
    (1-based there, 0-based here)."""
    f = [""] * 70
    f[0], f[1], f[2], f[3], f[4] = "1", "2026/10/26 09:33:21", "007200001234", "THREAT", subtype
    f[5], f[6], f[7], f[8], f[9], f[10] = "2049", generated, src, dst, "0.0.0.0", natdst
    f[11], f[12], f[14], f[15] = "allow-web", "acme\\alice", "web-browsing", "vsys1"
    f[16], f[17], f[18], f[19], f[20] = "untrust", "trust", "ethernet1/1", "ethernet1/2", "fwd"
    f[22], f[23], f[24], f[25], f[26], f[27] = "8812", "1", "51515", dport, "0", "443"
    f[28], f[29], f[30], f[31], f[32] = "0x80000000", "tcp", action, url, threat
    f[33], f[34], f[35], f[36], f[37] = category, severity, direction, seqno, flags
    f[38], f[39], f[46] = "United States", "10.0.0.0-10.255.255.255", "curl/8.0 (secret-ua)"
    f[51] = "Your invoice password"
    return header + _csv(f, always=(31,))


def pan_traffic(*, subtype="deny", action="deny", src="185.220.101.23", dst="52.0.0.1",
                dport="3389", natdst="0.0.0.0", header="<14>Oct 26 09:33:21 PA-VM "):
    """A PAN-OS TRAFFIC log, by the Traffic Log Fields Format line."""
    f = [""] * 60
    f[0], f[1], f[2], f[3], f[4] = "1", "2026/10/26 09:33:21", "007200001234", "TRAFFIC", subtype
    f[5], f[6], f[7], f[8], f[9], f[10] = "2049", "2026/10/26 07:33:20", src, dst, "0.0.0.0", natdst
    f[11], f[14], f[15], f[16], f[17] = "deny-all", "incomplete", "vsys1", "untrust", "trust"
    f[22], f[23], f[24], f[25], f[29], f[30] = "8813", "1", "51516", dport, "tcp", action
    f[31], f[32], f[33], f[34], f[35], f[36] = "74", "74", "0", "1", "2026/10/26 09:33:20", "0"
    f[37], f[39], f[40] = "any", "7213", "0x0"
    return header + _csv(f)


def squid(url="http://evil.example/beacon?token=s3cr3t", client="10.0.1.10",
          code="TCP_MISS/200", method="GET", user="alice"):
    """Squid's native access.log line (logformat squid), shaped as the Squid wiki's own
    example: time.ms elapsed client code/status bytes method URL user hierarchy type."""
    return (f"{T0}.586    921 {client} {code} 507 {method} {url} {user} "
            f"HIER_DIRECT/203.0.113.10 text/html")


# ── FortiGate ────────────────────────────────────────────────────────────────
def test_a_fortigate_ips_log_reads_the_documented_fields():
    ev = N.parse_fortigate(fgt())
    assert (ev.device, ev.ts, ev.log_type, ev.subtype, ev.eventtype) == (
        "FG100FTK19000001", T0, "utm", "ips", "signature")
    assert (ev.src, ev.dst, ev.nat_dst, ev.dport) == ("172.16.200.55", "10.1.100.11", None, 44362)
    assert (ev.sig_id, ev.sig_name, ev.severity, ev.action) == (
        "29844", "Eicar.Virus.Test.File", "high", "dropped")
    # nothing free-text survives the parse
    assert not any("eicar.com" in str(v) or "bob" == v for v in vars(ev).values())


@pytest.mark.parametrize("prefix", ["", "<189>", "Oct 26 09:33:20 fgt-edge-1 ",
                                    "<189>1 2026-10-26T09:33:20Z fgt-edge-1 - - - "])
def test_a_syslog_header_in_front_of_the_fortigate_body_is_not_read(prefix):
    line = fgt().replace("<189>", "", 1)
    assert N.parse_fortigate(prefix + line).src == "172.16.200.55"


@pytest.mark.parametrize("eventtime", [str(T0), str(T0 * 1000), str(T0 * 10 ** 6),
                                       str(T0 * 10 ** 9)])
def test_fortios_eventtime_is_read_whatever_its_unit(eventtime):
    assert N.parse_fortigate(fgt(eventtime=eventtime)).ts == T0


def test_without_eventtime_a_local_time_needs_its_zone():
    zoned = fgt(eventtime=None, date="2026-10-26", time="13:03:20", tz='"+0530"')
    assert N.parse_fortigate(zoned).ts == T0
    assert N.parse_fortigate(fgt(eventtime=None, tz=None)).ts is None


@pytest.mark.parametrize("smuggled", [
    # a requested URL whose quote was not escaped, rewriting a verdict field after it
    '"/x" attackid=99999 severity="critical"',
    '"/x" srcip=10.9.9.9 x=""',
    '"/x" type="traffic"',
])
def test_a_field_named_twice_is_unread_never_believed(smuggled):
    with pytest.raises(N.Unread, match="twice"):
        N.parse_fortigate(fgt(url=smuggled))


def test_a_utm_log_never_takes_a_translated_address_it_could_have_been_handed():
    """utm logs carry free text and need not carry tranip, so a smuggled one would have no
    twin to collide with: it is not read at all outside traffic logs."""
    line = fgt(url='"/x" tranip=10.0.0.99 y="z"')
    assert N.parse_fortigate(line).nat_dst is None
    assert N.parse_fortigate(fgt_traffic(tranip="10.0.1.10")).nat_dst == "10.0.1.10"


@pytest.mark.parametrize("line, why", [
    ("hello world", "not a FortiGate log"),
    ("<189>date=2026-10-26 time=1 devid=\"FGT\" srcip=1.2.3.4", "no type or subtype"),
    (fgt(srcip="999.1.1.1"), "does not hold an address"),
    (fgt(dstip=None), "missing"),
    (fgt(devid='"FG 100"'), "device id"),
    (fgt(attackid="12ab"), "signature id"),
    (fgt(dstport="70000"), "port"),
    (fgt(attack='"unterminated'), "not key=value"),
])
def test_a_fortigate_line_that_is_not_one_is_unread_with_a_reason(line, why):
    with pytest.raises(N.Unread, match=why):
        N.parse_fortigate(line)


def test_an_event_log_is_read_and_skipped_not_unread():
    line = '<189>date=2026-10-26 time=09:33:20 devid="FG100FTK19000001" type="event" subtype="vpn" action="tunnel-up"'
    ev = N.parse_fortigate(line)
    sig, why = N.classify(ev)
    assert sig is None and why == "FortiGate event logs carry no threat verdict"


# ── PAN-OS ───────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("header", ["", "<14>Oct 26 09:33:21 PA-VM ",
                                    "<14>1 2026-10-26T09:33:21+00:00 PA-VM - - - - "])
def test_a_panos_threat_log_reads_the_documented_columns(header):
    ev = N.parse_panos(pan_threat(header=header))
    assert (ev.device, ev.log_type, ev.subtype, ev.action) == (
        "007200001234", "threat", "vulnerability", "reset-both")
    assert (ev.src, ev.dst, ev.nat_dst, ev.dport) == ("203.0.113.7", "52.0.0.1", "10.0.1.10", 443)
    assert (ev.sig_id, ev.sig_name, ev.severity, ev.direction) == (
        "91991", "Apache Log4j Remote Code Execution Vulnerability", "critical",
        "client-to-server")
    assert ev.ts == T0 and ev.naive is True
    # the URL (31), the user (12), the user agent (46) and the subject (51) are never read
    assert not any(s in str(vars(ev)) for s in ("index.html", "alice", "secret-ua", "invoice"))


def test_a_url_holding_a_comma_is_one_quoted_column():
    ev = N.parse_panos(pan_threat(subtype="url", url="evil.example/a,b,critical",
                                  threat="(9999)", category="command-and-control",
                                  severity="informational"))
    assert ev.category == "command-and-control" and ev.severity == "informational"


@pytest.mark.parametrize("bad, why", [
    # lines PAN-OS did not write: a quote inside the Misc field that was not doubled, and
    # a Misc field that is not quoted (the guide: it ALWAYS is) with commas in it
    (lambda: pan_threat().replace("www.example.com/index.html",
                                  'x",critical,x'), "well-formed"),
    (lambda: pan_threat().replace('"www.example.com/index.html"', "x,critical,x"),
     "URL/Filename field is not quoted"),
    (lambda: pan_threat().replace('"www.example.com/index.html"', "plain"),
     "URL/Filename field is not quoted"),
    (lambda: pan_threat(seqno="abc"), "columns are not where"),
    (lambda: pan_threat(flags="nope"), "columns are not where"),
    (lambda: pan_threat(action="explode"), "action PAN-OS does not write"),
    (lambda: pan_threat(severity="apocalyptic"), "severity or direction"),
    (lambda: pan_threat(src="10.0.0.300"), "does not hold an address"),
    (lambda: ",".join(pan_threat().split(",")[:20]), "too few fields"),
    (lambda: "1,2026/10/26 09:33:21,007200001234,SYSTEM,general,0", "not a PAN-OS"),
])
def test_a_panos_line_that_is_not_one_is_unread_with_a_reason(bad, why):
    with pytest.raises(N.Unread, match=why):
        N.parse_panos(bad())


def test_a_panos_traffic_log_reads_its_own_columns():
    ev = N.parse_panos(pan_traffic())
    assert (ev.log_type, ev.subtype, ev.action, ev.src, ev.dst, ev.nat_dst, ev.dport) == (
        "traffic", "deny", "deny", "185.220.101.23", "52.0.0.1", None, 3389)


# ── Squid ────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("method, url, host", [
    ("GET", "http://evil.example/beacon?token=s3cr3t", "evil.example"),
    ("GET", "http://user:pw@Evil.Example:8080/p", "evil.example"),
    ("CONNECT", "evil.example:443", "evil.example"),
    ("CONNECT", "[2001:db8::7]:443", "2001:db8::7"),
    ("GET", "http://203.0.113.66/x", "203.0.113.66"),
])
def test_squid_reads_the_destination_host_and_nothing_after_it(method, url, host):
    ev = N.parse_squid(squid(url=url, method=method))
    assert ev.host == host and ev.src == "10.0.1.10" and ev.ts == T0
    assert "s3cr3t" not in str(vars(ev)) and "alice" not in str(vars(ev))


@pytest.mark.parametrize("line, why", [
    (squid().rsplit(" ", 1)[0], "ten native fields"),
    (squid(url="http://evil.example/a b"), "ten native fields"),
    (squid(code="MISS"), "result code or method"),
    (squid(url="/relative"), "no scheme"),
    (squid(url="http://bad_host!/"), "not a host name"),
])
def test_a_squid_line_that_is_not_one_is_unread(line, why):
    with pytest.raises(N.Unread, match=why):
        N.parse_squid(line)


# ── what is security-relevant, and what is not ───────────────────────────────
def _sig(line, parse=N.parse_fortigate, ioc=None):
    return N.classify(parse(line), ioc)


def test_an_ips_signature_is_an_exploit_against_the_destination():
    sig, _ = _sig(fgt())
    assert (sig.cls, sig.kind, sig.key, sig.band, sig.blocked) == (
        "exploit", "ips-signature", "29844", "High", True)
    assert sig.sides[0] in ("nat_dst", "dst")


def test_an_ips_hit_the_firewall_let_through_is_marked_not_blocked():
    assert _sig(fgt(action='"detected"'))[0].blocked is False


def test_a_botnet_hit_is_command_and_control_from_the_source():
    sig, _ = _sig(fgt(eventtype='"botnet"', severity='"medium"'))
    assert (sig.cls, sig.sides, sig.band) == ("c2", ("src",), "High")


@pytest.mark.parametrize("line, why", [
    (fgt(severity='"info"'), "informational IPS signature"),
    (fgt_traffic(action='"accept"'), "allowed traffic"),
    (fgt_traffic(action='"close"'), "allowed traffic"),
    (fgt_traffic(srcip="10.2.3.4"), "non-internet source"),
    (fgt_traffic(srcip="100.64.1.1"), "non-internet source"),
    (fgt_traffic(dstport="8080"), "not sensitive"),
    (fgt(subtype='"webfilter"', eventtype='"ftgd_blk"', catdesc='"Games"', cat="8"),
     "policy, not a threat"),
    (fgt(subtype='"webfilter"', eventtype='"urlfilter"', catdesc='"Phishing"', cat="61"),
     "not a FortiGuard category rating"),
    (fgt(subtype='"virus"', eventtype='"oversize"'), "not an infection"),
    (fgt(subtype='"app-ctrl"'), "utm/app-ctrl is not"),
    (fgt(subtype='"<script>"'), "(another subtype)"),
])
def test_what_is_not_a_threat_verdict_is_skipped_with_a_stated_reason(line, why):
    sig, reason = _sig(line)
    assert sig is None and why in reason


def test_a_denied_internet_probe_of_a_sensitive_port_is_reconnaissance():
    sig, _ = _sig(fgt_traffic())
    assert (sig.cls, sig.kind, sig.band, sig.severity) == ("recon", "denied-sensitive-port",
                                                           "Low", 2.0)


def test_a_fortiguard_risk_category_is_a_detection_on_the_requesting_host():
    sig, _ = _sig(fgt(subtype='"webfilter"', eventtype='"ftgd_blk"', action='"blocked"',
                      catdesc='"Malicious Websites"', cat="26", attackid=None, attack=None))
    assert (sig.cls, sig.kind, sig.key, sig.sides, sig.band) == (
        "malware", "webfilter-category", "26", ("src",), "Medium")


def test_an_infection_is_malware():
    sig, _ = _sig(fgt(subtype='"virus"', eventtype='"infected"', virus='"EICAR_TEST_FILE"',
                      virusid="2172", attack=None, attackid=None))
    assert (sig.cls, sig.key, sig.label) == ("malware", "2172", "EICAR_TEST_FILE")


@pytest.mark.parametrize("direction, first", [("client-to-server", "nat_dst"),
                                              ("server-to-client", "src")])
def test_a_panos_exploit_is_against_whichever_end_its_direction_names(direction, first):
    sig, _ = _sig(pan_threat(direction=direction), N.parse_panos)
    assert sig.cls == "exploit" and sig.sides[0] == first


@pytest.mark.parametrize("line, cls, kind", [
    (pan_threat(subtype="spyware", threat="Cobalt Strike Beacon(86245)", severity="high"),
     "c2", "spyware"),
    (pan_threat(subtype="url", threat="(9999)", category="command-and-control",
                severity="informational", action="block-url"), "c2", "url-category"),
    (pan_threat(subtype="url", threat="(9999)", category="phishing",
                severity="informational", action="alert"), "malware", "url-category"),
    (pan_threat(subtype="wildfire", threat="Windows Executable (EXE)(52020)",
                category="malware", severity="informational"), "malware", "wildfire"),
    (pan_threat(subtype="virus", threat="Virus/Win32.WGeneric.abc(312054564)",
                severity="medium", direction="server-to-client"), "malware", "virus"),
    (pan_threat(subtype="scan", threat="TCP Port Scan(8001)", severity="low"),
     "recon", "scan"),
    (pan_threat(subtype="flood", threat="TCP Flood(8501)", severity="high"), "dos", "flood"),
])
def test_the_panos_threats_read(line, cls, kind):
    sig, _ = _sig(line, N.parse_panos)
    assert (sig.cls, sig.kind) == (cls, kind)


@pytest.mark.parametrize("line, why", [
    (pan_threat(severity="informational"), "informational threat"),
    (pan_threat(subtype="url", category="social-networking", severity="informational"),
     "policy, not a threat"),
    (pan_threat(subtype="wildfire", category="benign"), "not malicious"),
    (pan_threat(subtype="file", severity="low"), "threat/file is not"),
    (pan_threat(subtype="data", severity="low"), "threat/data is not"),
    (pan_traffic(subtype="end", action="allow"), "allowed traffic"),
    (pan_traffic(dport="443"), "not sensitive"),
    (pan_traffic(src="192.168.1.5"), "non-internet source"),
])
def test_what_panos_logs_that_is_not_a_verdict_is_skipped(line, why):
    sig, reason = _sig(line, N.parse_panos)
    assert sig is None and why in reason


def test_a_panos_denied_internet_probe_is_reconnaissance():
    sig, _ = _sig(pan_traffic(subtype="drop", action="drop"), N.parse_panos)
    assert sig.kind == "denied-sensitive-port"


def test_squid_flags_a_request_only_to_an_indicator():
    feed = {"evil.example": "evil.example"}
    ioc = feed.get
    sig, _ = _sig(squid(), N.parse_squid, ioc)
    assert (sig.cls, sig.kind, sig.label, sig.sides, sig.blocked) == (
        "c2", "indicator", "evil.example", ("src",), False)
    denied, _ = _sig(squid(code="TCP_DENIED/403"), N.parse_squid, ioc)
    assert denied.blocked is True
    assert _sig(squid(url="http://fine.example/"), N.parse_squid, ioc)[1].startswith(
        "no indicator match")
    assert _sig(squid(), N.parse_squid, None)[1].startswith("no indicator feed")


# ── a batch ──────────────────────────────────────────────────────────────────
def test_every_line_lands_in_exactly_one_bucket():
    lines = [fgt(), fgt(), fgt_traffic(action='"accept"'), "garbage", fgt(eventtime=str(T0 - 10 ** 6)),
             fgt(eventtime=None, tz=None), 7, "x" * (N.MAX_LINE_CHARS + 1)]
    red = N.reduce("fortigate", lines, complete=True, **WIN)
    assert red.lines == 8 and red.read == 5
    assert red.unread == {"not a FortiGate log": 1, "not a string": 1,
                          f"longer than {N.MAX_LINE_CHARS} characters": 1}
    assert red.outside_window == 1 and red.undated == 1
    assert red.skipped == {"allowed traffic (a SIEM's job, not a detection)": 1}
    assert len(red.hits) == 1 and red.hits[0].count == 3   # two dated, one undated
    assert red.read == red.outside_window + sum(red.skipped.values()) + sum(
        h.count for h in red.hits)
    assert red.complete is False
    assert "could not be read" in red.why_partial() and "outside the declared window" in \
        red.why_partial()


def test_a_batch_is_complete_only_on_the_forwarders_word_and_a_clean_read():
    assert N.reduce("fortigate", [fgt()], complete=True, **WIN).complete is True
    red = N.reduce("fortigate", [fgt()], complete=False, **WIN)
    assert red.complete is False and "did not declare" in red.why_partial()


def test_panos_times_carry_no_zone_and_get_the_width_of_one():
    """07:33:20Z logged by a firewall at UTC+5:30 reads 13:03:20, taken as UTC: inside the zone-wide slack."""
    shifted = pan_threat(generated="2026/10/26 13:03:20")
    red = N.reduce("panos", [shifted], complete=True, **WIN)
    assert red.outside_window == 0 and len(red.hits) == 1
    far = pan_threat(generated="2026/10/28 13:03:20")
    assert N.reduce("panos", [far], complete=True, **WIN).outside_window == 1


def test_hits_fold_per_signature_workload_and_day():
    lines = [fgt(srcip=f"198.51.100.{i}") for i in range(1, 51)]           # 50 attackers
    lines.append(fgt(eventtime=str((T0 + 86400) * 10 ** 9)))                # next day
    red = N.reduce("fortigate", lines, complete=True, start=T0, end=T0 + 86400)
    assert sorted((h.day, h.count) for h in red.hits) == [(DAY, 50), ("2026-10-27", 1)]
    assert red.hits[0].id == f"fortigate:FG100FTK19000001:ips-signature:29844:10.1.100.11:{DAY}"


def test_the_workload_side_is_the_one_the_index_knows():
    """An IPS signature fired by an internal workload at an outside host lands on the
    workload, not on the outside address, when the scope's index knows only the source."""
    line = fgt(srcip="10.0.1.10", dstip="203.0.113.80")
    red = N.reduce("fortigate", [line], complete=True, known={"10.0.1.10"}.__contains__, **WIN)
    (h,) = red.hits
    assert (h.ip, h.role) == ("10.0.1.10", "source")
    blind = N.reduce("fortigate", [line], complete=True, **WIN).hits[0]
    assert (blind.ip, blind.role) == ("203.0.113.80", "target")


def test_denied_probes_fold_their_ports_onto_one_detection():
    lines = [fgt_traffic(dstport=p) for p in ("22", "3389", "22", "445", "6379", "5432")]
    (h,) = N.reduce("fortigate", lines, complete=True, **WIN).hits
    assert h.count == 6 and sorted(h.ports) == [22, 445, 3389, 5432, 6379]
    assert N.title_of(h) == ("FortiGate denied internet traffic to SSH (22), SMB (445), "
                             "RDP (3389) and 2 more on 52.0.0.1")


def test_the_per_batch_detection_cap_keeps_the_worst_and_says_what_it_held(monkeypatch):
    monkeypatch.setattr(N, "MAX_DETECTIONS", 2)
    lines = [fgt_traffic(dstip=f"52.0.0.{i}") for i in range(10, 20)] + [fgt()]
    red = N.reduce("fortigate", lines, complete=True, **WIN)
    assert len(red.hits) == 2 and red.withheld == 9
    assert red.hits[0].signal.kind == "ips-signature", "an exploit is never pushed out by probes"
    assert red.complete is False and "held back" in red.why_partial()


@pytest.mark.parametrize("kw, why", [
    (dict(fmt="syslog"), "format must be one of"),
    (dict(lines="one line"), "must be a list"),
    (dict(lines=[""] * (N.MAX_LINES + 1)), "split it"),
    (dict(start=0), "epoch seconds"),
    (dict(start=T0, end=T0 - 1), "start <= end"),
    (dict(start=T0, end=T0 + N.MAX_WINDOW_SECONDS + 1), "at most"),
])
def test_a_batch_the_adapter_will_not_take_is_refused_whole(kw, why):
    args = dict(fmt="fortigate", lines=[fgt()], start=WIN["start"], end=WIN["end"])
    args.update(kw)
    with pytest.raises(N.NetlogBatchError, match=why):
        N.reduce(args.pop("fmt"), args.pop("lines"), complete=True, **args)


# ── the detection ────────────────────────────────────────────────────────────
def test_a_detection_carries_identifiers_not_log_content():
    red = N.reduce("fortigate", [fgt(), fgt()], complete=True, **WIN)
    (d,) = N.detections(red)
    assert isinstance(d, cnapp_signals.Detection) and d.source == "fortigate"
    assert d.type == "fortigate:exploit:ips-signature" and d.band == "High"
    assert d.node_key == "net:10.1.100.11" and d.resource_arn is None and d.node_kind is None
    assert d.first_seen == "2026-10-26T07:33:20Z"
    assert d.title == ("FortiGate IPS signature: Eicar.Virus.Test.File (29844) against "
                       "10.1.100.11")
    assert d.evidence["count"] == 2 and d.evidence["blocked"] is True
    flat = repr(vars(d))
    for leaked in ("eicar.com", "bob", "fortinet.com/ids", "file_transfer", "port11"):
        assert leaked not in flat, leaked
    assert not any(cnapp_signals.is_content_key(k) for k in d.evidence)


def test_a_title_built_from_a_vendors_name_is_inert_in_every_connector():
    """Slack mrkdwn (<!channel>, <url|x>), Markdown links, Jira wiki and HTML all need a
    character the label charset does not have."""
    red = N.reduce("fortigate", [fgt(attack='"<!channel> [x](http://e/) {code}|*b*` & @here"')],
                   complete=True, **WIN)
    title = N.detections(red)[0].title
    for ch in "<>[]{}|*`&@!\"'":
        assert ch not in title, ch
    assert "://" not in title, "no scheme a renderer would turn into a link"


def test_the_detection_id_is_a_safe_token_and_stable_across_batches():
    one = N.detections(N.reduce("fortigate", [fgt()], complete=True, **WIN))[0].id
    two = N.detections(N.reduce("fortigate", [fgt(srcip="198.51.100.9")], complete=True,
                                **WIN))[0].id
    assert one == two
    assert all(c.isalnum() or c in ":.-_" for c in one)


@pytest.mark.parametrize("fmt, line, source", [
    ("panos", pan_threat(), "panos"),
    ("squid", squid(), "squid"),
])
def test_each_format_writes_its_own_registered_source(fmt, line, source):
    red = N.reduce(fmt, [line], complete=True, ioc={"evil.example": "evil.example"}.get, **WIN)
    (d,) = N.detections(red)
    assert d.source == source and cnapp_signals.SOURCES[source] == cnapp_signals.SHARED
    assert "s3cr3t" not in repr(vars(d)) and "alice" not in repr(vars(d))


def test_a_squid_detection_names_the_feeds_indicator_not_the_requested_host():
    red = N.reduce("squid", [squid(url="http://c2.evil.example/x?id=42")], complete=True,
                   ioc=lambda h: "evil.example" if h.endswith("evil.example") else None, **WIN)
    (d,) = N.detections(red)
    assert "c2.evil.example" not in d.title and "evil.example" in d.title
    assert "c2.evil.example" not in d.id


# ── mapping through the scope's own index ────────────────────────────────────
INSTANCE = "arn:aws:ec2:us-east-1:123456789012:instance/i-1"
TASK = "arn:aws:ecs:us-east-1:123456789012:task/c/t1"


def _index(**over):
    raw = {"52.0.0.1": [[INSTANCE]], "10.0.1.10": [[INSTANCE]],
           "10.0.9.9": [[INSTANCE], ["arn:aws:ec2:us-east-1:123456789012:instance/i-2"]],
           "10.0.5.5": [["arn:aws:ec2:us-east-1:123456789012:instance/i-9"]],
           "::ffff:10.0.7.7": [[TASK]]}
    raw.update(over)
    addrs = N.AddressIndex.normalise(raw)
    return N.AddressIndex.from_block({"addresses": [[k, v] for k, v in addrs.items()],
                                      "addresses_total": len(addrs),
                                      "addresses_truncated": False})


GRAPH = {INSTANCE, TASK, "arn:aws:ec2:us-east-1:123456789012:instance/i-2"}


@pytest.mark.parametrize("ip, node, why", [
    ("52.0.0.1", INSTANCE, "resolved"),
    ("10.0.1.10", INSTANCE, "resolved"),
    ("10.0.7.7", TASK, "resolved"),                       # stored as IPv4-mapped IPv6
    ("10.0.9.9", None, "more than one workload"),          # two VPCs reuse the address
    ("10.0.5.5", None, "graph does not draw"),
    ("203.0.113.80", None, "not an address of this scope"),
    (None, None, "not an address of this scope"),
])
def test_an_address_maps_to_exactly_one_node_or_says_why_not(ip, node, why):
    got, status = _index().resolve(ip, GRAPH.__contains__)
    assert got == node and why in status


def test_a_truncated_index_says_an_absent_address_was_not_indexed():
    idx = N.AddressIndex.from_block({"addresses": [], "addresses_truncated": True})
    assert "truncated" in idx.resolve("10.1.1.1", GRAPH.__contains__)[1]


def test_resolution_points_a_detection_only_at_the_scopes_own_node():
    dets = N.detections(N.reduce("fortigate", [fgt(dstip="52.0.0.1"), fgt(dstip="10.0.9.9")],
                                 complete=True, **WIN))
    why = N.resolve_detections(dets, _index(), GRAPH.__contains__)
    by_ip = {N.address_of(d): d.resource_arn for d in dets}
    assert by_ip == {"52.0.0.1": INSTANCE, "10.0.9.9": None}
    assert why == {"an address more than one workload holds": 1}
    assert N.resolve_detections(dets, None, GRAPH.__contains__) == {
        "the scope's last scan carries no address index (rescan to map)": 2}
    assert all(d.resource_arn is None for d in dets)


def test_a_malformed_index_block_is_no_index():
    assert N.AddressIndex.from_block(None) is None
    assert N.AddressIndex.from_block({"addresses": "x"}) is None
    idx = N.AddressIndex.from_block({"addresses": [["not-an-ip", [["n"]]], ["10.0.0.1", "x"],
                                                   ["10.0.0.2", [["n2"]]]]})
    assert dict(idx.addresses) == {"10.0.0.2": (("n2",),)}


# ── the adversarial review's findings, each pinned ───────────────────────────
@pytest.mark.parametrize("fmt, poison", [
    # a fragment whose quote never closes (was an IndexError, a 500 at the hub)
    ("panos", '"1,2026/10/26 09:33:21,007200001234,THREAT,"'),
    ("panos", "1,2026/10/26 09:33:21,007200001234,THREAT"),
    # a superscript two passes str.isdigit and fails int() (was a 400 for the batch)
    ("fortigate", fgt(dstport="\u00b2")),
    ("panos", pan_threat(dport="\u2075")),
    ("fortigate", fgt(attackid="\u00b2")),
])
def test_one_poisoned_line_costs_that_line_never_the_batch(fmt, poison):
    good = fgt() if fmt == "fortigate" else pan_threat()
    red = N.reduce(fmt, [good, poison, good], complete=True, **WIN)
    assert red.lines == 3 and sum(red.unread.values()) == 1 and len(red.hits) == 1
    assert red.hits[0].count == 2 and red.complete is False


@pytest.mark.parametrize("eventtime, extra", [
    (None, dict(date="0001-01-01", time="00:00:00", tz='"+0100"')),   # year 1 minus an hour
    ("9" * 5000, {}),                                                 # past int()'s digit limit
])
def test_a_time_no_calendar_holds_is_no_time_not_a_crash(eventtime, extra):
    ev = N.parse_fortigate(fgt(eventtime=eventtime, **extra))
    assert ev.ts is None or ev.ts == T0


def test_every_parser_is_linear_on_hostile_lines():
    """``>`` matched both halves of the old PAN-OS start pattern: 0.12 s per 8 KB line."""
    import time
    hostile = {"panos": [">" * N.MAX_LINE_CHARS, " " * 8000 + "1,"],
               "fortigate": ['type="' + "\\\"" * 4000, "type=" + "a=" * 4000],
               "squid": ["1793000000.586 " * 540, "1793000000.586 1 " + "1" * 8000]}
    t0 = time.perf_counter()
    for fmt, lines in hostile.items():
        red = N.reduce(fmt, lines * 100, complete=True, **WIN)
        assert sum(red.unread.values()) == red.lines
    assert time.perf_counter() - t0 < 5.0


def test_the_worst_line_of_a_hit_sets_its_band_whatever_came_first():
    low = fgt(severity='"low"', action='"dropped"')
    crit = fgt(severity='"critical"', action='"detected"')
    (h,) = N.reduce("fortigate", [low, crit], complete=True, **WIN).hits
    assert (h.signal.severity, h.signal.band, h.passed) == (9.0, "Critical", True)
    assert N.title_of(h).endswith(N.NOT_BLOCKED)


def test_a_spoofed_internet_source_is_never_taken_for_the_workload():
    """A SYN flood at an unused address, with a crown workload's public address as its
    source, must not land on that workload; nor may an IPS hit."""
    known = {"52.0.0.1"}.__contains__
    flood = fgt(subtype='"anomaly"', eventtype='"anomaly"', attack='"tcp_syn_flood"',
                attackid="100663396", srcip="52.0.0.1", dstip="10.20.30.40")
    ips = fgt(srcip="52.0.0.1", dstip="10.20.30.40")
    for line in (flood, ips):
        (h,) = N.reduce("fortigate", [line], complete=True, known=known, **WIN).hits
        assert h.ip == "10.20.30.40" and h.role == "target"
    # a private source still is (an internal workload attacking out)
    (h,) = N.reduce("fortigate", [fgt(srcip="10.0.1.10", dstip="52.9.9.9")], complete=True,
                    known={"10.0.1.10"}.__contains__, **WIN).hits
    assert h.ip == "10.0.1.10" and h.role == "source"


def test_a_url_carrying_a_fake_tail_of_verdict_columns_stays_inside_its_quotes():
    """PAN-OS always quotes the Misc field and doubles a quote in it, so a requested URL
    cannot shift a column: the real verdict is read, not the URL's."""
    fake = "x,Benign(1),any,informational,server-to-client,1,0x0"
    ev = N.parse_panos(pan_threat(url=fake))
    assert (ev.sig_id, ev.severity, ev.direction) == ("91991", "critical", "client-to-server")
    quoted = 'x",Benign(1),any,informational,client-to-server,1,0x0,"y'
    ev = N.parse_panos(pan_threat(url=quoted))
    assert (ev.sig_id, ev.severity) == ("91991", "critical")


def test_a_virus_log_never_takes_an_ips_signature_its_url_smuggled_in():
    line = fgt(subtype='"virus"', eventtype='"infected"', virus='"EICAR_TEST_FILE"',
               virusid="2172", attack=None, attackid=None,
               url='"/x" attackid=1 attack="Benign Adware" z=""')
    ev = N.parse_fortigate(line)
    assert (ev.sig_id, ev.sig_name) == ("2172", "EICAR_TEST_FILE")


def test_an_origin_servers_403_is_not_the_proxy_blocking():
    ioc = {"evil.example": "evil.example"}.get
    sig, _ = N.classify(N.parse_squid(squid(code="TCP_MISS/403")), ioc)
    assert sig.blocked is False
    sig, _ = N.classify(N.parse_squid(squid(code="TCP_DENIED/403")), ioc)
    assert sig.blocked is True


@pytest.mark.parametrize("url", ["http://evil.example#@benign.example/",
                                 r"http://evil.example\@benign.example/",
                                 "http://evil.example?@benign.example/"])
def test_the_host_is_cut_where_the_authority_ends_before_any_at_sign(url):
    assert N.parse_squid(squid(url=url)).host == "evil.example"


@pytest.mark.parametrize("kw, why", [
    (dict(start=T0, end=T0 + 3600, now=T0), "in the future"),
    (dict(start=T0 - N.MAX_BACKFILL_SECONDS - 1, end=T0 - N.MAX_BACKFILL_SECONDS + 60,
          now=T0), "days ago"),
    (dict(start=10 ** 12, end=10 ** 12), "epoch seconds"),
    (dict(start=2 ** 63, end=2 ** 63), "epoch seconds"),
])
def test_a_window_the_hubs_clock_cannot_hold_is_refused(kw, why):
    with pytest.raises(N.NetlogBatchError, match=why):
        N.check_batch("fortigate", [], **kw)


def test_a_dotted_name_with_a_tunnel_sized_label_never_reaches_a_title():
    label = N.safe_label("Suspicious DNS generic:aGVsbG8gd29ybGQgdGhpcyBpcyBkYXRh.evil.example")
    assert "aGVsbG8" not in label and "(a long name)" in label
    assert N.safe_label("Apache.Log4j.Error.Log.Remote.Code.Execution") == \
        "Apache.Log4j.Error.Log.Remote.Code.Execution"
