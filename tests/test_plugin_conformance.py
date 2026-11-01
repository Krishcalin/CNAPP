"""F15 of docs/MULTICLOUD_ROADMAP.md — the provider plugin conformance suite
(tests/_plugin_conformance.py), run against the AWS plugin and a stub provider.

The Phase 0 gate asks for two things here: a stub provider passes the suite, and the
suite is seen to fail. So the stub has three deliberately broken twins, each of which
must fail exactly one property, and the AWS plugin runs it over both golden estates.
"""
import contextlib
import io
import os
import sys
import types

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))

import gen_call_surface as G                                             # noqa: E402
from _fake_aws import FakeSession                                        # noqa: E402
from _golden_estate import ACCT, ESTATES                                 # noqa: E402
from _plugin_conformance import Outcome, violations                      # noqa: E402
from engine.cnapp_provider import ProviderRegistry, ScanRequest          # noqa: E402
from providers.aws_plugin import PROVIDER as AWS                         # noqa: E402
from test_aws_golden_parity import frozen_clock                          # noqa: E402

#: The one read the AWS plugin needs before anything else: who it is.
_IDENTITY = ("sts", "GetCallerIdentity")


# ── the AWS harness: the real plugin over the golden estates ─────────────────
class AwsGoldenHarness:
    def __init__(self, estate: str):
        self.name = f"aws/{estate}"
        self._estate = estate
        self._cache = {}

    def scan(self, *, deny=False, paged=False) -> Outcome:
        if (deny, paged) not in self._cache:
            sess = FakeSession(ESTATES[self._estate], paged=paged,
                               deny=(lambda svc, op: (svc, op) != _IDENTITY) if deny else None)
            with frozen_clock(), contextlib.redirect_stdout(io.StringIO()):
                sc = AWS.scan(sess, ScanRequest(scope_uid=ACCT))
            self._cache[(deny, paged)] = Outcome(
                rows=frozenset((r.check_id, r.resource, r.status) for r in sc.results),
                calls=tuple(f"{svc}:{op}" for svc, _region, op in sess.calls),
                coverage_complete=sc._coverage.complete, pages_split=len(sess.split))
        return self._cache[(deny, paged)]

    def is_read(self, call: str) -> bool:
        return call.split(":", 1)[1].startswith(G.READ_VERBS)


_AWS = {e: AwsGoldenHarness(e) for e in sorted(ESTATES)}


@pytest.mark.parametrize("estate", sorted(ESTATES))
def test_the_aws_plugin_only_reads(estate):
    assert violations(_AWS[estate]).get("read_only", []) == []


@pytest.mark.parametrize("estate", sorted(ESTATES))
def test_a_fully_denied_aws_scan_reports_nothing_as_pass(estate):
    assert violations(_AWS[estate]).get("denied_is_never_pass", []) == []


def test_the_aws_plugin_reads_every_page():
    """On the exposed estate, which scripts the listings. The empty estate scripts no
    list, so paged mode has nothing to split there and the property is untestable."""
    h = _AWS["exposed"]
    assert violations(h).get("every_page_is_read", []) == []
    assert h.scan(paged=True).pages_split >= 9, "paged mode stopped splitting the estate"
    assert _AWS["empty"].scan(paged=True).pages_split == 0


def test_the_aws_harness_exercises_what_it_claims():
    denied = _AWS["exposed"].scan(deny=True)
    assert len({c.split(":")[0] for c in denied.calls}) >= 40, "the denied scan barely ran"
    assert any(st == "PASS" for _c, _r, st in _AWS["exposed"].scan().rows)


# ── a stub provider, and three ways to get it wrong ──────────────────────────
#: name -> public?  Sorted, the one public bucket lands on page two.
_BUCKETS = {"a-logs": False, "b-site": False, "c-exports": True, "d-backups": False}
_STUB_SCOPE = "gcp.project.123456"


class StubCloud:
    """A toy cloud API with an identity call, a two-page listing and a write."""

    def __init__(self, *, deny=False, paged=False):
        self.deny, self.paged = deny, paged
        self.calls, self.split = [], 0

    def call(self, op, **kw):
        self.calls.append(op)
        if self.deny and op != "GetIdentity":
            raise PermissionError(op)
        if op == "GetIdentity":
            return {"project": "123456"}
        if op == "ListBuckets":
            names = sorted(_BUCKETS)
            if not self.paged:
                return {"items": names}
            if kw.get("page") == 2:
                return {"items": names[len(names) // 2:]}
            self.split += 1
            return {"items": names[:len(names) // 2], "next": 2}
        if op == "GetBucketIamPolicy":
            return {"public": _BUCKETS[kw["name"]]}
        if op == "DeleteBucket":
            return {}
        raise AssertionError(f"the stub cloud has no {op}")


class StubProvider:
    """Finds public buckets: a FAIL per public bucket, and a summary PASS when none is.
    Each flag reproduces one real way a plugin goes wrong."""
    name = "gcp"

    def __init__(self, *, writes=False, swallows_denials=False, first_page_only=False):
        self.writes = writes
        self.swallows_denials = swallows_denials
        self.first_page_only = first_page_only

    def scan(self, cloud, request):
        cloud.call("GetIdentity")
        rows, complete = [], True
        try:
            page = cloud.call("ListBuckets")
            names = list(page["items"])
            while "next" in page and not self.first_page_only:
                page = cloud.call("ListBuckets", page=page["next"])
                names += page["items"]
        except PermissionError:
            if not self.swallows_denials:
                rows.append(("STUB-01", "buckets", "INFO"))
                return types.SimpleNamespace(results=rows, coverage_complete=False)
            names = []
        public = [n for n in names if cloud.call("GetBucketIamPolicy", name=n)["public"]]
        rows += [("STUB-01", n, "FAIL") for n in public]
        if not public:
            rows.append(("STUB-01", "all-buckets", "PASS"))
        if self.writes and names:
            cloud.call("DeleteBucket", name=names[0])
        return types.SimpleNamespace(results=rows, coverage_complete=complete)


class StubHarness:
    def __init__(self, provider):
        self.name = "stub"
        self._registry = ProviderRegistry([provider])

    def scan(self, *, deny=False, paged=False) -> Outcome:
        cloud = StubCloud(deny=deny, paged=paged)
        plugin = self._registry.for_scope(_STUB_SCOPE)
        out = plugin.scan(cloud, ScanRequest(scope_uid=_STUB_SCOPE))
        return Outcome(rows=frozenset(out.results), calls=tuple(cloud.calls),
                       coverage_complete=out.coverage_complete, pages_split=cloud.split)

    def is_read(self, call: str) -> bool:
        return call.startswith(("Get", "List"))


def test_a_stub_provider_passes_the_suite():
    assert violations(StubHarness(StubProvider())) == {}


@pytest.mark.parametrize("flaw, fails", [
    ({"writes": True}, "read_only"),
    ({"swallows_denials": True}, "denied_is_never_pass"),
    ({"first_page_only": True}, "every_page_is_read"),
])
def test_each_broken_stub_fails_exactly_its_property(flaw, fails):
    assert set(violations(StubHarness(StubProvider(**flaw)))) == {fails}
