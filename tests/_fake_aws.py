"""A deterministic, credential-free stand-in for ``boto3.Session``, built from botocore's
own service models — the substrate of the golden AWS parity harness (F1 in
docs/MULTICLOUD_ROADMAP.md).

WHY NOT MagicMock. The unit tests mock one client at a time, which is right for a unit.
A whole-estate scan touches ~210 client sites across ~100 services; a MagicMock answers
every one of them with another MagicMock, whose ``repr`` carries an object id, so two
runs of the same scan differ and a byte-pinned golden is impossible. Worse, a mock
answers operations AWS does not have, so a typo'd API name reads as "empty account"
instead of failing.

WHAT THIS DOES INSTEAD. Every client is backed by the real botocore service model:
  * an operation the model does not define raises AttributeError, as boto3 does;
  * an operation the estate does not script returns the model's EMPTY output — every
    top-level list member ``[]`` and every map ``{}`` — which is what an account with no
    such resource answers;
  * paginators exist exactly where botocore defines them and yield one page;
  * ``client.exceptions`` are botocore's generated exception classes, so the scanner's
    ``except iam.exceptions.NoSuchEntityException`` paths behave as in production.

An estate scripts responses as ``{(service, OperationName): response}``. A response that
is a ``ClientErrorSpec`` raises ``botocore.exceptions.ClientError`` with that code, which
is how a denied read is modelled. A callable response is called with the request kwargs.

TWO MODES FOR THE PLUGIN CONFORMANCE SUITE (tests/_plugin_conformance.py), both off by
default so the golden outputs cannot move:
  * ``deny`` — a predicate ``(service, OperationName) -> bool``; a call it accepts raises
    AccessDenied before any scripted response is consulted;
  * ``paged`` — every paginatable response whose result list is non-empty is split across
    two pages, the second reached only through the continuation token. A caller that
    reads one page and stops loses the second half, which is the point.
"""
from __future__ import annotations

import copy
from typing import Any, Callable, Dict, Optional, Tuple

import botocore.session
from botocore import xform_name
from botocore.errorfactory import ClientExceptionsFactory
from botocore.exceptions import ClientError

_BOTOCORE = botocore.session.get_session()
_MODELS: Dict[str, Any] = {}
_EXC: Dict[str, Any] = {}
_EXC_FACTORY = ClientExceptionsFactory()


def _model(service: str):
    if service not in _MODELS:
        _MODELS[service] = _BOTOCORE.get_service_model(service)
    return _MODELS[service]


def _empty_output(op_model) -> dict:
    """The response an account with none of this resource returns: list members [],
    map members {}, everything else absent. Plus ResponseMetadata, as boto3 adds."""
    out: dict = {}
    shape = op_model.output_shape
    if shape is not None:
        for name, member in shape.members.items():
            if member.type_name == "list":
                out[name] = []
            elif member.type_name == "map":
                out[name] = {}
    out["ResponseMetadata"] = {"HTTPStatusCode": 200, "RequestId": "golden"}
    return out


class ClientErrorSpec:
    """A scripted failure: the call raises botocore ClientError with this code."""

    def __init__(self, code: str, message: str = "scripted by the golden estate"):
        self.code = code
        self.message = message


#: The continuation token ``paged`` mode hands out. Opaque to the caller, as AWS's are.
PAGE_TWO = "golden-page-2"


def _one(v):
    return v[0] if isinstance(v, list) and len(v) == 1 else v


def _page_config(client: "FakeClient", op_name: str) -> Optional[dict]:
    """(input token, output token, result keys, more-results key) for a paginatable op,
    or None when its tokens are not single plain fields this fake can split on."""
    if client._pages is None:
        return None
    try:
        cfg = client._pages.get_paginator(op_name)
    except ValueError:
        return None
    in_tok, out_tok = _one(cfg.get("input_token")), _one(cfg.get("output_token"))
    keys = cfg.get("result_key")
    keys = keys if isinstance(keys, list) else [keys]
    if not (isinstance(in_tok, str) and isinstance(out_tok, str) and out_tok.isidentifier()
            and all(isinstance(k, str) and k.isidentifier() for k in keys)):
        return None
    more = cfg.get("more_results")
    return {"in": in_tok, "out": out_tok, "keys": keys,
            "more": more if isinstance(more, str) and more.isidentifier() else None}


class _Paginator:
    def __init__(self, client: "FakeClient", op_name: str):
        self._client = client
        self._op_name = op_name

    def paginate(self, **kwargs):
        pages = [self._client._respond(self._op_name, kwargs)]
        cfg = _page_config(self._client, self._op_name) if self._client._session.paged \
            else None
        while cfg and pages[-1].get(cfg["out"]):
            pages.append(self._client._respond(
                self._op_name, {**kwargs, cfg["in"]: pages[-1][cfg["out"]]}))
        return pages


class _Meta:
    def __init__(self, service: str, region: str, model, endpoint_url: Optional[str] = None):
        self.region_name = region
        self.service_model = model
        # The region's real partition, from botocore's own endpoint data, as boto3 reports
        # it (P0.9: a GovCloud estate's clients say aws-us-gov, never aws).
        self.partition = _partition_for(region)
        self.endpoint_url = endpoint_url
        self.config = None


def _partition_for(region: str) -> str:
    try:
        return _BOTOCORE.get_partition_for_region(region) or "aws"
    except Exception:                                   # noqa: BLE001
        return "aws"


class FakeClient:
    def __init__(self, session: "FakeSession", service: str, region: str,
                 endpoint_url: Optional[str] = None):
        self._session = session
        self._service = service
        self._region = region
        model = _model(service)
        self._ops = {xform_name(n): n for n in model.operation_names}
        try:
            self._pages = _BOTOCORE.get_paginator_model(service)
        except Exception:
            self._pages = None
        if service not in _EXC:
            _EXC[service] = _EXC_FACTORY.create_client_exceptions(model)
        self.exceptions = _EXC[service]
        self.meta = _Meta(service, region, model, endpoint_url)

    def _respond(self, op_name: str, kwargs: dict):
        self._session.calls.append((self._service, self._region, op_name))
        if self._session.deny is not None and self._session.deny(self._service, op_name):
            raise ClientError({"Error": {"Code": "AccessDenied",
                                         "Message": "denied by the conformance suite"}},
                              op_name)
        scripted = self._session.estate.get((self._service, op_name))
        if scripted is None:
            return _empty_output(self.meta.service_model.operation_model(op_name))
        if callable(scripted) and not isinstance(scripted, ClientErrorSpec):
            scripted = scripted(region=self._region, **kwargs)
        if isinstance(scripted, ClientErrorSpec):
            raise ClientError({"Error": {"Code": scripted.code, "Message": scripted.message}},
                              op_name)
        out = copy.deepcopy(scripted)
        return self._split(op_name, kwargs, out) if self._session.paged else out

    def _split(self, op_name: str, kwargs: dict, out: dict) -> dict:
        """``paged`` mode: the first half of every result list now, the rest behind a
        continuation token. An empty or unsplittable response is returned whole."""
        cfg = _page_config(self, op_name)
        if cfg is None or not any(isinstance(out.get(k), list) and out[k]
                                  for k in cfg["keys"]):
            return out
        second = kwargs.get(cfg["in"]) == PAGE_TWO
        for k in cfg["keys"]:
            items = out.get(k)
            if isinstance(items, list):
                half = len(items) // 2
                out[k] = items[half:] if second else items[:half]
        if second:
            out.pop(cfg["out"], None)
            if cfg["more"]:
                out[cfg["more"]] = False
        else:
            out[cfg["out"]] = PAGE_TWO
            if cfg["more"]:
                out[cfg["more"]] = True
            self._session.split.append((self._service, op_name))
        return out

    def can_paginate(self, method: str) -> bool:
        op = self._ops.get(method)
        if not op or self._pages is None:
            return False
        try:
            self._pages.get_paginator(op)
            return True
        except ValueError:
            return False

    def get_paginator(self, method: str) -> _Paginator:
        if not self.can_paginate(method):
            raise ValueError(f"{self._service}.{method} cannot be paginated")
        return _Paginator(self, self._ops[method])

    def get_waiter(self, name):
        raise AssertionError("a read-only scan never waits on a resource state change")

    def __getattr__(self, method: str) -> Callable[..., dict]:
        op = self.__dict__.get("_ops", {}).get(method)
        if op is None:
            raise AttributeError(f"'{self._service}' client has no operation '{method}'")
        return lambda **kwargs: self._respond(op, kwargs)


class FakeSession:
    """``boto3.Session``-shaped: ``.client(service, region_name=..., config=...)``."""

    def __init__(self, estate: Optional[Dict[Tuple[str, str], Any]] = None,
                 region: str = "us-east-1", *,
                 deny: Optional[Callable[[str, str], bool]] = None, paged: bool = False):
        self.estate = dict(estate or {})
        self.region_name = region
        self.deny = deny
        self.paged = paged
        self.calls: list = []
        self.split: list = []          # (service, op) of every response paged mode split
        #: (service, region, endpoint_url) of every client built: a sovereign test asserts
        #: no client was built for another partition's region or host (P0.9).
        self.clients: list = []

    @property
    def partition(self) -> str:
        return _partition_for(self.region_name)

    def client(self, service: str, region_name: Optional[str] = None,
               endpoint_url: Optional[str] = None, **_kw) -> FakeClient:
        region = region_name or self.region_name
        self.clients.append((service, region, endpoint_url))
        return FakeClient(self, service, region, endpoint_url)

    def get_available_regions(self, service: str, *a, **k):
        return [self.region_name]
