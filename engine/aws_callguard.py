#!/usr/bin/env python3
"""aws_callguard.py: every AWS read the live scanner makes goes through one guard.

WHY THIS EXISTS (quality review 2026-11-20). The scanner has about six hundred
``except Exception`` blocks. Most turn a failed read into "nothing there": a throttled
``GetFindings`` became "no active findings", a denied ``DescribeDBSnapshotAttributes``
became "no public snapshots", and a listing read with one direct call lost every
resource past the first page. Each of those is a PASS, an empty section or a rising
score for a fact nobody observed. Fixing them one handler at a time had been tried: an
earlier review marked 146 of them, and this one found more.

So the guard sits where no handler can forget it, between the scanner and boto3:

* **It records every read that FAILED** (refused, throttled, the service unavailable, no
  answer), with the service, the operation and the error code, and raises the error on
  as before. What the scanner does with the record is its own business
  (``AWSLiveScanner._note_call_failure``): a PASS that follows a failed read becomes NOT
  EVALUATED, and a failure nobody reported becomes a coverage row.
* **It reads every page.** A direct call to an operation that botocore's own paginator
  model says is paged, made without a page limit or a continuation token, is followed to
  its last page and the pages are merged. A caller that passes a limit or a token is
  paging for itself and is left alone.

An answer is not a failure. "No such configuration", "not found", "not subscribed" and
every other 4xx the service returns on purpose is what the check asked for, and is not
recorded.

Pure apart from the calls it forwards: it holds no state of its own beyond the paginator
configuration, and never retries.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Tuple

DENIED, THROTTLED, UNAVAILABLE, TRUNCATED = "denied", "throttled", "unavailable", "truncated"

DENIED_CODES = frozenset({"AccessDenied", "AccessDeniedException", "UnauthorizedOperation",
                          "UnauthorizedAccess", "AuthorizationError", "AuthFailure",
                          "UnauthorizedException", "NotAuthorized", "NotAuthorizedException"})
THROTTLE_CODES = frozenset({"Throttling", "ThrottlingException", "ThrottledException",
                            "TooManyRequestsException", "TooManyRequests",
                            "RequestLimitExceeded", "RequestThrottled",
                            "RequestThrottledException", "SlowDown", "LimitExceededException",
                            "ProvisionedThroughputExceededException", "PriorRequestNotComplete",
                            "EC2ThrottledException", "TransactionInProgressException"})
UNAVAILABLE_CODES = frozenset({"InternalError", "InternalFailure", "InternalServerError",
                               "InternalServerErrorException", "InternalServerException",
                               "InternalServiceError", "InternalServiceException",
                               "ServiceUnavailable", "ServiceUnavailableException",
                               "ServiceFailure", "ServiceException", "RequestTimeout",
                               "RequestTimeoutException", "ServerException",
                               "InternalException"})
#: Exceptions that are no HTTP answer at all, by class name (botocore is not imported here).
_NO_ANSWER = ("EndpointConnectionError", "ConnectTimeoutError", "ReadTimeoutError",
              "ConnectionClosedError", "ConnectionError", "ProxyConnectionError",
              "SSLError", "HTTPClientError", "TimeoutError", "ResponseStreamingError")

#: The most pages one direct call is followed for. Past it the listing is recorded as cut.
MAX_PAGES = 500


def classify(exc: BaseException) -> Tuple[Optional[str], str]:
    """``(kind, code)`` for a failed read, or ``(None, code)`` when the error is an answer.

    Only three things are failures: the caller was refused, the service was too busy, or
    the service did not answer. Everything else the service says in an error (not found,
    not configured, not enabled, a bad parameter) is information a check may rely on."""
    resp = getattr(exc, "response", None)
    code = ""
    status = 0
    if isinstance(resp, dict):
        code = str((resp.get("Error") or {}).get("Code") or "")
        try:
            status = int((resp.get("ResponseMetadata") or {}).get("HTTPStatusCode") or 0)
        except (TypeError, ValueError):
            status = 0
    if code in DENIED_CODES:
        return DENIED, code
    if code in THROTTLE_CODES:
        return THROTTLED, code
    if code in UNAVAILABLE_CODES or status >= 500:
        return UNAVAILABLE, code or f"HTTP {status}"
    if not code:
        names = {c.__name__ for c in type(exc).__mro__}
        hit = next((n for n in _NO_ANSWER if n in names), None)
        if hit:
            return UNAVAILABLE, hit
    return None, code


def _xform(name: str) -> str:
    """``ListVaults`` -> ``list_vaults``, the way botocore names client methods."""
    try:
        from botocore import xform_name
        return xform_name(name)
    except Exception:                                   # noqa: BLE001
        return name


class _Pages:
    """botocore's paginator model for one service: which operations are paged and how.
    Read from botocore's own data files, so it is the same for a real client and a fake."""
    _cache: Dict[str, "_Pages"] = {}

    def __init__(self, service: str):
        self.by_method: Dict[str, Tuple[str, dict]] = {}
        try:
            import botocore.session
            sess = botocore.session.get_session()
            model = sess.get_service_model(service)
            pages = sess.get_paginator_model(service)
        except Exception:                               # noqa: BLE001
            return
        for op in model.operation_names:
            try:
                self.by_method[_xform(op)] = (op, pages.get_paginator(op))
            except Exception:                           # noqa: BLE001
                continue

    @classmethod
    def of(cls, service: str) -> "_Pages":
        if service not in cls._cache:
            cls._cache[service] = cls(service)
        return cls._cache[service]


def _as_list(v) -> List[str]:
    if v is None:
        return []
    return [str(x) for x in v] if isinstance(v, (list, tuple)) else [str(v)]


def _simple(key: str) -> bool:
    """A plain top-level member name, not a JMESPath expression."""
    return bool(key) and all(c.isalnum() or c == "_" for c in key)


def follow_pages(call: Callable[..., Any], kwargs: dict, cfg: dict,
                 max_pages: int = MAX_PAGES) -> Tuple[Any, bool]:
    """Make one paged read whole. Returns ``(response, cut)``; ``cut`` is True when pages
    remain unread (the page cap, or a shape this cannot follow safely).

    The caller is left alone, and gets exactly its own response, when it is paging for
    itself (it passed a continuation token or a page limit) or the operation's tokens or
    result keys are expressions rather than member names."""
    in_tokens = _as_list(cfg.get("input_token"))
    out_tokens = _as_list(cfg.get("output_token"))
    result_keys = _as_list(cfg.get("result_key"))
    limit_key = cfg.get("limit_key")
    more = cfg.get("more_results")
    first = call(**kwargs)
    if not isinstance(first, dict) or not in_tokens or len(in_tokens) != len(out_tokens):
        return first, False
    if any(k in kwargs for k in in_tokens) or (limit_key and limit_key in kwargs):
        return first, False

    def tokens_of(page: dict) -> Optional[List[Any]]:
        if more and _simple(str(more)) and not page.get(more):
            return None
        vals = [page.get(k) for k in out_tokens]
        return vals if all(v not in (None, "") for v in vals) else None

    nxt = tokens_of(first) if all(_simple(k) for k in out_tokens) else None
    if nxt is None:
        # No further page, or tokens this cannot read as member names. In the second
        # case nothing is known about further pages, and the response is the caller's.
        return first, False
    if not all(_simple(k) for k in result_keys) or not result_keys:
        return first, True                       # there IS another page, and it is unread
    merged = dict(first)
    for k in result_keys:
        if isinstance(merged.get(k), list):
            merged[k] = list(merged[k])
        elif isinstance(merged.get(k), dict):
            merged[k] = dict(merged[k])
    pages = 1
    while nxt is not None:
        if pages >= max_pages:
            return _clear(merged, out_tokens, more), True
        page = call(**{**kwargs, **dict(zip(in_tokens, nxt))})
        pages += 1
        if not isinstance(page, dict):
            break
        for k in result_keys:
            got = page.get(k)
            if isinstance(got, list):
                merged.setdefault(k, [])
                if isinstance(merged[k], list):
                    merged[k].extend(got)
            elif isinstance(got, dict):
                merged.setdefault(k, {})
                if isinstance(merged[k], dict):
                    merged[k].update(got)
        nxt = tokens_of(page)
    return _clear(merged, out_tokens, more), False


def _clear(merged: dict, out_tokens: List[str], more) -> dict:
    """The whole listing has no continuation: a caller that looks for one must not loop."""
    for k in out_tokens:
        merged.pop(k, None)
    if more and _simple(str(more)) and more in merged:
        merged[more] = False
    return merged


class _GuardedPaginator:
    def __init__(self, paginator, service: str, op: str, on_failure):
        self._p, self._service, self._op, self._on_failure = paginator, service, op, on_failure

    def paginate(self, *args, **kwargs):
        try:
            it = self._p.paginate(*args, **kwargs)
        except BaseException as e:                      # noqa: BLE001
            _report(self._on_failure, self._service, self._op, e)
            raise
        return _GuardedPages(it, self._service, self._op, self._on_failure)

    def __getattr__(self, name):
        return getattr(self._p, name)


class _GuardedPages:
    """A page iterator that reports the page that failed, then raises as before."""

    def __init__(self, it, service: str, op: str, on_failure):
        self._it, self._service, self._op, self._on_failure = it, service, op, on_failure
        self._iter = None

    def __iter__(self):
        return self

    def __next__(self):
        if self._iter is None:
            self._iter = iter(self._it)
        try:
            return next(self._iter)
        except StopIteration:
            raise
        except BaseException as e:                      # noqa: BLE001
            _report(self._on_failure, self._service, self._op, e)
            raise

    def __getattr__(self, name):
        target = getattr(self._it, name)
        if not callable(target):
            return target

        def call(*a, **k):
            try:
                return target(*a, **k)
            except BaseException as e:                  # noqa: BLE001
                _report(self._on_failure, self._service, self._op, e)
                raise
        return call


def _report(on_failure, service: str, op: str, exc: BaseException) -> None:
    if isinstance(exc, (KeyboardInterrupt, SystemExit, GeneratorExit)):
        return
    kind, code = classify(exc)
    if kind is not None:
        on_failure(service, op, kind, code)


class GuardedClient:
    """A boto3 client (or a stand-in for one) whose reads are recorded and made whole.

    Everything that is not a method call passes straight through: ``meta``,
    ``exceptions`` (so ``except client.exceptions.NoSuchEntityException`` still works) and
    any attribute a test double carries."""

    def __init__(self, client, service: str,
                 on_failure: Callable[[str, str, str, str], None]):
        self.__dict__["_c"] = client
        self.__dict__["_service"] = service
        self.__dict__["_on_failure"] = on_failure
        self.__dict__["_pages"] = _Pages.of(service)
        self.__dict__["_wrapped"] = {}
        #: operations whose last answer still had a continuation the caller did not follow
        self.__dict__["_open"] = {}

    def drain_open(self) -> None:
        """Report every listing the caller bounded with its own page limit and then left
        with pages unread. Called when the section that made the calls has finished: a
        caller that pages for itself has, by then, either reached the last page or not."""
        for op in sorted(self._open):
            self._on_failure(self._service, op, TRUNCATED,
                             "the page limit the caller set left pages unread")
        self._open.clear()

    def _track(self, op: str, cfg: dict, kwargs: dict, out) -> None:
        in_tokens, out_tokens = _as_list(cfg.get("input_token")), _as_list(cfg.get("output_token"))
        limit_key, more = cfg.get("limit_key"), cfg.get("more_results")
        mine = any(k in kwargs for k in in_tokens) or bool(limit_key and limit_key in kwargs)
        if not mine or not isinstance(out, dict) or not all(_simple(k) for k in out_tokens):
            return
        unread = bool(out_tokens) and all(out.get(k) not in (None, "") for k in out_tokens)
        if more and _simple(str(more)) and not out.get(more):
            unread = False
        if unread:
            self._open[op] = True
        else:
            self._open.pop(op, None)

    def _op_name(self, method: str) -> str:
        hit = self._pages.by_method.get(method)
        if hit:
            return hit[0]
        return "".join(p[:1].upper() + p[1:] for p in method.split("_"))

    def get_paginator(self, method: str):
        return _GuardedPaginator(self._c.get_paginator(method), self._service,
                                 self._op_name(method), self._on_failure)

    def __getattr__(self, name: str):
        if name in self._wrapped:
            return self._wrapped[name]
        target = getattr(self._c, name)
        if name.startswith("_") or name in ("meta", "exceptions", "can_paginate",
                                            "get_waiter", "generate_presigned_url",
                                            "close") or not callable(target):
            return target
        op = self._op_name(name)
        cfg = (self._pages.by_method.get(name) or (None, None))[1]
        service, on_failure = self._service, self._on_failure

        def call(*args, **kwargs):
            try:
                if cfg and not args:
                    out, cut = follow_pages(target, kwargs, cfg)
                    if cut:
                        on_failure(service, op, TRUNCATED, "more pages than were read")
                    else:
                        self._track(op, cfg, kwargs, out)
                    return out
                return target(*args, **kwargs)
            except BaseException as e:                  # noqa: BLE001
                _report(on_failure, service, op, e)
                raise
        self._wrapped[name] = call
        return call

    def __setattr__(self, name, value):
        setattr(self._c, name, value)

    def __repr__(self):
        return f"GuardedClient({self._c!r})"
