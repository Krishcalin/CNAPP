#!/usr/bin/env python3
"""cnapp_collect.py — what a provider's read can come back as (Phase 1 of
docs/MULTICLOUD_ROADMAP.md, §4.2 ``collect``).

A provider's transport (its SDK client, behind ``providers/<prefix>_client.py``) turns
every response into one of three things, so a collector never sees an SDK exception and
never has to guess what one meant:

  * a ``Page`` of rows, with the token for the next page and whether the service says it
    truncated the answer;
  * ``ReadDenied``: the caller is not allowed to read this. It names the action that
    would allow it, so the coverage ledger can say which grant closes the gap;
  * ``ReadThrottled``: the quota ran out and the retries did too;
  * ``ReadUnavailable``: the service will not answer for a reason no grant fixes, such
    as a licence the tenant lacks (Entra ID P1 for Conditional Access and sign-in data).

Anything else is a transport error and propagates. The rule for all three refusals is the
charter's: a read that did not happen is NOT EVALUATED, never PASS, and a throttled read
never marks a connection denied.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class Page:
    rows: List[dict] = field(default_factory=list)
    next_token: Optional[str] = None
    truncated: bool = False


class ReadDenied(Exception):
    def __init__(self, action: str, detail: str = ""):
        super().__init__(f"denied: {action}" + (f" ({detail})" if detail else ""))
        self.action = action


class ReadThrottled(Exception):
    def __init__(self, detail: str = ""):
        super().__init__("throttled" + (f": {detail}" if detail else ""))


class ReadUnavailable(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason
