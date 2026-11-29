#!/usr/bin/env python3
"""cnapp_service_shared.py: the few module-level names of the hub service that more
than one of its modules reads.

``hub/cnapp_service.py`` is being split into mixin modules (``hub/cnapp_service_*.py``).
A name that both ``cnapp_service`` and a mixin module need lives here, so neither has to
import the other. ``cnapp_service`` re-exports every one of them, which keeps
``cnapp_service.capped``, ``cnapp_service.DEFAULT_WORKSPACE`` and ``cnapp_service.SLA_DAYS``
working for every existing caller.

This module imports nothing from the hub. Keep it that way.
"""
from __future__ import annotations

SLA_DAYS = 30                # open-finding SLA window for MTTR / drift-digest breaches
DEFAULT_WORKSPACE = "ws-default"      # the tenant every pre-multitenancy account is bound to


# -- declared truncation -----------------------------------------------------
def capped(items, limit: int, prefix: str) -> dict:
    """Render a list under a cap AND declare the cap.

    A truncated list that does not say it is truncated reads as complete, which
    is the same defect this product refuses everywhere else: a number whose
    denominator quietly shrank. Ten attack paths could be ten of ten or ten of
    four hundred, and nothing in the list itself tells them apart.

    Emits three fields rather than one:

        <prefix>            the items actually rendered
        <prefix>_total      how many there were before the cap
        <prefix>_truncated  whether anything was dropped

    ``_total`` is emitted even where a sibling count already carries the same
    number. The duplication is deliberate: a list that describes itself cannot
    be rendered without its denominator, whereas one that relies on a
    neighbouring field can be, and eventually is.
    """
    items = list(items or ())
    return {prefix: items[:limit],
            prefix + "_total": len(items),
            prefix + "_truncated": len(items) > limit}
