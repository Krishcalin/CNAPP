"""Settings named for the product, under either of its names.

The product was renamed from OverWatch to MonitorCloud. An install made before the rename
sets ``OVERWATCH_<NAME>``; a new one should set ``MONITORCLOUD_<NAME>``. Both are read, so
an upgrade does not silently lose a bootstrap administrator, a signing key or an MCP gate.

The rule, in one place:

* ``MONITORCLOUD_<NAME>`` wins when it is set to anything but the empty string.
* Otherwise ``OVERWATCH_<NAME>`` is read.
* An empty value is "not set". Compose files pass ``${VAR:-}`` for an unset variable, and
  an empty new name must not mask a real old one.

There is no merging of the two: when the new name is set, the old one is not consulted,
even if the new value later proves malformed. A configured-but-wrong value must fail where
it is used, not fall through to a different one.

Settings that start ``CNAPP_`` were never renamed and do not come through here.
"""
from __future__ import annotations

import os
from typing import Mapping, Optional, Tuple

CURRENT_PREFIX = "MONITORCLOUD_"
LEGACY_PREFIX = "OVERWATCH_"


def current(name: str) -> str:
    """The name to document and to print in messages: ``MONITORCLOUD_<NAME>``."""
    return CURRENT_PREFIX + name


def legacy(name: str) -> str:
    """The pre-rename name, still read: ``OVERWATCH_<NAME>``."""
    return LEGACY_PREFIX + name


def names(name: str) -> Tuple[str, str]:
    """``(current, legacy)``, in the order they are read."""
    return current(name), legacy(name)


def read(name: str, default: Optional[str] = None,
         env: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """The setting ``<NAME>`` from ``env`` (the process environment when None).

    Returns ``default`` when neither name is set to a non-empty value."""
    e = os.environ if env is None else env
    for key in names(name):
        value = e.get(key)
        if value:
            return value
    return default
