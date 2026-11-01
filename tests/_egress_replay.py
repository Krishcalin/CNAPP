"""The DNS egress replay (F15 of docs/MULTICLOUD_ROADMAP.md; §3 principle 4, §4.9 rule 6).

test_zero_telemetry reads the source and proves no egress primitive is imported outside
four files. What reading the code cannot rule out is a call made by a LIBRARY at run
time: an SDK fetching its own endpoints, a telemetry hook in a dependency, a lazy import
that resolves a host. This catches those by watching the run instead.

Inside ``egress_replay()``, every name lookup (``getaddrinfo``, ``gethostbyname``,
``gethostbyname_ex``) and every outbound ``connect`` is recorded, and refused unless its
host is loopback or explicitly allowed. A refused lookup raises ``socket.gaierror`` and a
refused connect ``OSError``, as a dead network would, so the code under test sees a real
failure. Replays nest: an inner one that allows a host passes it to the outer one.

What it does not see: a C extension with its own resolver, and raw UDP via ``sendto``.
Neither exists in this codebase or its dependencies today; a provider SDK that brings one
must be checked when it lands.
"""
from __future__ import annotations

import contextlib
import ipaddress
import socket
from typing import Iterable, List, Tuple

_LOOKUPS = ("getaddrinfo", "gethostbyname", "gethostbyname_ex")


def _is_loopback(host: str) -> bool:
    if host in ("localhost", ""):
        return True
    try:
        return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


@contextlib.contextmanager
def egress_replay(allow: Iterable[str] = ()):
    """Yield the list of ``(how, host)`` attempts made inside the block. Loopback is
    allowed (the test client's event loop talks to itself over 127.0.0.1 on Windows);
    anything else must be in ``allow`` or it is refused."""
    allowed = set(allow)
    attempts: List[Tuple[str, str]] = []
    real = {name: getattr(socket, name) for name in _LOOKUPS}
    real_connect, real_connect_ex = socket.socket.connect, socket.socket.connect_ex

    def permitted(host: str) -> bool:
        return _is_loopback(host) or host in allowed

    def lookup(name):
        def patched(host, *args, **kwargs):
            h = host.decode() if isinstance(host, bytes) else str(host)
            if not _is_loopback(h):
                attempts.append((name, h))
            if not permitted(h):
                raise socket.gaierror(socket.EAI_NONAME, f"egress replay refused {name}({h!r})")
            return real[name](host, *args, **kwargs)
        return patched

    def connecting(real_fn, how):
        def patched(sock, address):
            host = address[0] if isinstance(address, tuple) else str(address)
            if sock.family in (socket.AF_INET, socket.AF_INET6) and not _is_loopback(host):
                attempts.append((how, host))
                if host not in allowed:
                    raise OSError(f"egress replay refused {how}({address!r})")
            return real_fn(sock, address)
        return patched

    for name in _LOOKUPS:
        setattr(socket, name, lookup(name))
    socket.socket.connect = connecting(real_connect, "connect")
    socket.socket.connect_ex = connecting(real_connect_ex, "connect_ex")
    try:
        yield attempts
    finally:
        for name, fn in real.items():
            setattr(socket, name, fn)
        socket.socket.connect, socket.socket.connect_ex = real_connect, real_connect_ex
