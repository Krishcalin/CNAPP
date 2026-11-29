#!/usr/bin/env python3
"""Render the multi-cloud endpoint section of NETWORK.md from engine/cnapp_endpoints.py.

    python scripts/gen_network_endpoints.py --update   # rewrite the block in NETWORK.md
    python scripts/gen_network_endpoints.py --check    # CI: exit 1 if the block is stale

NETWORK.md is the egress inventory customers write firewall rules from. Its multi-cloud
hosts are generated, never typed, so the document cannot list a host the code would not
reach or miss one it would. Only the text between the BEGIN and END markers is owned by
this script; the rest of NETWORK.md is written by hand.
"""
from __future__ import annotations

import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import cnapp_endpoints as E                                   # noqa: E402

NETWORK_MD = os.path.join(ROOT, "NETWORK.md")
BEGIN = "<!-- BEGIN cnapp_endpoints (scripts/gen_network_endpoints.py --update; do not edit) -->"
END = "<!-- END cnapp_endpoints -->"


def _cell(hosts) -> str:
    return "<br>".join(f"`{h.replace('{region}', '<region>')}`" for h in hosts) or "—"


def called_roles() -> dict:
    """provider -> the endpoint roles its SHIPPED plugin calls, from the hub's own plugin
    registry. A provider with no plugin calls nothing, so the column cannot overclaim."""
    from hub import cnapp_service
    registry = cnapp_service.provider_registry()
    return {name: tuple(getattr(registry.get(name), "endpoint_roles", ()))
            for name in registry.names()}


def refused_environments() -> dict:
    """provider -> the environments its plugin refuses to open (a connection there can be
    stored and is never scanned), so the column cannot claim their hosts are called."""
    from hub import cnapp_service
    registry = cnapp_service.provider_registry()
    return {name: tuple(getattr(registry.get(name), "refused_environments", ()))
            for name in registry.names()}


def render() -> str:
    called = called_roles()
    refused = refused_environments()
    out = [
        BEGIN,
        "**Called today** names the roles a shipped provider plugin reaches when one of",
        "your connections is scanned; every other host is what its provider will reach once",
        "that part ships, listed now so egress can be planned. Each host is read from the",
        "provider's official SDK; `<region>` is the region a call targets.",
        "",
        "| Provider | Environment | Partition | Token | Inventory | Directory | Called today | Note |",
        "|----------|-------------|-----------|-------|-----------|-----------|--------------|------|",
    ]
    for provider, envs in E.ENVIRONMENTS.items():
        roles = ", ".join(called.get(provider, ())) or "—"
        for env in envs:
            mine = "—" if env.name in refused.get(provider, ()) else roles
            out.append(f"| {provider} | {env.name} | {env.partition or '—'} | "
                       f"{_cell(env.token)} | {_cell(env.inventory)} | "
                       f"{_cell(env.directory)} | {mine} | {env.note} |")
    out.append(END)
    return "\n".join(out)


def splice(doc: str, block: str) -> str:
    """``doc`` with the marked block replaced by ``block``. Fails loudly without exactly
    one pair of markers, so a hand edit that drops one is never silently papered over."""
    if doc.count(BEGIN) != 1 or doc.count(END) != 1 or doc.index(BEGIN) > doc.index(END):
        raise SystemExit(f"{NETWORK_MD}: expected one {BEGIN!r} ... {END!r} block")
    head, rest = doc.split(BEGIN, 1)
    return head + block + rest.split(END, 1)[1]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--update", action="store_true", help="rewrite the block in NETWORK.md")
    ap.add_argument("--check", action="store_true", help="exit 1 if the block is stale")
    args = ap.parse_args(argv)
    with open(NETWORK_MD, encoding="utf-8") as fh:
        doc = fh.read()
    want = splice(doc, render())
    if args.check:
        if want != doc:
            print("NETWORK.md's endpoint block is stale: run "
                  "`python scripts/gen_network_endpoints.py --update`", file=sys.stderr)
            return 1
        return 0
    if args.update:
        with open(NETWORK_MD, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(want)
        return 0
    print(render())
    return 0


if __name__ == "__main__":
    sys.exit(main())
