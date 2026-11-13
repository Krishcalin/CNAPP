#!/usr/bin/env python3
"""cnapp_iac_docker.py — Dockerfile checks (AccuKnox parity P1.3).

No live check decides a Dockerfile: the closest live signal is the image a registry or a
workload scan sees, after the build. So every check here carries an ``IAC-DKR`` id of its
own, a CWE, and no compliance citation (no mapping in this repository holds one for them).

  IAC-DKR-01 HIGH    the final stage runs as root (no USER, or USER root / 0)
  IAC-DKR-02 MEDIUM  ADD fetches a remote URL (no checksum, fetched at build time)
  IAC-DKR-03 MEDIUM  a base image with no tag or the latest tag, and no digest
  IAC-DKR-04 HIGH    a RUN pipes a downloaded script straight into a shell
  IAC-DKR-05 HIGH    a secret-looking ENV/ARG with a literal value baked into the image
  IAC-DKR-06 LOW     the final stage has no HEALTHCHECK
  IAC-DKR-07 LOW     ADD used for a local file that is not an archive (COPY says what it does)

Build arguments are overridable (``--build-arg``), so ``FROM $BASE`` or ``USER ${APP_USER}``
is not established rather than judged on the ARG's default. Only the final stage of a
multi-stage build ships, so the user and health check are judged there; every stage's base
image and RUN lines are judged, because each one executes during the build.

Pure: no I/O.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

from engine import cnapp_iac as I

FMT = I.DOCKERFILE

_DEFS = (
    ("IAC-DKR-01", "Container runs as root", "HIGH", "CWE-250",
     "Add a non-root user and switch to it at the end of the final stage: "
     "RUN adduser -D app && USER app (or USER 10001).",
     "The final stage sets no USER, or sets root, so every process in the container runs as "
     "uid 0. Any code-execution bug in the application is root in the container, which is "
     "one kernel bug or one mounted host path away from root on the node."),
    ("IAC-DKR-02", "ADD fetches a remote URL", "MEDIUM", "CWE-494",
     "Download in a RUN step that verifies a checksum (curl -fsSLo f URL && "
     "echo 'SHA256  f' | sha256sum -c), or COPY a vendored file.",
     "ADD with a URL downloads at build time with no integrity check, so whoever controls "
     "that URL, or the network path to it, controls what goes into the image."),
    ("IAC-DKR-03", "Base image is not pinned (no tag, or :latest)", "MEDIUM", "CWE-1104",
     "Pin the base image to a version tag, or better a digest: FROM image:1.2.3@sha256:...",
     "A base image with no tag or the latest tag is whatever the registry serves on the day "
     "of the build: two builds of the same commit can differ, and a compromised or broken "
     "upstream push reaches the next build silently."),
    ("IAC-DKR-04", "RUN pipes a downloaded script into a shell", "HIGH", "CWE-494",
     "Download the script, verify its checksum or signature, then run it; or install from a "
     "package manager that verifies signatures.",
     "curl | sh executes whatever the server returns, unverified, as the build user (usually "
     "root). A compromised host or a man-in-the-middle runs code in every build."),
    ("IAC-DKR-05", "Secret in an ENV or ARG instruction", "HIGH", "CWE-798",
     "Pass secrets at build time with BuildKit secret mounts (RUN --mount=type=secret,...) "
     "and at run time from the orchestrator's secret store, never as ENV/ARG literals.",
     "An ENV value is stored in the image configuration and an ARG value in its build "
     "history: anyone who can pull the image can read it with docker inspect or docker "
     "history, long after the credential was meant to be private."),
    ("IAC-DKR-06", "No HEALTHCHECK in the final stage", "LOW", "CWE-754",
     "Add HEALTHCHECK CMD <a cheap liveness probe> (or rely on an orchestrator probe and "
     "document that).",
     "Without a health check the runtime only knows whether the process exists, not whether "
     "it works, so a hung or half-broken container keeps receiving traffic."),
    ("IAC-DKR-07", "ADD used instead of COPY for a local file", "LOW", "CWE-710",
     "Use COPY for local files; keep ADD only for a local archive it should unpack.",
     "ADD silently unpacks archives and accepts URLs, so the instruction does more than it "
     "says; COPY copies exactly what it names."),
)
for _cid, _title, _sev, _cwe, _fix, _risk in _DEFS:
    I.define(FMT, _cid, _title, provider="container", severity=_sev, cwe=_cwe,
             remediation=_fix, risk=_risk)


@dataclass(frozen=True)
class Instruction:
    line: int
    op: str            # upper-case keyword
    args: str          # the argument text, continuation lines joined
    flags: Tuple[str, ...] = ()


_CONTINUATION = re.compile(r"\\\s*$")
_DIRECTIVE = re.compile(r"^#\s*escape\s*=\s*(\S)", re.IGNORECASE)


def parse(text: str) -> List[Instruction]:
    """Instructions with their first line number. Comments and blank lines inside a
    continued instruction are skipped, as Docker does; a heredoc body (``<<EOF``) is taken
    whole as part of its instruction."""
    lines = text.splitlines()
    escape = "\\"
    for ln in lines[:5]:
        m = _DIRECTIVE.match(ln.strip())
        if m:
            escape = m.group(1)
    cont = re.compile(re.escape(escape) + r"\s*$")
    out: List[Instruction] = []
    i = 0
    while i < len(lines):
        raw = lines[i]
        s = raw.strip()
        if not s or s.startswith("#"):
            i += 1
            continue
        start = i + 1
        parts = [s]
        while cont.search(parts[-1]) and i + 1 < len(lines):
            parts[-1] = cont.sub("", parts[-1])
            i += 1
            nxt = lines[i].strip()
            if nxt.startswith("#") or not nxt:
                parts.append("")
                continue
            parts.append(nxt)
        full = " ".join(p for p in parts if p)
        m = re.match(r"([A-Za-z]+)\s*(.*)$", full, re.S)
        if not m:
            i += 1
            continue
        op, args = m.group(1).upper(), m.group(2)
        hd = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", args)
        if hd and op in ("RUN", "COPY", "ADD"):
            tag = hd.group(1)
            body = []
            while i + 1 < len(lines):
                i += 1
                if lines[i].strip() == tag:
                    break
                body.append(lines[i])
            args = args + "\n" + "\n".join(body)
        flags = tuple(re.findall(r"(?:^|\s)(--[a-z-]+(?:=\S+)?)", args.split("\n")[0]))
        out.append(Instruction(start, op, args, flags))
        i += 1
    return out


def _words(args: str) -> List[str]:
    """Arguments in exec form (JSON array) or shell form, flags removed."""
    a = args.strip()
    if a.startswith("["):
        try:
            import json
            v = json.loads(a)
            if isinstance(v, list):
                return [str(x) for x in v]
        except ValueError:
            pass
    return [w for w in a.split() if not w.startswith("--")]


_SECRET_NAME = re.compile(
    r"(?i)(passw(or)?d|passwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|"
    r"credential|client[_-]?secret|auth[_-]?key)")
_NOT_SECRET_NAME = re.compile(r"(?i)(_file|_path|_dir|_url|_name|_user(name)?|_id|_length|"
                              r"_ttl|_header|_endpoint|_version)$")
_ARCHIVE = re.compile(r"\.(tar|tar\.gz|tgz|tar\.bz2|tbz2?|tar\.xz|txz|tar\.zst|gz|bz2|xz)$",
                      re.IGNORECASE)
_PIPE_TO_SHELL = re.compile(
    r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+(-\S+\s+)*)?(ba|z|da|k|a)?sh\b|"
    r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(python[0-9.]*|perl|ruby|node)\b")
_REMOTE = re.compile(r"^(https?|ftp)://|^git@", re.IGNORECASE)


def _kv_pairs(args: str) -> List[Tuple[str, str]]:
    """ENV/ARG ``key=value`` pairs (and the legacy ``ENV key value`` form)."""
    a = args.strip()
    out: List[Tuple[str, Optional[str]]] = []
    toks = a.split()
    if not toks:
        return out
    if "=" not in toks[0]:
        bits = a.split(None, 1)
        return [(bits[0], bits[1] if len(bits) > 1 else None)]
    for m in re.finditer(r'([A-Za-z_][A-Za-z0-9_.\-]*)(?:=("([^"\\]|\\.)*"|\'[^\']*\'|\S*))?', a):
        key = m.group(1)
        val = m.group(2)
        if val is None:
            out.append((key, None))
        else:
            out.append((key, val.strip("'\"")))
    return out


def _stages(ins: List[Instruction]) -> List[List[Instruction]]:
    stages: List[List[Instruction]] = []
    for x in ins:
        if x.op == "FROM":
            stages.append([x])
        elif stages:
            stages[-1].append(x)
    return stages


def evaluate(path: str, text: str, sink: I.Sink) -> None:
    ins = parse(text)
    stages = _stages(ins)
    if not stages:
        sink.gap(path, FMT, "no FROM instruction: not a Dockerfile this scan can judge")
        return
    aliases: set = set()
    for n, stage in enumerate(stages):
        frm = stage[0]
        words = _words(frm.args)
        image = words[0] if words else ""
        label = f"stage {n} ({image or '?'})"
        if image.lower() not in aliases:          # FROM <an earlier stage> is no base image
            _base_image(path, frm, image, label, sink)
        if len(words) >= 3 and words[1].lower() == "as":
            aliases.add(words[2].lower())
        for x in stage[1:]:
            if x.op == "RUN" and _PIPE_TO_SHELL.search(x.args):
                sink.add(I.FAIL, FMT, "IAC-DKR-04", path, x.line, label,
                         f"line {x.line} pipes a download into an interpreter")
            elif x.op == "ADD":
                _add(path, x, label, sink)
            elif x.op in ("ENV", "ARG"):
                _secrets(path, x, label, sink)
    final = stages[-1]
    flabel = f"stage {len(stages) - 1} ({(_words(final[0].args) or ['?'])[0]})"
    users = [x for x in final if x.op == "USER"]
    if not users:
        sink.add(I.FAIL, FMT, "IAC-DKR-01", path, final[0].line, flabel,
                 "the final stage sets no USER, so it runs as root")
    else:
        u = (_words(users[-1].args) or [""])[0]
        name = u.split(":", 1)[0]
        if "$" in name:
            sink.add(I.OPEN, FMT, "IAC-DKR-01", path, users[-1].line, flabel,
                     f"not established: USER is {u}, a build argument")
        elif name.lower() in ("root", "0"):
            sink.add(I.FAIL, FMT, "IAC-DKR-01", path, users[-1].line, flabel,
                     f"the final USER is {u}")
    hc = [x for x in final if x.op == "HEALTHCHECK"]
    if not hc or (_words(hc[-1].args) or [""])[0].upper() == "NONE":
        sink.add(I.FAIL, FMT, "IAC-DKR-06", path, final[0].line, flabel,
                 "the final stage has no HEALTHCHECK")


def _base_image(path, frm: Instruction, image: str, label, sink) -> None:
    if not image or image.lower() == "scratch":
        return
    if "$" in image:
        sink.add(I.OPEN, FMT, "IAC-DKR-03", path, frm.line, label,
                 f"not established: the base image is {image}, a build argument")
        return
    if "@sha256:" in image or "@sha512:" in image:
        return
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        sink.add(I.FAIL, FMT, "IAC-DKR-03", path, frm.line, label,
                 f"FROM {image} has no tag")
    elif last.rsplit(":", 1)[1].lower() == "latest":
        sink.add(I.FAIL, FMT, "IAC-DKR-03", path, frm.line, label,
                 f"FROM {image} uses the latest tag")


def _add(path, x: Instruction, label, sink) -> None:
    srcs = _words(x.args)[:-1]
    if not srcs:
        return
    remote = [s for s in srcs if _REMOTE.search(s)]
    if remote and not any(f.startswith("--checksum") for f in x.flags):
        sink.add(I.FAIL, FMT, "IAC-DKR-02", path, x.line, label,
                 f"ADD fetches {remote[0]} at build time with no checksum")
    local = [s for s in srcs if not _REMOTE.search(s) and not _ARCHIVE.search(s)]
    if local:
        sink.add(I.FAIL, FMT, "IAC-DKR-07", path, x.line, label,
                 f"ADD {local[0]} copies a local file that is not an archive")


def _secrets(path, x: Instruction, label, sink) -> None:
    for key, val in _kv_pairs(x.args):
        if not _SECRET_NAME.search(key) or _NOT_SECRET_NAME.search(key):
            continue
        if val is None or val == "" or val.startswith("$"):
            continue
        sink.add(I.FAIL, FMT, "IAC-DKR-05", path, x.line, label,
                 f"{x.op} {key} carries a literal value (shown redacted)")
