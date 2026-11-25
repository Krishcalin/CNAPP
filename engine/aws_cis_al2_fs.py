#!/usr/bin/env python3
"""aws_cis_al2_fs.py — the CIS Amazon Linux 2 Benchmark v4.0.0, decided from the
filesystem of an EBS snapshot.

P2.1 made an instance's root filesystem readable without an agent
(``aws_sidescan_fs.DissectExtractor`` -> ``aws_sidescan_vfs.FsExtractor``). This module is
what reads it against the benchmark: 221 recommendations that ``aws_cis_al2_map`` had
recorded as waiting on that capability, decided by nine checks (``AL2-FS-01..09``) grouped
by what an operator fixes together. The recommendation number travels on every result row.

WHAT A SNAPSHOT CAN AND CANNOT SAY
----------------------------------
A snapshot shows configuration ON DISK at the moment it was taken. It cannot show the
running kernel's sysctl values, the loaded module list, what is mounted right now, or which
rules auditd has loaded. So every decision here makes one of two claims, and the mapping
records which (``aws_cis_al2_map``):

* **COVERED** — the benchmark's own audit reads a file, and so do we: ``sshd_config``,
  the PAM stacks, ``login.defs``, ``/etc/shadow``, file modes.
* **CONFIGURED** — the benchmark's audit reads running state AND the durable configuration
  behind it. We decide the durable half and say so: "configured on disk", "at next boot".
  A sysctl set in ``/etc/sysctl.d`` is what the host applies when it boots; whether
  somebody has since run ``sysctl -w`` is not something a disk image records, and no
  finding here claims it.

Rows whose audit reads ONLY running state (the loaded-module review, unconfined
processes, listening sockets, firewalld's active zones, the root PATH, whether the loaded
audit rules match the disk) stay BLOCKED on RUNTIME. ``tests/test_cis_al2_fs.py`` pins
that this module can never emit a decision for one of them.

ABSENT IS NOT OFF
-----------------
A file that is not there is not a setting that is off. Each parser follows the tool's
DOCUMENTED default when a keyword is unset — ``PermitEmptyPasswords`` defaults to ``no``
and passes; ``LoginGraceTime`` defaults to 120 and fails. Where the default has changed
between releases and the package version is not known (``Ciphers``, ``difok``, sudo's
``use_pty``), the row is a WARN that says "not established" rather than a guess in either
direction. A file that exists but could not be READ decides nothing (WARN), and neither
does a path under an ``/etc/fstab`` mount the snapshot does not hold.

WHERE THE NUMBERING CAME FROM
-----------------------------
The 287 numbers of v4.0.0 are verified from two independent public sources, neither of
them the benchmark document: Tenable's published audit item listings for "CIS Amazon
Linux 2 v4.0.0 L1/L2 Server", and the ansible-lockdown AMAZON2-CIS role (devel branch,
"Based on CIS Amazon 2 Linux Benchmark v4.0.0"), whose 287 rule numbers are identical to
this repository's mapping. What each number asks was taken from those sources and from
each tool's own manual page (sshd_config(5), sysctl.d(5), modprobe.d(5), pam_faillock(8),
pwquality.conf(5), login.defs(5), auditd.conf(5), journald.conf(5), sudoers(5)); no
recommendation title, rationale or audit text is reproduced. See docs/DECISIONS.md D28.

Pure. No boto3, no network, no subprocess, no write. The extractor is passed in.
"""
from __future__ import annotations

import fnmatch
import re
import stat as _stat
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from engine import aws_checkdef as _cd
from engine.aws_checkdef import CheckDef as _C, Perm as _P

__all__ = [
    "PASS", "FAIL", "WARN", "NA", "ON_DISK", "CONFIG", "DECIDES", "CHECK_TITLES",
    "Decision", "Assessment", "Reader", "assess", "evaluate", "parse_sshd",
    "sysctl_effective", "CHECKS",
]

PASS, FAIL, WARN, NA = "PASS", "FAIL", "WARN", "NA"
OK, ABSENT, UNREADABLE, NOMETA = "ok", "absent", "unreadable", "nometa"

#: The two claims a decision can make (see the module docstring). The mapping's verdict
#: for each row is COVERED for ON_DISK and CONFIGURED for CONFIG; a test holds them equal.
ON_DISK = "ON_DISK"
CONFIG = "CONFIG"

FS01, FS02, FS03, FS04, FS05, FS06, FS07, FS08, FS09 = (
    "AL2-FS-01", "AL2-FS-02", "AL2-FS-03", "AL2-FS-04", "AL2-FS-05",
    "AL2-FS-06", "AL2-FS-07", "AL2-FS-08", "AL2-FS-09")

CHECK_TITLES: Dict[str, str] = {
    FS01: "SSH daemon configuration and key files",
    FS02: "Kernel parameters and kernel modules, as configured on disk",
    FS03: "Separate mounts and their mount options, as configured on disk",
    FS04: "Authentication policy: PAM, password ageing, sudo, su, shell defaults",
    FS05: "Local accounts and groups",
    FS06: "auditd: boot arguments, configuration, rules and file protection",
    FS07: "journald and rsyslog configuration",
    FS08: "Permissions and ownership of system files",
    FS09: "Platform hardening: package trust, boot, SELinux, core dumps, banners, "
          "time, mail",
}


def _span(prefix: str, lo: int, hi: int) -> List[str]:
    return [f"{prefix}.{i}" for i in range(lo, hi + 1)]


def _decides() -> Dict[str, Tuple[str, str]]:
    d: Dict[str, Tuple[str, str]] = {}

    def put(recs: Iterable[str], check: str, claim: str) -> None:
        for r in recs:
            assert r not in d, r
            d[r] = (check, claim)

    # AL2-FS-01 — the SSH daemon. sshd -T reads the files, so the claim is ON_DISK.
    put(_span("5.2", 1, 22), FS01, ON_DISK)
    # AL2-FS-02 — kernel. The audit reads the running kernel and the configuration.
    put(_span("1.1.1", 1, 6) + _span("3.2", 1, 3) + _span("1.5", 2, 8)
        + _span("3.3.1", 1, 18) + _span("3.3.2", 1, 8), FS02, CONFIG)
    # AL2-FS-03 — mounts: findmnt is runtime, /etc/fstab and mount units are the config.
    put([f"1.1.2.{a}.{b}" for a, n in ((1, 4), (2, 4), (3, 3), (4, 3), (5, 4), (6, 4),
                                       (7, 4)) for b in range(1, n + 1)], FS03, CONFIG)
    # AL2-FS-04 — authentication policy.
    put(_span("5.3", 2, 7) + _span("5.4.2.1", 1, 4)
        + ["5.4.2.2.1", "5.4.2.2.2", "5.4.2.2.3", "5.4.2.2.5", "5.4.2.2.6"]
        + _span("5.4.2.3", 1, 4) + _span("5.4.2.4", 1, 4) + _span("5.5.1", 1, 6)
        + ["5.5.2.6"] + _span("5.5.3", 1, 3), FS04, ON_DISK)
    # AL2-FS-05 — accounts.
    put(_span("5.5.2", 1, 4) + ["5.5.2.7", "5.5.2.8"] + _span("7.2", 1, 9), FS05, ON_DISK)
    # AL2-FS-06 — audit. Boot arguments, auditd.conf, file modes and AIDE are files; the
    # rules are CONFIG: the audit also asks auditctl -l, which a snapshot cannot.
    put(["6.2.1.2", "6.2.1.3"] + _span("6.2.2", 2, 4) + _span("6.2.4", 1, 10) + ["6.3.3"],
        FS06, ON_DISK)
    put(_span("6.2.3", 1, 21), FS06, CONFIG)
    # AL2-FS-07 — logging. Whether journal-remote is ACTIVE is runtime; enabled is disk.
    put(["6.1.1.2"], FS07, CONFIG)
    put(["6.1.1.3", "6.1.1.4", "6.1.1.5", "6.1.2.3", "6.1.2.5", "6.1.2.6"], FS07, ON_DISK)
    # AL2-FS-08 — file permissions.
    put(_span("1.6", 4, 6) + _span("5.1.1", 2, 8) + ["5.1.2.1"] + _span("7.1", 1, 12),
        FS08, ON_DISK)
    # AL2-FS-09 — platform hardening. SELinux mode/policy and the MTA's listening state
    # are runtime facts with a durable configuration behind them.
    put(["1.2.2", "1.2.3", "1.3.1", "1.4.1.2", "1.5.1", "1.5.9", "1.5.10", "1.6.1", "1.6.2",
         "1.6.3", "2.1.2", "2.1.3"], FS09, ON_DISK)
    put(["1.4.1.3", "1.4.1.4", "1.4.1.5", "2.2.21"], FS09, CONFIG)
    return d


#: recommendation -> (check id, claim). THE list of what this module may decide.
DECIDES: Dict[str, Tuple[str, str]] = _decides()


@dataclass(frozen=True)
class Decision:
    """One recommendation, decided for one host. ``statement`` is what was found and
    never carries secret material: a password hash, a key, a token is reported as a
    fact about it ("empty password field", "locked"), not as itself."""
    rec: str
    check: str
    status: str            # PASS | FAIL | WARN | NA
    statement: str
    fix: str = ""


@dataclass
class Assessment:
    applicable: bool
    statement: str
    decisions: List[Decision] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def counts(self) -> Dict[str, int]:
        out = {PASS: 0, FAIL: 0, WARN: 0, NA: 0}
        for d in self.decisions:
            out[d.status] = out.get(d.status, 0) + 1
        return out


class _Unread(Exception):
    """A file the decision depends on exists and could not be read."""


# ══════════════════════════════════════════════════════════════════════════════
# the reader: one surface over FsExtractor and DictExtractor
# ══════════════════════════════════════════════════════════════════════════════
_MISSING_MOUNT = re.compile(r"nothing under (/\S*) was scanned")


class Reader:
    """Reads through whatever extractor the side-scan opened. Three answers, never two:
    a file is there (bytes), absent, or UNREADABLE — and only the last decides nothing.

    An unreadable file looks exactly like an absent one through ``read_file`` (both are
    None), so the reader compares the extractor's ``gap_count`` across the call. A path
    under an ``/etc/fstab`` mount that the snapshot does not hold (``/var/log/audit`` on a
    second volume) is unreadable too: the root filesystem's empty mount-point directory
    is not that filesystem."""

    def __init__(self, ext):
        self.ext = ext
        self.meta = callable(getattr(ext, "node_info", None))
        self.unreadable: List[str] = []
        notes = getattr(ext, "notes", None) or []
        found: Set[str] = set()
        for n in notes:
            if isinstance(n, str):
                found.update(m.rstrip("/") or "/" for m in _MISSING_MOUNT.findall(n))
        self.missing_mounts: List[str] = sorted(found)
        self._cache: Dict[str, Tuple[str, Optional[bytes]]] = {}

    def _gaps(self) -> Optional[int]:
        g = getattr(self.ext, "gap_count", None)
        return g if isinstance(g, int) else None

    def under_missing(self, path: str) -> Optional[str]:
        for m in self.missing_mounts:
            if path == m or path.startswith(m.rstrip("/") + "/"):
                return m
        return None

    def _mark(self, path: str) -> None:
        if path not in self.unreadable:
            self.unreadable.append(path)

    def read(self, path: str) -> Tuple[str, Optional[bytes]]:
        if path in self._cache:
            return self._cache[path]
        if self.under_missing(path):
            res: Tuple[str, Optional[bytes]] = (UNREADABLE, None)
        else:
            before = self._gaps()
            try:
                data = self.ext.read_file(path)
            except Exception:                              # an extractor must not crash us
                data, before = None, None
                res = (UNREADABLE, None)
            else:
                if data is not None:
                    res = (OK, bytes(data))
                else:
                    after = self._gaps()
                    res = ((UNREADABLE, None) if before is not None and after != before
                           else (ABSENT, None))
        if res[0] == UNREADABLE:
            self._mark(path)
        self._cache[path] = res
        return res

    def text(self, path: str) -> Tuple[str, Optional[str]]:
        st, data = self.read(path)
        return st, (data.decode("utf-8", "replace") if data is not None else None)

    def need(self, path: str) -> Optional[str]:
        """The text of ``path``, None when absent; raises _Unread when unreadable."""
        st, txt = self.text(path)
        if st == UNREADABLE:
            raise _Unread(path)
        return txt

    def listdir(self, path: str) -> Optional[List[str]]:
        """Names in ``path``; None when it is absent or not a directory. Raises _Unread
        when it could not be listed, or lies under a mount the snapshot does not hold: a
        directory nobody could list is not an empty one, and 'no file in /etc/sysctl.d'
        would otherwise read as 'nothing configured'."""
        if self.under_missing(path):
            self._mark(path)
            raise _Unread(path)
        fn = getattr(self.ext, "listdir", None)
        if callable(fn):
            before = self._gaps()
            try:
                names = fn(path)
            except Exception:
                self._mark(path)
                raise _Unread(path)
            if names is None:
                after = self._gaps()
                if before is not None and after != before:
                    self._mark(path)
                    raise _Unread(path)
                return None
            return sorted(names)
        prefix = path.rstrip("/") + "/"
        names_set: Set[str] = set()
        try:
            for p in self.ext.walk(prefix, 1_000_000):
                if p.startswith(prefix) and len(p) > len(prefix):
                    names_set.add(p[len(prefix):].split("/", 1)[0])
        except Exception:
            return None
        return sorted(names_set) if names_set else None

    def glob(self, directory: str, pattern: str) -> List[str]:
        names = self.listdir(directory) or []
        return [directory.rstrip("/") + "/" + n for n in names if fnmatch.fnmatchcase(n, pattern)]

    def readlink(self, path: str) -> Optional[str]:
        fn = getattr(self.ext, "readlink", None)
        if not callable(fn):
            return None
        try:
            return fn(path)
        except Exception:
            return None

    def node(self, path: str, follow: bool = True):
        """``(status, node)``: OK with the inode record, ABSENT, UNREADABLE, or NOMETA when
        the extractor exposes no inode metadata (a plain DictExtractor)."""
        if not self.meta:
            return NOMETA, None
        if self.under_missing(path):
            self._mark(path)
            return UNREADABLE, None
        before = self._gaps()
        try:
            n = self.ext.node_info(path, follow)
        except TypeError:
            n = self.ext.node_info(path)
        except Exception:
            self._mark(path)
            return UNREADABLE, None
        if n is None:
            after = self._gaps()
            if before is not None and after != before:
                self._mark(path)
                return UNREADABLE, None
            return ABSENT, None
        return OK, n

    def is_dir(self, path: str) -> bool:
        st, n = self.node(path)
        if st == OK:
            return bool(n.is_dir)
        if st == NOMETA:
            try:
                return self.listdir(path) is not None
            except _Unread:
                return False
        return False

    def exists(self, path: str) -> bool:
        st, n = self.node(path, False)
        if st == OK:
            return True
        if st == NOMETA:
            if self.read(path)[0] == OK:
                return True
            try:
                return self.listdir(path) is not None
            except _Unread:
                return False
        return False

    def state(self, path: str) -> str:
        """OK, ABSENT or UNREADABLE for any entry. "Not installed" may be concluded only
        from ABSENT: a binary under a mount the snapshot does not hold is UNREADABLE."""
        if self.under_missing(path):
            self._mark(path)
            return UNREADABLE
        st, _n = self.node(path)
        if st != NOMETA:
            return st
        st2, _d = self.read(path)
        if st2 == OK:
            return OK
        try:
            return OK if self.listdir(path) is not None else st2
        except _Unread:
            return UNREADABLE

    def presence(self, *paths: str) -> str:
        """OK if any of ``paths`` exists; else UNREADABLE if any could not be looked at;
        else ABSENT."""
        states = [self.state(p) for p in paths]
        if OK in states:
            return OK
        return UNREADABLE if UNREADABLE in states else ABSENT

    def walk_nodes(self, root: str = "/", budget: int = 2_000_000):
        """``(entries, complete)`` for the whole tree, or ``(None, False)`` when the
        extractor has no inode metadata. ``complete`` is False when the walk stopped short
        or anything could not be read — a partial list of world-writable files is not the
        list of world-writable files."""
        if not self.meta:
            return None, False
        fn = getattr(self.ext, "walk_nodes", None)
        before = self._gaps()
        out: List[Tuple[str, object]] = []
        if callable(fn):
            try:
                for path, node in fn(root, budget):
                    out.append((path, node))
            except Exception:
                return out, False
            truncated = bool(getattr(self.ext, "last_walk_truncated", False))
        else:
            truncated = False
            stack = [root]
            seen = 0
            while stack:
                path = stack.pop()
                st, n = self.node(path, False)
                if st != OK:
                    truncated = truncated or st == UNREADABLE
                    continue
                out.append((path, n))
                seen += 1
                if seen > budget:
                    truncated = True
                    break
                if n.is_dir:
                    try:
                        names = self.listdir(path) or []
                    except _Unread:
                        truncated = True
                        continue
                    for name in reversed(names):
                        stack.append((path.rstrip("/") or "") + "/" + name)
        after = self._gaps()
        if before is not None and after != before:
            truncated = True
        if self.missing_mounts:
            truncated = True
        return out, not truncated


# ══════════════════════════════════════════════════════════════════════════════
# small shared parsers
# ══════════════════════════════════════════════════════════════════════════════
def _strip_comment(line: str, chars: str = "#") -> str:
    s = line.strip()
    return "" if not s or s[0] in chars else s


def _joined_lines(text: str) -> List[Tuple[int, str]]:
    """Physical lines joined across trailing backslashes, with the first line number."""
    out: List[Tuple[int, str]] = []
    buf, start = "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        if not buf:
            start = i
        if raw.endswith("\\"):
            buf += raw[:-1] + " "
            continue
        buf += raw
        out.append((start, buf))
        buf = ""
    if buf:
        out.append((start, buf))
    return out


def _systemd_conf(texts: Sequence[Tuple[str, str]], section: str) -> Dict[str, Tuple[str, str]]:
    """``key -> (value, where)`` for one section of systemd-style INI files applied in
    order, the later assignment winning (journald.conf(5), coredump.conf(5))."""
    out: Dict[str, Tuple[str, str]] = {}
    for where, text in texts:
        cur = None
        for n, line in _joined_lines(text):
            s = line.strip()
            if not s or s[0] in "#;":
                continue
            if s.startswith("[") and s.endswith("]"):
                cur = s[1:-1].strip()
                continue
            if cur != section or "=" not in s:
                continue
            k, v = s.split("=", 1)
            out[k.strip()] = (v.strip(), f"{where}:{n}")
    return out


def _systemd_conf_files(rd: Reader, main: str, dropin: str) -> List[Tuple[str, str]]:
    """The main file, then drop-ins from /etc, /run and /usr/lib in lexical order of their
    names, a name in /etc hiding the same name further down (systemd.unit(5))."""
    texts: List[Tuple[str, str]] = []
    t = rd.need(main)
    if t is not None:
        texts.append((main, t))
    chosen: Dict[str, str] = {}
    for base in ("/etc/systemd", "/run/systemd", "/usr/lib/systemd", "/lib/systemd"):
        for p in rd.glob(f"{base}/{dropin}", "*.conf"):
            chosen.setdefault(p.rsplit("/", 1)[1], p)
    for name in sorted(chosen):
        t = rd.need(chosen[name])
        if t is not None:
            texts.append((chosen[name], t))
    return texts


def _keyval(text: str, sep: str = "=", lower_keys: bool = True,
            comment: str = "#") -> Dict[str, Tuple[str, int]]:
    """``key = value`` files (pwquality.conf, faillock.conf, auditd.conf); last wins."""
    out: Dict[str, Tuple[str, int]] = {}
    for n, raw in enumerate(text.splitlines(), 1):
        s = _strip_comment(raw, comment)
        if not s:
            continue
        if sep in s:
            k, v = s.split(sep, 1)
            k, v = k.strip(), v.strip()
        else:
            k, v = s.strip(), ""
        if lower_keys:
            k = k.lower()
        out[k] = (v, n)
    return out


def _ws_keyval(text: str) -> Dict[str, Tuple[str, int]]:
    """``KEY value`` files (login.defs); the later definition wins, as getdef does."""
    out: Dict[str, Tuple[str, int]] = {}
    for n, raw in enumerate(text.splitlines(), 1):
        s = _strip_comment(raw)
        if not s:
            continue
        parts = s.split(None, 1)
        out[parts[0]] = ((parts[1].strip().strip('"') if len(parts) > 1 else ""), n)
    return out


def _int(v, default: Optional[int] = None) -> Optional[int]:
    try:
        return int(str(v).strip(), 0) if str(v).strip().lower().startswith("0x") \
            else int(str(v).strip())
    except (TypeError, ValueError):
        return default


def _mode_ok(mode: int, maximum: int) -> bool:
    return ((mode & 0o7777) & ~maximum) == 0


def _octal(mode: int) -> str:
    return "%04o" % (mode & 0o7777)


def _some(items: Sequence[str], n: int = 5) -> str:
    """A list rendered under a declared cap: "a, b, c and 7 more"."""
    items = list(items)
    if len(items) <= n:
        return ", ".join(items)
    return ", ".join(items[:n]) + f" and {len(items) - n} more"


_SSM = ("aws ssm send-command --document-name AWS-RunShellScript --instance-ids "
        "<INSTANCE_ID> --parameters ")


# ══════════════════════════════════════════════════════════════════════════════
# accounts: passwd, shadow, group, login.defs, /etc/shells
# ══════════════════════════════════════════════════════════════════════════════
@dataclass
class _Accounts:
    passwd: Optional[List[List[str]]]
    shadow: Optional[List[List[str]]]
    group: Optional[List[List[str]]]
    defs: Dict[str, Tuple[str, int]]
    shells: Optional[List[str]]           # valid login shells (nologin excluded)
    shells_raw: Optional[List[str]]
    notes: List[str]
    status: Dict[str, str] = field(default_factory=dict)

    @property
    def uid_min(self) -> int:
        return _int(self.defs.get("UID_MIN", ("1000", 0))[0], 1000) or 1000

    def why(self, path: str) -> str:
        """'is absent' or 'could not be read' — the two are different findings."""
        return "could not be read" if self.status.get(path) == UNREADABLE else "is absent"


def _colon_file(text: Optional[str], width: int, notes: List[str],
                what: str) -> Optional[List[List[str]]]:
    if text is None:
        return None
    out: List[List[str]] = []
    nis = 0
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s[0] in "+-":
            nis += 1
            continue
        parts = raw.split(":")
        parts += [""] * (width - len(parts))
        out.append(parts)
    if nis:
        notes.append(f"{what} has {nis} NIS compatibility entr{'y' if nis == 1 else 'ies'} "
                     f"('+'/'-'). The accounts they import are not on this disk and were "
                     f"not judged")
    return out


def _accounts(rd: Reader, ctx: "_Ctx") -> _Accounts:
    """The account files, each read once. A file that could not be read is None exactly
    as an absent one is, and ``status`` keeps them apart for the statements."""
    if ctx.accounts is None:
        notes: List[str] = []
        status: Dict[str, str] = {}

        def get(path: str) -> Optional[str]:
            st, t = rd.text(path)
            status[path] = st
            return t

        passwd = _colon_file(get("/etc/passwd"), 7, notes, "/etc/passwd")
        shadow = _colon_file(get("/etc/shadow"), 9, notes, "/etc/shadow")
        group = _colon_file(get("/etc/group"), 4, notes, "/etc/group")
        defs_t = get("/etc/login.defs")
        defs = _ws_keyval(defs_t) if defs_t is not None else {}
        sh = get("/etc/shells")
        shells_raw = None if sh is None else [
            s.strip() for s in sh.splitlines() if s.strip() and not s.strip().startswith("#")]
        shells = None if shells_raw is None else [
            s for s in shells_raw if not s.rstrip("/").endswith("nologin")]
        ctx.accounts = _Accounts(passwd, shadow, group, defs, shells, shells_raw, notes,
                                 status)
    return ctx.accounts


def _ne(acc: _Accounts, path: str) -> str:
    return f"not established: {path} {acc.why(path)}"


def _locked(pw: str) -> bool:
    return pw.startswith("!") or pw.startswith("*")


def _has_password(pw: str) -> bool:
    return bool(pw) and not _locked(pw)


# ══════════════════════════════════════════════════════════════════════════════
# the context a host is assessed in
# ══════════════════════════════════════════════════════════════════════════════
@dataclass
class _Ctx:
    now_epoch: int
    os_id: str
    versions: Dict[str, str]
    accounts: Optional[_Accounts] = None
    grub: Optional[Tuple[str, Optional[List[List[str]]], str]] = None
    sysctl: Optional[Tuple[Dict[str, Tuple[str, str]], Dict[str, Tuple[str, str]]]] = None
    walk: Optional[Tuple[Optional[List[Tuple[str, object]]], bool]] = None
    sudo: Optional[dict] = None
    audit_conf: Optional[Dict[str, Tuple[str, int]]] = None

    def version(self, pkg: str) -> Optional[str]:
        return self.versions.get(pkg)


def _vercmp(a: str, b: str) -> int:
    """rpm-style comparison of two upstream versions ('1.8.23' vs '1.9.14')."""
    try:
        from engine.aws_sidescan import rpm_vercmp_str
        return rpm_vercmp_str(a, b)
    except Exception:                                      # pragma: no cover - defensive
        pa = [int(x) for x in re.findall(r"\d+", a)]
        pb = [int(x) for x in re.findall(r"\d+", b)]
        return (pa > pb) - (pa < pb)


# ══════════════════════════════════════════════════════════════════════════════
# AL2-FS-01 — the SSH daemon
# ══════════════════════════════════════════════════════════════════════════════
#: Keywords that ACCUMULATE across lines rather than taking the first value
#: (sshd_config(5): AllowUsers/DenyUsers/... "multiple ... directives").
_SSHD_ACCUM = {"allowusers", "allowgroups", "denyusers", "denygroups", "hostkey",
               "listenaddress", "port", "acceptenv", "include"}
_SSHD_MAX_DEPTH = 16                      # OpenSSH's SERVCONF_MAX_DEPTH


@dataclass
class SshdConfig:
    globals: Dict[str, Tuple[List[str], str]] = field(default_factory=dict)
    accum: Dict[str, List[Tuple[List[str], str]]] = field(default_factory=dict)
    matches: List[Tuple[str, Dict[str, Tuple[List[str], str]]]] = field(default_factory=list)
    files: List[str] = field(default_factory=list)
    problems: List[str] = field(default_factory=list)
    unreadable: List[str] = field(default_factory=list)

    def value(self, kw: str) -> Optional[Tuple[List[str], str]]:
        """What every connection gets unless an EARLIER specific Match block applies to
        it: the first 'Match all' block that sets ``kw`` (sshd takes the first matching
        block's value, and 'all' matches every connection), else the global value."""
        k = kw.lower()
        for crit, block in self.matches:
            if crit.strip().lower() == "all" and k in block:
                args, where = block[k]
                return args, f"{where}, under Match all"
        return self.globals.get(k)

    def specific(self, kw: str) -> List[Tuple[str, Tuple[List[str], str]]]:
        """The conditional blocks that can give some connections a different ``kw``:
        those before the first 'Match all' that sets it (later ones are shadowed)."""
        k = kw.lower()
        out = []
        for crit, block in self.matches:
            if crit.strip().lower() == "all":
                if k in block:
                    break
                continue
            if k in block:
                out.append((crit, block[k]))
        return out


def _ssh_tokens(rest: str) -> List[str]:
    """OpenSSH's argv_split: whitespace-separated, double-quoted arguments may hold
    spaces, a backslash escapes the next quote, backslash or space, and an unquoted token
    beginning with '#' ends the line."""
    out: List[str] = []
    i, n = 0, len(rest)
    while i < n:
        while i < n and rest[i] in " \t":
            i += 1
        if i >= n:
            break
        if rest[i] == "#":
            break
        buf = []
        quoted = False
        while i < n:
            c = rest[i]
            if c == "\\" and i + 1 < n and rest[i + 1] in "\"'\\ ":
                buf.append(rest[i + 1])
                i += 2
                continue
            if c == '"':
                quoted = not quoted
                i += 1
                continue
            if not quoted and c in " \t":
                break
            buf.append(c)
            i += 1
        out.append("".join(buf))
    return out


_SSH_LINE = re.compile(r"^\s*([^\s=]+)\s*(?:=\s*)?(.*)$")


def parse_sshd(rd: Reader, path: str = "/etc/ssh/sshd_config") -> Optional[SshdConfig]:
    """The configuration sshd would build from ``path``, or None when it is absent.

    The semantics are sshd_config(5)'s, not grep's: keywords are case-insensitive; for
    most keywords the FIRST value obtained is used, so a later duplicate changes nothing;
    the access lists accumulate; ``Include`` reads its files (globs expanded, relative
    paths under /etc/ssh, in lexical order) in place, and the Match context in force
    before an Include is restored after it; lines after ``Match`` apply only to
    connections that match and are kept apart from the global values. Raises _Unread when
    the main file exists and cannot be read."""
    text = rd.need(path)
    if text is None:
        return None
    cfg = SshdConfig()
    _sshd_file(rd, cfg, path, text, None, 0, (path,))
    return cfg


def _sshd_file(rd: Reader, cfg: SshdConfig, path: str, text: str, outer: Optional[int],
               depth: int, stack: Tuple[str, ...]) -> None:
    """One file. ``outer`` is the Match block an enclosing Include sat in (None: global).
    A Match line here starts a new block — conditional on ``outer`` as well — that runs to
    the next Match or the end of THIS file; the caller's context resumes afterwards."""
    cfg.files.append(path)
    ctx = outer
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = _SSH_LINE.match(s)
        if not m:
            continue
        kw = m.group(1).lower()
        args = _ssh_tokens(m.group(2))
        where = f"{path}:{n}"
        if kw == "match":
            crit = " ".join(args) or "all"
            if outer is not None:
                crit = f"{cfg.matches[outer][0]} + {crit}"
            cfg.matches.append((crit, {}))
            ctx = len(cfg.matches) - 1
            continue
        if kw == "include":
            if depth + 1 > _SSHD_MAX_DEPTH:
                cfg.problems.append(f"{where}: Include nested beyond {_SSHD_MAX_DEPTH} "
                                    f"levels; sshd refuses such a configuration")
                continue
            for arg in args:
                full = arg if arg.startswith("/") else "/etc/ssh/" + arg
                d, base = full.rsplit("/", 1)
                if any(c in base for c in "*?["):
                    paths = rd.glob(d or "/", base)
                else:
                    paths = [full]
                for p in paths:
                    if p in stack:
                        cfg.problems.append(f"{where}: Include of {p} loops back on itself")
                        continue
                    st, t = rd.text(p)
                    if st == UNREADABLE:
                        cfg.problems.append(f"{where}: included {p} could not be read")
                        cfg.unreadable.append(p)
                        continue
                    if t is None:
                        continue
                    _sshd_file(rd, cfg, p, t, ctx, depth + 1, stack + (p,))
            continue
        if ctx is None:
            if kw in _SSHD_ACCUM:
                cfg.accum.setdefault(kw, []).append((args, where))
                cfg.globals.setdefault(kw, (args, where))
            elif kw not in cfg.globals:
                cfg.globals[kw] = (args, where)
        else:
            cfg.matches[ctx][1].setdefault(kw, (args, where))


_TIME_UNIT = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def _convtime(v: str) -> Optional[int]:
    """sshd_config(5) TIME FORMATS: 90, 1m30s, 2h."""
    v = v.strip().lower()
    if not v:
        return None
    total = 0
    for num, unit in re.findall(r"(\d+)([smhdw]?)", v):
        total += int(num) * _TIME_UNIT[unit]
    if not re.fullmatch(r"(\d+[smhdw]?)+", v):
        return None
    return total


_WEAK_CIPHERS = {"3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc",
                 "cast128-cbc", "arcfour", "arcfour128", "arcfour256",
                 "rijndael-cbc@lysator.liu.se"}
_REVIEW_CIPHERS = {"chacha20-poly1305@openssh.com"}
_WEAK_KEX = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
             "diffie-hellman-group-exchange-sha1"}
_WEAK_MACS = {"hmac-md5", "hmac-md5-96", "hmac-ripemd160", "hmac-sha1-96",
              "umac-64@openssh.com", "hmac-md5-etm@openssh.com",
              "hmac-md5-96-etm@openssh.com", "hmac-ripemd160-etm@openssh.com",
              "hmac-sha1-96-etm@openssh.com", "umac-64-etm@openssh.com",
              "umac-128-etm@openssh.com"}


def _algo_judge(weak: Set[str], review: Set[str], what: str):
    def judge(args: List[str]):
        raw = ",".join(args)
        mod = raw[:1] if raw[:1] in "+-^" else ""
        items = [a.strip().lower() for a in raw.lstrip("+-^").split(",") if a.strip()]
        bad = sorted(a for a in items if a in weak)
        if mod == "-":
            return None, (f"{what} removes {', '.join(items)} from OpenSSH's compiled-in "
                          f"default list, which depends on the OpenSSH version and was "
                          f"not read")
        if bad:
            return False, f"{what} include weak {', '.join(bad)}"
        if mod in "+^" and mod:
            return None, (f"{what} extends OpenSSH's compiled-in default list, which "
                          f"depends on the OpenSSH version and was not read")
        rev = sorted(a for a in items if a in review)
        if rev:
            return None, (f"{what} include {', '.join(rev)}. This is acceptable only on an "
                          f"OpenSSH build that has the CVE-2023-48795 (Terrapin) fix. That is "
                          f"not established from the disk")
        return True, f"{what} are {raw}"
    return judge


def _yes(args: List[str]) -> str:
    return (args[0] if args else "").lower()


def _is(kw: str, want: str):
    """A yes/no-style keyword that must equal ``want`` (sshd compares these values
    case-insensitively)."""
    def judge(a: List[str]):
        return _yes(a) == want, f"{kw} is {_yes(a)}"
    return judge


def _within(kw: str, lo: int, hi: int, time: bool = False):
    def judge(a: List[str]):
        raw = a[0] if a else ""
        v = _convtime(raw) if time else _int(raw)
        shown = f"{raw} ({v}s)" if time and v is not None else raw
        return v is not None and lo <= v <= hi, f"{kw} is {shown}"
    return judge


def _loglevel(a: List[str]):
    return _yes(a) in ("info", "verbose"), f"LogLevel is {a[0] if a else ''}"


#: rec -> (keyword, default or None when version-dependent, judge(args) -> (ok, why),
#:         the line the fix sets). Defaults are sshd_config(5)'s.
_SSHD_RULES: Dict[str, Tuple[str, Optional[str], Callable, str]] = {
    "5.2.6": ("Ciphers", None, _algo_judge(_WEAK_CIPHERS, _REVIEW_CIPHERS, "Ciphers"),
              "Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,"
              "aes192-ctr,aes128-ctr"),
    "5.2.8": ("DisableForwarding", "no", _is("DisableForwarding", "yes"),
              "DisableForwarding yes"),
    "5.2.9": ("GSSAPIAuthentication", "no", _is("GSSAPIAuthentication", "no"),
              "GSSAPIAuthentication no"),
    "5.2.10": ("HostbasedAuthentication", "no", _is("HostbasedAuthentication", "no"),
               "HostbasedAuthentication no"),
    "5.2.11": ("IgnoreRhosts", "yes", _is("IgnoreRhosts", "yes"), "IgnoreRhosts yes"),
    "5.2.12": ("KexAlgorithms", None, _algo_judge(_WEAK_KEX, set(), "KexAlgorithms"),
               "KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,"
               "ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,"
               "diffie-hellman-group-exchange-sha256"),
    "5.2.13": ("LoginGraceTime", "120", _within("LoginGraceTime", 1, 60, time=True),
               "LoginGraceTime 60"),
    "5.2.14": ("LogLevel", "INFO", _loglevel, "LogLevel VERBOSE"),
    "5.2.15": ("MACs", None, _algo_judge(_WEAK_MACS, set(), "MACs"),
               "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,"
               "hmac-sha2-512,hmac-sha2-256"),
    "5.2.16": ("MaxAuthTries", "6", _within("MaxAuthTries", 1, 4), "MaxAuthTries 4"),
    "5.2.17": ("MaxSessions", "10", _within("MaxSessions", 0, 10), "MaxSessions 10"),
    "5.2.18": ("MaxStartups", "10:30:100", lambda a: _maxstartups(a), "MaxStartups 10:30:60"),
    "5.2.19": ("PermitEmptyPasswords", "no", _is("PermitEmptyPasswords", "no"),
               "PermitEmptyPasswords no"),
    "5.2.20": ("PermitRootLogin", "prohibit-password", _is("PermitRootLogin", "no"),
               "PermitRootLogin no"),
    "5.2.21": ("PermitUserEnvironment", "no", _is("PermitUserEnvironment", "no"),
               "PermitUserEnvironment no"),
    "5.2.22": ("UsePAM", "no", _is("UsePAM", "yes"), "UsePAM yes"),
}


def _maxstartups(args: List[str]):
    raw = args[0] if args else ""
    parts = raw.split(":")
    try:
        if len(parts) == 1:
            start, rate, full = int(parts[0]), 100, int(parts[0])
        elif len(parts) == 3:
            start, rate, full = (int(p) for p in parts)
        else:
            return False, f"MaxStartups is {raw}, which sshd does not parse"
    except ValueError:
        return False, f"MaxStartups is {raw}, which sshd does not parse"
    ok = start <= 10 and rate <= 30 and full <= 60
    return ok, f"MaxStartups is {start}:{rate}:{full}"


def _sshd_fix(line: str) -> str:
    return (f"sed -i '1i {line}' /etc/ssh/sshd_config && sshd -t && systemctl reload sshd "
            f"(sshd uses the FIRST value it reads, so the line must precede any other)")


def _fam_sshd(rd: Reader, ctx: _Ctx) -> List[Decision]:
    recs = _span("5.2", 1, 22)
    try:
        cfg = parse_sshd(rd)
    except _Unread as e:
        return [Decision(r, FS01, WARN, f"not established: {e} exists and could not be "
                                        f"read") for r in recs]
    if cfg is None:
        there = rd.state("/usr/sbin/sshd")
        if there == OK:
            return [Decision(r, FS01, WARN, "not established: /usr/sbin/sshd is installed "
                                            "but /etc/ssh/sshd_config is absent") for r in recs]
        if there == UNREADABLE:
            return [Decision(r, FS01, WARN, "not established: /etc/ssh/sshd_config is absent "
                                            "and whether /usr/sbin/sshd is installed could not "
                                            "be read") for r in recs]
        return [Decision(r, FS01, NA, "openssh-server is not installed (no sshd binary and "
                                      "no sshd_config on disk)") for r in recs]
    out: List[Decision] = []
    out.extend(_sshd_modes(rd, cfg, ctx))
    if cfg.unreadable:
        # sshd keeps the FIRST value it reads: a file it includes that we could not read
        # may have set any keyword before the value we found, so nothing below is known.
        return out + [Decision(r, FS01, WARN, f"not established: sshd includes "
                                              f"{_some(cfg.unreadable)}, which could not be "
                                              f"read. Any keyword may be set there first")
                      for r in _span("5.2", 4, 22)]
    probs = ("; ".join(cfg.problems)) if cfg.problems else ""

    # 5.2.4 — at least one of the access lists, globally.
    lists = [k for k in ("allowusers", "allowgroups", "denyusers", "denygroups")
             if cfg.accum.get(k) or cfg.value(k)]
    if lists:
        out.append(Decision("5.2.4", FS01, PASS, "sshd restricts who may log in ("
                            + ", ".join(sorted(lists)) + ")"))
    else:
        out.append(Decision("5.2.4", FS01, FAIL,
                            "sshd sets none of AllowUsers, AllowGroups, DenyUsers or "
                            "DenyGroups. So every local account with a credential may log in "
                            "over SSH" + (f" ({probs})" if probs else ""),
                            _sshd_fix("AllowGroups <SSH_GROUP>")))
    out.append(_sshd_banner(rd, cfg, ctx))
    out.append(_sshd_clientalive(cfg))
    for rec, (kw, default, judge, fixline) in _SSHD_RULES.items():
        out.append(_sshd_rule(cfg, rec, kw, default, judge, fixline))
    return out


def _sshd_rule(cfg: SshdConfig, rec: str, kw: str, default: Optional[str],
               judge: Callable, fixline: str) -> Decision:
    got = cfg.value(kw)
    if got is not None:
        args, where = got
        ok, why = judge(args)
        src = f"{why} ({where})"
    elif default is not None:
        ok, why = judge([default])
        src = f"{kw} is not set, so sshd uses its documented default '{default}' ({why})"
    else:
        ok = None
        src = (f"{kw} is not set, so sshd uses OpenSSH's compiled-in default list. This "
               f"list has changed between releases and was not established from the disk")
    match_bad: List[str] = []
    for crit, mv in cfg.specific(kw):
        mok, mwhy = judge(mv[0])
        if mok is False:
            match_bad.append(f"{mwhy} under 'Match {crit}' ({mv[1]})")
    if ok is False:
        return Decision(rec, FS01, FAIL, src + ("; also " + "; ".join(match_bad)
                                                if match_bad else ""), _sshd_fix(fixline))
    if match_bad:
        return Decision(rec, FS01, FAIL,
                        f"the global setting passes ({src}) but " + "; ".join(match_bad)
                        + ". Connections matching that block get the weaker value",
                        f"edit the Match block named above to set {fixline}, then "
                        f"sshd -t && systemctl reload sshd")
    if ok is None:
        return Decision(rec, FS01, WARN, "not established: " + src)
    return Decision(rec, FS01, PASS, src)


def _sshd_clientalive(cfg: SshdConfig) -> Decision:
    iv = cfg.value("ClientAliveInterval")
    cm = cfg.value("ClientAliveCountMax")
    ivs = _convtime(iv[0][0]) if iv and iv[0] else 0
    cms = _int(cm[0][0]) if cm and cm[0] else 3
    bad = []
    if not ivs or ivs <= 0:
        bad.append("ClientAliveInterval is " + (f"{iv[0][0]} ({iv[1]})" if iv else
                                                "not set (default 0: never probes)"))
    if cms is None or cms <= 0:
        bad.append("ClientAliveCountMax is " + (f"{cm[0][0]} ({cm[1]})" if cm else "0"))
    for kw in ("clientaliveinterval", "clientalivecountmax"):
        for crit, v in cfg.specific(kw):
            val = _convtime(v[0][0]) if kw.endswith("interval") else _int(v[0][0] if
                                                                           v[0] else None)
            if not val or val <= 0:
                bad.append(f"{kw} is {v[0][0] if v[0] else ''} under 'Match {crit}' "
                           f"({v[1]})")
    if bad:
        return Decision("5.2.7", FS01, FAIL, "; ".join(bad) + ". An idle session is never "
                        "closed", _sshd_fix("ClientAliveInterval 15") + " ; "
                        + _sshd_fix("ClientAliveCountMax 3"))
    return Decision("5.2.7", FS01, PASS, f"ClientAliveInterval is {ivs}s and "
                                         f"ClientAliveCountMax is {cms}")


_OS_ESCAPES = re.compile(r"\\[mrsv]")


def _banner_problem(text: str, os_id: str) -> Optional[str]:
    found = sorted(set(_OS_ESCAPES.findall(text)))
    if found:
        return f"it carries the escape(s) {', '.join(found)}, which print the OS release"
    if os_id and re.search(re.escape(os_id), text, re.I):
        return f"it names the operating system ('{os_id}')"
    return None


def _sshd_banner(rd: Reader, cfg: SshdConfig, ctx: _Ctx) -> Decision:
    fix = (_sshd_fix("Banner /etc/issue.net") + " — and write the site's warning text, "
           "without OS details, to /etc/issue.net")
    v = cfg.value("Banner")
    if v is None or not v[0] or v[0][0].lower() == "none":
        return Decision("5.2.5", FS01, FAIL, "sshd shows no login banner (Banner is "
                        + (f"none at {v[1]}" if v else "not set; the default is none") + ")",
                        fix)
    path = v[0][0]
    st, text = rd.text(path)
    if st == UNREADABLE:
        return Decision("5.2.5", FS01, WARN, f"not established: the Banner file {path} could "
                                             f"not be read")
    if text is None:
        return Decision("5.2.5", FS01, FAIL, f"Banner names {path} ({v[1]}), which does not "
                                             f"exist, so no banner is shown", fix)
    prob = _banner_problem(text, ctx.os_id)
    if prob:
        return Decision("5.2.5", FS01, FAIL, f"the SSH banner {path} shows the platform: "
                                             f"{prob}", f"rewrite {path} without OS details")
    return Decision("5.2.5", FS01, PASS, f"sshd shows the banner {path} ({v[1]})")


def _group_gid(acc: Optional[_Accounts], name: str) -> Optional[int]:
    if acc is None or acc.group is None:
        return None
    for g in acc.group:
        if g[0] == name:
            return _int(g[2])
    return None


def _sshd_modes(rd: Reader, cfg: SshdConfig, ctx: _Ctx) -> List[Decision]:
    out: List[Decision] = []
    # 5.2.1 — the configuration files: 0600 or stricter, root:root.
    bad, nometa, unread = [], False, []
    for p in cfg.files:
        st, n = rd.node(p)
        if st == NOMETA:
            nometa = True
            break
        if st != OK:
            unread.append(p)
            continue
        if not _mode_ok(n.mode, 0o600) or n.uid != 0 or n.gid != 0:
            bad.append(f"{p} is {_octal(n.mode)} {n.uid}:{n.gid}")
    if nometa:
        out.append(Decision("5.2.1", FS01, WARN, "not established: this reader exposes no "
                                                  "file modes or owners"))
    elif bad:
        out.append(Decision("5.2.1", FS01, FAIL, "sshd configuration readable or owned beyond "
                            "root: " + _some(bad), "chown root:root /etc/ssh/sshd_config && "
                            "chmod 0600 /etc/ssh/sshd_config (and each file it Includes)"))
    elif unread:
        out.append(Decision("5.2.1", FS01, WARN, "not established: could not stat "
                            + _some(unread)))
    else:
        out.append(Decision("5.2.1", FS01, PASS, f"{len(cfg.files)} sshd configuration "
                                                 f"file(s) are 0600 or stricter, root:root"))
    names = rd.listdir("/etc/ssh") or []
    priv = [f"/etc/ssh/{n}" for n in names if fnmatch.fnmatchcase(n, "ssh_host_*_key")]
    pub = [f"/etc/ssh/{n}" for n in names if fnmatch.fnmatchcase(n, "ssh_host_*_key.pub")]
    ssh_keys_gid = _group_gid(_accounts(rd, ctx), "ssh_keys")
    for rec, files, kind in (("5.2.2", priv, "private"), ("5.2.3", pub, "public")):
        if not files:
            out.append(Decision(rec, FS01, NA, f"no SSH host {kind} keys on disk. They are "
                                               f"generated at first boot"))
            continue
        bad, unread, nometa = [], [], False
        for p in files:
            st, n = rd.node(p)
            if st == NOMETA:
                nometa = True
                break
            if st != OK:
                unread.append(p)
                continue
            if kind == "private":
                ok = n.uid == 0 and ((n.gid == 0 and _mode_ok(n.mode, 0o600)) or
                                     (ssh_keys_gid is not None and n.gid == ssh_keys_gid
                                      and _mode_ok(n.mode, 0o640)))
            else:
                ok = n.uid == 0 and n.gid == 0 and _mode_ok(n.mode, 0o644)
            if not ok:
                bad.append(f"{p} is {_octal(n.mode)} {n.uid}:{n.gid}")
        if nometa:
            out.append(Decision(rec, FS01, WARN, "not established: this reader exposes no "
                                                 "file modes or owners"))
        elif bad:
            fix = ("chown root:root /etc/ssh/ssh_host_*_key && chmod 0600 "
                   "/etc/ssh/ssh_host_*_key" if kind == "private" else
                   "chown root:root /etc/ssh/ssh_host_*_key.pub && chmod 0644 "
                   "/etc/ssh/ssh_host_*_key.pub")
            out.append(Decision(rec, FS01, FAIL, f"SSH host {kind} key(s) too open: "
                                + _some(bad), fix))
        elif unread:
            out.append(Decision(rec, FS01, WARN, "not established: could not stat "
                                + _some(unread)))
        else:
            out.append(Decision(rec, FS01, PASS, f"{len(files)} host {kind} key file(s) "
                                                 f"are owned by root and are not too open"))
    return out


# ══════════════════════════════════════════════════════════════════════════════
# AL2-FS-02 — kernel parameters and modules, as configured on disk
# ══════════════════════════════════════════════════════════════════════════════
#: systemd-sysctl's directories in precedence order (sysctl.d(5)): a file in an earlier
#: directory hides a file of the same NAME in a later one; all surviving files are then
#: applied in lexical order of their names, so the later name wins a contested key.
_SYSCTL_DIRS = ("/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d",
                "/usr/lib/sysctl.d", "/lib/sysctl.d")


def _sysctl_key(k: str) -> str:
    k = k.strip().lstrip("-").strip()
    first = re.search(r"[./]", k)
    if first and first.group(0) == "/":
        k = k.translate(str.maketrans("./", "/."))
    return k


def _sysctl_parse(text: str, where: str, into: Dict[str, Tuple[str, str]]) -> None:
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s[0] in "#;":
            continue
        if "=" not in s:
            continue
        k, v = s.split("=", 1)
        into[_sysctl_key(k)] = (v.strip(), f"{where}:{n}")


def sysctl_effective(rd: Reader) -> Tuple[Dict[str, Tuple[str, str]], Dict[str, Tuple[str, str]]]:
    """``(applied at boot, set only in an unlinked /etc/sysctl.conf)``.

    /etc/sysctl.conf is not one of systemd-sysctl's directories. Amazon Linux 2, like
    RHEL 7, links it in as /etc/sysctl.d/99-sysctl.conf; a value found there through the
    link is applied at boot. A value set ONLY in an unlinked /etc/sysctl.conf is applied
    by whatever runs ``sysctl -p`` — the second dict, which the checks report as not
    established rather than credit or fail."""
    chosen: Dict[str, str] = {}
    for d in _SYSCTL_DIRS:
        for p in rd.glob(d, "*.conf"):
            chosen.setdefault(p.rsplit("/", 1)[1], p)
    eff: Dict[str, Tuple[str, str]] = {}
    linked = False
    for name in sorted(chosen):
        p = chosen[name]
        link = rd.readlink(p) or ""
        if link.rstrip("/").endswith("sysctl.conf") and "sysctl.d" not in link:
            linked = True
        t = rd.need(p)
        if t is not None:
            _sysctl_parse(t, p, eff)
    loose: Dict[str, Tuple[str, str]] = {}
    if not linked:
        t = rd.need("/etc/sysctl.conf")
        if t is not None:
            tmp: Dict[str, Tuple[str, str]] = {}
            _sysctl_parse(t, "/etc/sysctl.conf", tmp)
            if "99-sysctl.conf" in chosen:
                # the link exists but this reader cannot resolve links (a test tree);
                # the file was read under its sysctl.d name already
                pass
            else:
                loose = {k: v for k, v in tmp.items() if k not in eff}
    return eff, loose


_SYSCTL_RULES: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "1.5.2": ("fs.protected_hardlinks", ("1",)),
    "1.5.3": ("fs.protected_symlinks", ("1",)),
    "1.5.4": ("fs.suid_dumpable", ("0",)),
    "1.5.5": ("kernel.dmesg_restrict", ("1",)),
    "1.5.6": ("kernel.kptr_restrict", ("1", "2")),
    "1.5.7": ("kernel.yama.ptrace_scope", ("1", "2", "3")),
    "1.5.8": ("kernel.randomize_va_space", ("2",)),
    "3.3.1.1": ("net.ipv4.ip_forward", ("0",)),
    "3.3.1.2": ("net.ipv4.conf.all.forwarding", ("0",)),
    "3.3.1.3": ("net.ipv4.conf.default.forwarding", ("0",)),
    "3.3.1.4": ("net.ipv4.conf.all.send_redirects", ("0",)),
    "3.3.1.5": ("net.ipv4.conf.default.send_redirects", ("0",)),
    "3.3.1.6": ("net.ipv4.icmp_ignore_bogus_error_responses", ("1",)),
    "3.3.1.7": ("net.ipv4.icmp_echo_ignore_broadcasts", ("1",)),
    "3.3.1.8": ("net.ipv4.conf.all.accept_redirects", ("0",)),
    "3.3.1.9": ("net.ipv4.conf.default.accept_redirects", ("0",)),
    "3.3.1.10": ("net.ipv4.conf.all.secure_redirects", ("0",)),
    "3.3.1.11": ("net.ipv4.conf.default.secure_redirects", ("0",)),
    "3.3.1.12": ("net.ipv4.conf.all.rp_filter", ("1",)),
    "3.3.1.13": ("net.ipv4.conf.default.rp_filter", ("1",)),
    "3.3.1.14": ("net.ipv4.conf.all.accept_source_route", ("0",)),
    "3.3.1.15": ("net.ipv4.conf.default.accept_source_route", ("0",)),
    "3.3.1.16": ("net.ipv4.conf.all.log_martians", ("1",)),
    "3.3.1.17": ("net.ipv4.conf.default.log_martians", ("1",)),
    "3.3.1.18": ("net.ipv4.tcp_syncookies", ("1",)),
    "3.3.2.1": ("net.ipv6.conf.all.forwarding", ("0",)),
    "3.3.2.2": ("net.ipv6.conf.default.forwarding", ("0",)),
    "3.3.2.3": ("net.ipv6.conf.all.accept_redirects", ("0",)),
    "3.3.2.4": ("net.ipv6.conf.default.accept_redirects", ("0",)),
    "3.3.2.5": ("net.ipv6.conf.all.accept_source_route", ("0",)),
    "3.3.2.6": ("net.ipv6.conf.default.accept_source_route", ("0",)),
    "3.3.2.7": ("net.ipv6.conf.all.accept_ra", ("0",)),
    "3.3.2.8": ("net.ipv6.conf.default.accept_ra", ("0",)),
}


def _sysctl_fix(key: str, val: str) -> str:
    return (f"printf '%s = %s\\n' {key} {val} >> /etc/sysctl.d/60-cis.conf && "
            f"sysctl -w {key}={val} (a later-named file in /etc/sysctl.d or /usr/lib/sysctl.d "
            f"that sets it differently must be changed too)")


def _grub(rd: Reader, ctx: _Ctx) -> Tuple[str, Optional[List[List[str]]], str]:
    """``(status, kernel argument lists, where)`` from the GRUB 2 configuration on this
    volume: one argument list per ``linux``/``linuxefi``/``linux16`` line."""
    if ctx.grub is None:
        res: Tuple[str, Optional[List[List[str]]], str] = (
            ABSENT, None, "no GRUB 2 configuration on this volume (a UEFI host keeps it on "
                          "the FAT EFI system partition, which the side-scan does not read)")
        for p in ("/boot/grub2/grub.cfg", "/boot/grub/grub.cfg", "/etc/grub2.cfg"):
            st, t = rd.text(p)
            if st == UNREADABLE:
                res = (UNREADABLE, None, f"{p} could not be read")
                continue
            if t is None:
                continue
            lines = []
            for raw in t.splitlines():
                tok = raw.strip().split()
                if tok and tok[0] in ("linux", "linux16", "linuxefi"):
                    lines.append(tok[2:])
            res = (OK, lines, p) if lines else (ABSENT, None, f"{p} has no kernel entries")
            break
        ctx.grub = res
    return ctx.grub


def _cmdline_value(args: List[str], name: str) -> Optional[str]:
    val = None
    for a in args:
        if a == name:
            val = ""
        elif a.startswith(name + "="):
            val = a.split("=", 1)[1]
    return val


def _ipv6_disabled(rd: Reader, ctx: _Ctx, eff: Dict[str, Tuple[str, str]]) -> Optional[str]:
    st, lines, where = _grub(rd, ctx)
    if st == OK and lines and all(_cmdline_value(a, "ipv6.disable") == "1" for a in lines):
        return f"every kernel entry in {where} boots with ipv6.disable=1"
    a = eff.get("net.ipv6.conf.all.disable_ipv6")
    d = eff.get("net.ipv6.conf.default.disable_ipv6")
    if a and d and a[0] == "1" and d[0] == "1":
        return f"IPv6 is disabled through sysctl ({a[1]}, {d[1]})"
    return None


def _fam_sysctl(rd: Reader, ctx: _Ctx) -> List[Decision]:
    try:
        eff, loose = sysctl_effective(rd)
    except _Unread as e:
        return [Decision(r, FS02, WARN, f"not established: {e} could not be read")
                for r in _SYSCTL_RULES]
    out: List[Decision] = []
    v6off = _ipv6_disabled(rd, ctx, eff)
    for rec, (key, ok_vals) in _SYSCTL_RULES.items():
        want = ok_vals[0]
        if rec.startswith("3.3.2.") and v6off:
            out.append(Decision(rec, FS02, NA, f"IPv6 is configured off: {v6off}"))
            continue
        got = eff.get(key)
        if got is None:
            if key in loose:
                out.append(Decision(rec, FS02, WARN,
                                    f"not established: {key} = {loose[key][0]} is set only in "
                                    f"/etc/sysctl.conf ({loose[key][1]}), which systemd-sysctl "
                                    f"does not read at boot unless /etc/sysctl.d links it"))
                continue
            out.append(Decision(rec, FS02, FAIL,
                                f"{key} is not configured on disk. No file that systemd-sysctl "
                                f"reads at boot sets it, and the benchmark requires a setting "
                                f"that stays after a reboot (the value the running kernel "
                                f"holds is not read by a snapshot)", _sysctl_fix(key, want)))
            continue
        val, where = got
        if val.strip() in ok_vals:
            out.append(Decision(rec, FS02, PASS, f"{key} = {val} configured on disk "
                                                 f"({where}), applied at next boot"))
        else:
            out.append(Decision(rec, FS02, FAIL, f"{key} = {val} configured on disk "
                                                 f"({where}). The benchmark requires "
                                                 f"{' or '.join(ok_vals)}",
                                _sysctl_fix(key, want)))
    return out


_MODPROBE_DIRS = ("/etc/modprobe.d", "/run/modprobe.d", "/usr/local/lib/modprobe.d",
                  "/usr/lib/modprobe.d", "/lib/modprobe.d")
_DENY_CMDS = {"/bin/false", "/bin/true", "/usr/bin/false", "/usr/bin/true"}

_MODULES: Dict[str, str] = {
    "1.1.1.1": "cramfs", "1.1.1.2": "hfs", "1.1.1.3": "hfsplus", "1.1.1.4": "overlay",
    "1.1.1.5": "squashfs", "1.1.1.6": "udf", "3.2.1": "can", "3.2.2": "sctp",
    "3.2.3": "tipc",
}


def _modname(n: str) -> str:
    return n.strip().replace("-", "_")


def _modprobe(rd: Reader):
    """``(install commands in read order, blacklisted names)`` as kmod reads them
    (modprobe.d(5)): files by NAME with /etc hiding /run hiding /usr/local/lib hiding
    /lib, applied in lexical order; for ``install`` the FIRST matching command is used."""
    chosen: Dict[str, str] = {}
    for d in _MODPROBE_DIRS:
        for p in rd.glob(d, "*.conf"):
            chosen.setdefault(p.rsplit("/", 1)[1], p)
    installs: List[Tuple[str, str, str]] = []
    black: Dict[str, str] = {}
    for name in sorted(chosen):
        p = chosen[name]
        t = rd.need(p)
        if t is None:
            continue
        for n, line in _joined_lines(t):
            s = _strip_comment(line)
            if not s:
                continue
            tok = s.split()
            if tok[0] == "install" and len(tok) >= 3:
                installs.append((_modname(tok[1]), " ".join(tok[2:]), f"{p}:{n}"))
            elif tok[0] == "blacklist" and len(tok) >= 2:
                black.setdefault(_modname(tok[1]), f"{p}:{n}")
    return installs, black


_KO = re.compile(r"(?:^|/)([^/:\s]+)\.ko(?:\.(?:xz|gz|zst))?$")


def _kernel_modules(rd: Reader):
    """``{kernel version: (status, loadable module names, built-in names)}``."""
    base = "/lib/modules"
    vers = rd.listdir(base)
    if vers is None:
        base = "/usr/lib/modules"
        vers = rd.listdir(base)
    out: Dict[str, Tuple[str, Set[str], Set[str]]] = {}
    for v in vers or []:
        st, dep = rd.text(f"{base}/{v}/modules.dep")
        if st != OK:
            out[v] = (st, set(), set())
            continue
        names: Set[str] = set()
        for line in dep.splitlines():
            m = _KO.search(line.split(":", 1)[0].strip())
            if m:
                names.add(_modname(m.group(1)))
        built: Set[str] = set()
        _st, bt = rd.text(f"{base}/{v}/modules.builtin")
        for line in (bt or "").splitlines():
            m = _KO.search(line.strip())
            if m:
                built.add(_modname(m.group(1)))
        out[v] = (OK, names, built)
    return out


def _fam_modules(rd: Reader, ctx: _Ctx) -> List[Decision]:
    try:
        installs, black = _modprobe(rd)
    except _Unread as e:
        return [Decision(r, FS02, WARN, f"not established: {e} could not be read")
                for r in _MODULES]
    kernels = _kernel_modules(rd)
    out: List[Decision] = []
    for rec, mod in _MODULES.items():
        cmd = next(((c, w) for pat, c, w in installs if fnmatch.fnmatchcase(mod, pat)), None)
        denied = bool(cmd) and (cmd[0].split() or [""])[0] in _DENY_CMDS
        bl = black.get(mod)
        fix = (f"printf 'install {mod} /bin/false\\nblacklist {mod}\\n' > "
               f"/etc/modprobe.d/{mod}.conf && modprobe -r {mod} 2>/dev/null; rmmod {mod} "
               f"2>/dev/null; true")
        present = sorted(v for v, (st, names, _b) in kernels.items() if mod in names)
        builtin = sorted(v for v, (st, _n, b) in kernels.items() if mod in b)
        unknown = sorted(v for v, (st, _n, _b) in kernels.items() if st != OK)
        if denied and bl:
            out.append(Decision(rec, FS02, PASS,
                                f"{mod} is configured on disk not to load. Its install "
                                f"command ({cmd[1]}) is '{cmd[0]}' and {bl} blacklists it "
                                f"(a snapshot does not show whether it is loaded right "
                                f"now)"))
            continue
        if builtin:
            out.append(Decision(rec, FS02, WARN,
                                f"not established: {mod} is compiled into kernel "
                                f"{_some(builtin, 3)} (modules.builtin), so no modprobe "
                                f"configuration can make it unavailable"))
            continue
        if present:
            missing = []
            if not denied:
                missing.append("no 'install " + mod + " /bin/false' (" +
                               (f"the first install command is '{cmd[0]}' at {cmd[1]}" if cmd
                                else "no install command") + ")")
            if not bl:
                missing.append(f"no 'blacklist {mod}'")
            out.append(Decision(rec, FS02, FAIL,
                                f"{mod} is a loadable module in kernel {_some(present, 3)}. "
                                f"The configuration on disk does not stop it from loading: "
                                + "; ".join(missing), fix))
            continue
        if unknown:
            out.append(Decision(rec, FS02, WARN,
                                f"not established: the module list of kernel "
                                f"{_some(unknown, 3)} (modules.dep) could not be read"))
            continue
        if not kernels:
            out.append(Decision(rec, FS02, WARN,
                                f"not established: no kernel modules directory on this "
                                f"volume, and {mod} is not denied in modprobe.d"))
            continue
        out.append(Decision(rec, FS02, PASS,
                            f"{mod} is not a module of any kernel installed on disk "
                            f"({_some(sorted(kernels), 3)}), so it cannot be loaded"))
    return out


# ══════════════════════════════════════════════════════════════════════════════
# AL2-FS-03 — mounts
# ══════════════════════════════════════════════════════════════════════════════
_FSTAB_ESC = re.compile(r"\\([0-7]{3})")

#: mount point -> (subsection, the options each later row asks for, in row order)
_MOUNTS: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "/tmp": ("1.1.2.1", ("nodev", "nosuid", "noexec")),
    "/dev/shm": ("1.1.2.2", ("nodev", "nosuid", "noexec")),
    "/home": ("1.1.2.3", ("nodev", "nosuid")),
    "/var": ("1.1.2.4", ("nodev", "nosuid")),
    "/var/tmp": ("1.1.2.5", ("nodev", "nosuid", "noexec")),
    "/var/log": ("1.1.2.6", ("nodev", "nosuid", "noexec")),
    "/var/log/audit": ("1.1.2.7", ("nodev", "nosuid", "noexec")),
}


def _fstab(text: str) -> Dict[str, Tuple[str, str, List[str], str]]:
    """mount point -> (spec, fstype, options, where); the last entry for a mount point
    is the one on top."""
    out: Dict[str, Tuple[str, str, List[str], str]] = {}
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        f = s.split()
        if len(f) < 2:
            continue
        mp = _FSTAB_ESC.sub(lambda m: chr(int(m.group(1), 8)), f[1])
        if mp != "/":
            mp = mp.rstrip("/")
        fstype = f[2] if len(f) > 2 else "auto"
        if fstype == "swap" or mp in ("none", "swap"):
            continue
        out[mp] = (f[0], fstype, (f[3] if len(f) > 3 else "defaults").split(","),
                   f"/etc/fstab:{n}")
    return out


def _opt_state(opts: Sequence[str]) -> Dict[str, bool]:
    """nodev/nosuid/noexec after every option is applied in order (mount(8)): a later
    'dev' undoes an earlier 'nodev'; 'defaults' resets all three; 'user' and 'users' imply
    all three; 'owner' and 'group' imply nodev and nosuid."""
    st = {"nodev": False, "nosuid": False, "noexec": False}
    for raw in opts:
        o = raw.strip().lower()
        if o in st:
            st[o] = True
        elif o in ("dev", "suid", "exec"):
            st["no" + o] = False
        elif o == "defaults":
            st = {k: False for k in st}
        elif o in ("user", "users"):
            st = {k: True for k in st}
        elif o in ("owner", "group"):
            st["nodev"] = st["nosuid"] = True
    return st


def _unit_escape(mp: str) -> str:
    return mp.strip("/").replace("-", "\\x2d").replace("/", "-") + ".mount"


_UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system",
              "/lib/systemd/system")


def _unit(rd: Reader, name: str) -> Tuple[str, Optional[str], Optional[str]]:
    """``(state, path, text)``: state is 'masked', 'found' or 'absent' — the first of
    /etc, /run, /usr/lib that holds the unit wins (systemd.unit(5))."""
    for d in _UNIT_DIRS:
        p = f"{d}/{name}"
        link = rd.readlink(p)
        if link is not None and link.rstrip() == "/dev/null":
            return "masked", p, None
        t = rd.need(p)
        if t is not None:
            return "found", p, t
    return "absent", None, None


def _unit_dropins(rd: Reader, name: str) -> List[Tuple[str, str]]:
    chosen: Dict[str, str] = {}
    for d in _UNIT_DIRS:
        for p in rd.glob(f"{d}/{name}.d", "*.conf"):
            chosen.setdefault(p.rsplit("/", 1)[1], p)
    out = []
    for n in sorted(chosen):
        t = rd.need(chosen[n])
        if t is not None:
            out.append((chosen[n], t))
    return out


def _unit_enabled(rd: Reader, name: str) -> Optional[str]:
    """The .wants/.requires directory under /etc/systemd/system that enables ``name``."""
    for d in rd.listdir("/etc/systemd/system") or []:
        if d.endswith((".wants", ".requires")):
            if name in (rd.listdir(f"/etc/systemd/system/{d}") or []):
                return f"/etc/systemd/system/{d}/{name}"
    return None


def _mount_config(rd: Reader, mp: str, fstab) -> Tuple[str, Optional[List[str]], str]:
    """How ``mp`` is configured to be mounted at boot: ``(kind, options, where)`` where
    kind is 'fstab', 'unit', 'systemd-builtin', 'masked' or 'none'."""
    unit = _unit_escape(mp)
    state, path, text = _unit(rd, unit)
    if state == "masked":
        return "masked", None, f"{path} masks it"
    if mp in fstab:
        spec, fstype, opts, where = fstab[mp]
        if any(o.strip().lower() == "noauto" for o in opts):
            return "none", None, f"{where} lists {mp} with noauto, so it is not mounted at boot"
        if state == "found" and path.startswith("/etc/systemd/system/"):
            # /etc/systemd/system/<unit> is loaded in place of the unit fstab-generator
            # writes, and the generator still pulls it in at boot: ITS options are mounted
            conf = _systemd_conf([(path, text)] + _unit_dropins(rd, unit), "Mount")
            uopts = conf.get("Options", ("defaults", path))[0].split(",")
            return "unit", uopts, f"{path} (it overrides {where})"
        dropins = _unit_dropins(rd, unit)
        if dropins:
            conf = _systemd_conf(dropins, "Mount")
            if "Options" in conf:
                return "unit", conf["Options"][0].split(","), \
                    f"{conf['Options'][1]} (a drop-in overriding {where})"
        return "fstab", opts, f"{where} ({fstype})"
    if state == "found":
        # a mount unit mounts at boot only when something wants it: an [Install]ed unit
        # that `systemctl enable` linked into a .wants directory
        enabled = _unit_enabled(rd, unit)
        if enabled:
            conf = _systemd_conf([(path, text)] + _unit_dropins(rd, unit), "Mount")
            opts = conf.get("Options", ("defaults", path))[0].split(",")
            return "unit", opts, f"{path}" + (f", enabled by {enabled}" if enabled else "")
    if mp == "/dev/shm":
        # systemd mounts the API filesystem itself: tmpfs, nosuid, nodev, no noexec
        return "systemd-builtin", ["nosuid", "nodev", "strictatime", "mode=1777"], \
            "systemd's built-in /dev/shm mount (no /etc/fstab entry overrides it)"
    return "none", None, "no /etc/fstab entry and no enabled mount unit"


def _fam_mounts(rd: Reader, ctx: _Ctx) -> List[Decision]:
    out: List[Decision] = []
    st, text = rd.text("/etc/fstab")
    recs_all = [r for r, (c, _) in DECIDES.items() if c == FS03]
    if st == UNREADABLE:
        return [Decision(r, FS03, WARN, "not established: /etc/fstab could not be read")
                for r in recs_all]
    fstab = _fstab(text or "")
    for mp, (sub, wants) in _MOUNTS.items():
        try:
            kind, opts, where = _mount_config(rd, mp, fstab)
        except _Unread as e:
            for i in range(1, len(wants) + 2):
                out.append(Decision(f"{sub}.{i}", FS03, WARN,
                                    f"not established: {e} could not be read"))
            continue
        first = f"{sub}.1"
        if kind in ("none", "masked"):
            fix = (f"add an /etc/fstab entry mounting {mp} on its own filesystem with "
                   f"{','.join(wants)} (for /tmp: systemctl unmask tmp.mount && systemctl "
                   f"enable tmp.mount), then mount it" if mp != "/dev/shm" else
                   "echo 'tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0' >> "
                   "/etc/fstab && mount -o remount /dev/shm")
            out.append(Decision(first, FS03, FAIL,
                                f"{mp} is not configured as a separate mount on disk ({where})",
                                fix))
            for i, opt in enumerate(wants, 2):
                out.append(Decision(f"{sub}.{i}", FS03, NA,
                                    f"{mp} is not a separate mount, so its {opt} option does "
                                    f"not apply (see {first})"))
            continue
        fstype = ""
        if kind == "fstab":
            fstype = fstab[mp][1]
        if mp == "/dev/shm" and kind == "fstab" and fstype != "tmpfs":
            out.append(Decision(first, FS03, FAIL, f"/dev/shm is configured on disk as {fstype}, "
                                                   f"not tmpfs ({where})",
                                "set the /dev/shm entry in /etc/fstab to type tmpfs"))
        else:
            out.append(Decision(first, FS03, PASS, f"{mp} is configured as a separate mount "
                                                   f"on disk: {where}"))
        state = _opt_state(opts or [])
        for i, opt in enumerate(wants, 2):
            rec = f"{sub}.{i}"
            if state[opt]:
                out.append(Decision(rec, FS03, PASS, f"{mp} is configured with {opt} on disk "
                                                     f"({where}), applied when it is next "
                                                     f"mounted"))
            else:
                fix = (f"add {opt} to the options of the {mp} entry in /etc/fstab, then "
                       f"mount -o remount,{opt} {mp}" if kind != "unit" else
                       f"add {opt} to Options= in the {mp} mount unit, then systemctl "
                       f"daemon-reload && mount -o remount,{opt} {mp}")
                if kind == "systemd-builtin":
                    fix = (f"echo 'tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0' >> "
                           f"/etc/fstab && mount -o remount,{opt} /dev/shm")
                out.append(Decision(rec, FS03, FAIL,
                                    f"{mp} is not configured with {opt} on disk ({where}: "
                                    f"options {','.join(opts or []) or 'defaults'})", fix))
    return out


# ══════════════════════════════════════════════════════════════════════════════
# AL2-FS-04 — authentication policy
# ══════════════════════════════════════════════════════════════════════════════
@dataclass
class _PamLine:
    type: str
    control: str
    module: str
    args: List[str]
    where: str


def _pam_stack(rd: Reader, name: str, depth: int = 0,
               seen: Tuple[str, ...] = ()) -> Optional[List[_PamLine]]:
    """The lines of /etc/pam.d/<name>, with ``include``/``substack`` followed (pam.d(5))."""
    path = f"/etc/pam.d/{name}"
    text = rd.need(path)
    if text is None:
        return None
    out: List[_PamLine] = []
    for n, line in _joined_lines(text):
        s = _strip_comment(line)
        if not s:
            continue
        m = re.match(r"^(-?)(\w+)\s+(\[[^\]]*\]|\S+)\s+(\S+)\s*(.*)$", s)
        if not m:
            continue
        typ, control, module, rest = m.group(2).lower(), m.group(3), m.group(4), m.group(5)
        if control in ("include", "substack"):
            if depth < 6 and module not in seen:
                sub = _pam_stack(rd, module, depth + 1, seen + (name,))
                if sub:
                    out.extend(x for x in sub if x.type == typ)
            continue
        args = re.findall(r"\[[^\]]*\]|\S+", rest)
        out.append(_PamLine(typ, control, module.rsplit("/", 1)[-1], args, f"{path}:{n}"))
    return out


def _arg(args: Sequence[str], name: str) -> Optional[str]:
    val = None
    for a in args:
        if a == name:
            val = ""
        elif a.startswith(name + "="):
            val = a.split("=", 1)[1]
    return val


_PAM_FILES = ("system-auth", "password-auth")


def _fam_auth(rd: Reader, ctx: _Ctx) -> List[Decision]:
    out: List[Decision] = []
    out.extend(_guard(lambda: _pam_family(rd, ctx), FS04,
                      ["5.4.2.1.1", "5.4.2.1.2", "5.4.2.1.3", "5.4.2.1.4", "5.4.2.2.1",
                       "5.4.2.2.2", "5.4.2.2.3", "5.4.2.2.5", "5.4.2.2.6"]
                      + _span("5.4.2.3", 1, 4) + _span("5.4.2.4", 1, 4)))
    out.extend(_guard(lambda: _logindefs_family(rd, ctx), FS04, _span("5.5.1", 1, 6)))
    out.extend(_guard(lambda: _sudo_family(rd, ctx), FS04, _span("5.3", 2, 6)))
    out.extend(_guard(lambda: [_su(rd, ctx)], FS04, ["5.3.7"]))
    out.extend(_guard(lambda: _shell_family(rd, ctx), FS04, ["5.5.2.6"] + _span("5.5.3", 1, 3)))
    return out


def _pam_family(rd: Reader, ctx: _Ctx) -> List[Decision]:
    stacks = {f: _pam_stack(rd, f) for f in _PAM_FILES}
    recs = ["5.4.2.1.1", "5.4.2.1.2", "5.4.2.1.3", "5.4.2.1.4", "5.4.2.2.1", "5.4.2.2.2",
            "5.4.2.2.3", "5.4.2.2.5", "5.4.2.2.6"] + _span("5.4.2.3", 1, 4) \
        + _span("5.4.2.4", 1, 4)
    missing = [f for f, s in stacks.items() if s is None]
    if missing:
        return [Decision(r, FS04, WARN, f"not established: /etc/pam.d/{missing[0]} is absent, "
                                        f"so the PAM stack this host authenticates through is "
                                        f"not on disk") for r in recs]
    out: List[Decision] = []

    def lines(mod: str, typ: Optional[str] = None) -> Dict[str, List[_PamLine]]:
        return {f: [l for l in s if l.module == mod and (typ is None or l.type == typ)]
                for f, s in stacks.items()}

    authcfg = ("authconfig --enablefaillock --update, or edit /etc/pam.d/system-auth and "
               "/etc/pam.d/password-auth")
    # ── faillock ──────────────────────────────────────────────────────────────
    fl = lines("pam_faillock.so")
    enabled = {f: (any(l.type == "auth" and "preauth" in l.args for l in ls)
                   and any(l.type == "auth" and "authfail" in l.args for l in ls)
                   and any(l.type == "account" for l in ls)) for f, ls in fl.items()}
    off = [f for f, ok in enabled.items() if not ok]
    if off:
        out.append(Decision("5.4.2.1.1", FS04, FAIL,
                            "pam_faillock is not enabled (preauth, authfail and account "
                            "lines) in /etc/pam.d/" + " and /etc/pam.d/".join(off)
                            + ", so repeated failed logins never lock an account",
                            authcfg))
    else:
        out.append(Decision("5.4.2.1.1", FS04, PASS, "pam_faillock is enabled in system-auth "
                                                     "and password-auth"))
    conf_t = rd.need("/etc/security/faillock.conf")
    conf = _keyval(conf_t) if conf_t is not None else {}

    def fl_value(key: str) -> Tuple[Optional[str], str]:
        for f in _PAM_FILES:
            for l in fl[f]:
                v = _arg(l.args, key)
                if v is not None:
                    return v, l.where
        if key in conf:
            return conf[key][0], f"/etc/security/faillock.conf:{conf[key][1]}"
        return None, ""

    for rec, key, default, judge, why in (
            ("5.4.2.1.2", "deny", "3", lambda v: v is not None and 1 <= v <= 5,
             "5 or fewer attempts (and not 0)"),
            ("5.4.2.1.3", "unlock_time", "600", lambda v: v is not None and (v == 0 or v >= 900),
             "0 (never auto-unlock) or 900 seconds or more")):
        if off:
            out.append(Decision(rec, FS04, FAIL, "no lockout is configured: pam_faillock is "
                                                 "not enabled (5.4.2.1.1)", authcfg))
            continue
        raw, where = fl_value(key)
        val = _int(raw if raw is not None else default)
        src = f"{key} = {raw} ({where})" if raw is not None else \
            f"{key} is not set, so pam_faillock uses its default {default}"
        if judge(val):
            out.append(Decision(rec, FS04, PASS, src))
        else:
            out.append(Decision(rec, FS04, FAIL, f"{src}. The benchmark requires {why}",
                                f"set {key} on the pam_faillock lines of system-auth and "
                                f"password-auth (or in /etc/security/faillock.conf)"))
    if off:
        out.append(Decision("5.4.2.1.4", FS04, FAIL, "no lockout is configured: pam_faillock "
                                                     "is not enabled (5.4.2.1.1)", authcfg))
    else:
        edr, where = fl_value("even_deny_root")
        rut, rwhere = fl_value("root_unlock_time")
        if edr is None:
            out.append(Decision("5.4.2.1.4", FS04, FAIL,
                                "even_deny_root is not set, so failed attempts against root "
                                "never lock it", "add even_deny_root to the pam_faillock lines "
                                "(or to /etc/security/faillock.conf)"))
        elif rut is not None and (_int(rut) or 0) < 60:
            out.append(Decision("5.4.2.1.4", FS04, FAIL,
                                f"root_unlock_time = {rut} ({rwhere}) is under 60 seconds",
                                "set root_unlock_time=60 or more"))
        else:
            out.append(Decision("5.4.2.1.4", FS04, PASS, f"even_deny_root is set ({where})"))

    # ── pwquality ─────────────────────────────────────────────────────────────
    pq = lines("pam_pwquality.so", "password")
    pq_off = [f for f, ls in pq.items() if not ls]
    if pq_off:
        out.append(Decision("5.4.2.2.1", FS04, FAIL,
                            "pam_pwquality is not in the password stack of /etc/pam.d/"
                            + " and /etc/pam.d/".join(pq_off) + ", so no password quality "
                            "rule is enforced", "authconfig --update with pam_pwquality, or "
                            "add 'password requisite pam_pwquality.so try_first_pass "
                            "local_users_only' to both files"))
    else:
        out.append(Decision("5.4.2.2.1", FS04, PASS, "pam_pwquality is in the password stack "
                                                     "of system-auth and password-auth"))
    pqconf: Dict[str, Tuple[str, str]] = {}
    t = rd.need("/etc/security/pwquality.conf")
    if t is not None:
        for k, (v, n) in _keyval(t).items():
            pqconf[k] = (v, f"/etc/security/pwquality.conf:{n}")
    for p in rd.glob("/etc/security/pwquality.conf.d", "*.conf"):
        t = rd.need(p)
        if t is not None:
            for k, (v, n) in _keyval(t).items():
                pqconf[k] = (v, f"{p}:{n}")

    def pq_value(key: str) -> Tuple[Optional[str], str]:
        for f in _PAM_FILES:
            for l in pq[f]:
                v = _arg(l.args, key)
                if v is not None:
                    return v, l.where
        if key in pqconf:
            return pqconf[key]
        return None, ""

    pqfix = "set {k} = {v} in /etc/security/pwquality.conf (and remove any {k}= argument " \
            "on the pam_pwquality lines that overrides it)"
    for rec, key, default, judge, need, fixval in (
            ("5.4.2.2.2", "difok", None, lambda v: v is not None and v >= 2, "2 or more", "2"),
            ("5.4.2.2.3", "minlen", "below 14 in every libpwquality release",
             lambda v: v is not None and v >= 14, "14 or more", "14"),
            ("5.4.2.2.5", "maxrepeat", "0 (no limit)",
             lambda v: v is not None and 1 <= v <= 3, "1 to 3", "3"),
            ("5.4.2.2.6", "dictcheck", "1 (on)", lambda v: v is None or v != 0, "not 0", "1")):
        if pq_off:
            out.append(Decision(rec, FS04, FAIL, "pam_pwquality is not enabled (5.4.2.2.1), "
                                                 "so this rule is not enforced",
                                pqfix.format(k=key, v=fixval)))
            continue
        raw, where = pq_value(key)
        if raw is not None:
            ok = judge(_int(raw))
            stmt = f"{key} = {raw} ({where})"
        elif key == "dictcheck":
            ok, stmt = True, "dictcheck is not set, so libpwquality's default (on) applies"
        elif key == "difok":
            out.append(Decision(rec, FS04, WARN,
                                "not established: difok is not set, and libpwquality's "
                                "built-in default has changed between releases"))
            continue
        else:
            ok, stmt = False, f"{key} is not set, so libpwquality's default ({default}) applies"
        if ok:
            out.append(Decision(rec, FS04, PASS, stmt))
        else:
            out.append(Decision(rec, FS04, FAIL, f"{stmt}. The benchmark requires {need}",
                                pqfix.format(k=key, v=fixval)))

    # ── pwhistory ─────────────────────────────────────────────────────────────
    ph = lines("pam_pwhistory.so", "password")
    ph_off = [f for f, ls in ph.items() if not ls]
    phfix = ("add 'password required pam_pwhistory.so remember=24 enforce_for_root "
             "try_first_pass use_authtok' before pam_unix.so in system-auth and password-auth")
    if ph_off:
        out.append(Decision("5.4.2.3.1", FS04, FAIL,
                            "pam_pwhistory is not in the password stack of /etc/pam.d/"
                            + " and /etc/pam.d/".join(ph_off) + ", so old passwords may be "
                            "reused", phfix))
    else:
        out.append(Decision("5.4.2.3.1", FS04, PASS, "pam_pwhistory is in the password stack "
                                                     "of system-auth and password-auth"))
    phconf_t = rd.need("/etc/security/pwhistory.conf")
    phconf = _keyval(phconf_t) if phconf_t is not None else {}

    def ph_value(key: str) -> Tuple[Optional[str], str]:
        for f in _PAM_FILES:
            for l in ph[f]:
                v = _arg(l.args, key)
                if v is not None:
                    return v, l.where
        if key in phconf:
            return phconf[key][0], f"/etc/security/pwhistory.conf:{phconf[key][1]}"
        return None, ""

    if ph_off:
        for rec in ("5.4.2.3.2", "5.4.2.3.3", "5.4.2.3.4"):
            out.append(Decision(rec, FS04, FAIL, "pam_pwhistory is not enabled (5.4.2.3.1)",
                                phfix))
    else:
        raw, where = ph_value("remember")
        val = _int(raw if raw is not None else "10")
        if val is not None and val >= 24:
            out.append(Decision("5.4.2.3.2", FS04, PASS, f"remember = {raw} ({where})"))
        else:
            out.append(Decision("5.4.2.3.2", FS04, FAIL,
                                (f"remember = {raw} ({where})" if raw is not None else
                                 "remember is not set, so pam_pwhistory keeps its default 10")
                                + ". The benchmark requires 24 or more", phfix))
        raw, where = ph_value("enforce_for_root")
        if raw is not None:
            out.append(Decision("5.4.2.3.3", FS04, PASS, f"enforce_for_root is set ({where})"))
        else:
            out.append(Decision("5.4.2.3.3", FS04, FAIL, "enforce_for_root is not set, so root "
                                                         "may reuse old passwords", phfix))
        noat = [l.where for f in _PAM_FILES for l in ph[f] if "use_authtok" not in l.args]
        if noat:
            out.append(Decision("5.4.2.3.4", FS04, FAIL,
                                "pam_pwhistory does not take use_authtok at " + _some(noat),
                                phfix))
        else:
            out.append(Decision("5.4.2.3.4", FS04, PASS, "pam_pwhistory takes use_authtok"))

    # ── pam_unix ──────────────────────────────────────────────────────────────
    ux = lines("pam_unix.so")
    allux = [l for f in _PAM_FILES for l in ux[f]]
    nullok = [l.where for l in allux if "nullok" in l.args]
    out.append(Decision("5.4.2.4.1", FS04, FAIL, "pam_unix accepts an empty password "
                        "(nullok) at " + _some(nullok), "sed -ri 's/\\s+nullok\\b//' "
                        "/etc/pam.d/system-auth /etc/pam.d/password-auth") if nullok else
               Decision("5.4.2.4.1", FS04, PASS, "no pam_unix line carries nullok"))
    rem = [l.where for l in allux if _arg(l.args, "remember") is not None]
    out.append(Decision("5.4.2.4.2", FS04, FAIL, "pam_unix keeps password history itself "
                        "(remember=) at " + _some(rem), "remove remember= from pam_unix and "
                        "use pam_pwhistory (5.4.2.3.x)") if rem else
               Decision("5.4.2.4.2", FS04, PASS, "no pam_unix line carries remember="))
    pw = [l for f in _PAM_FILES for l in ux[f] if l.type == "password"]
    nohash = [l.where for l in pw if not ({"sha512", "yescrypt"} & set(l.args))]
    if not pw:
        out.append(Decision("5.4.2.4.3", FS04, FAIL, "no pam_unix line in the password stack "
                            "names a hashing algorithm", "add sha512 to the 'password ... "
                            "pam_unix.so' lines of system-auth and password-auth"))
    elif nohash:
        out.append(Decision("5.4.2.4.3", FS04, FAIL, "the pam_unix password line names "
                            "neither sha512 nor yescrypt at " + _some(nohash),
                            "add sha512 to the 'password ... pam_unix.so' lines of "
                            "system-auth and password-auth"))
    else:
        out.append(Decision("5.4.2.4.3", FS04, PASS, "pam_unix hashes new passwords with "
                                                     "sha512 or yescrypt"))
    noat = [l.where for l in pw if "use_authtok" not in l.args]
    if not pw or noat:
        out.append(Decision("5.4.2.4.4", FS04, FAIL, "pam_unix in the password stack does not "
                            "take use_authtok" + (f" at {_some(noat)}" if noat else ""),
                            "add use_authtok to the 'password ... pam_unix.so' lines"))
    else:
        out.append(Decision("5.4.2.4.4", FS04, PASS, "pam_unix takes use_authtok"))
    return out


def _logindefs_family(rd: Reader, ctx: _Ctx) -> List[Decision]:
    acc = _accounts(rd, ctx)
    if acc.status.get("/etc/login.defs") == UNREADABLE:
        raise _Unread("/etc/login.defs")
    out: List[Decision] = []
    shadow = acc.shadow
    users = [s for s in (shadow or []) if _has_password(s[1])]

    def defs(key: str) -> Tuple[Optional[str], str]:
        v = acc.defs.get(key)
        return (v[0], f"/etc/login.defs:{v[1]}") if v else (None, "")

    for rec, key, field_ix, default, judge, need, fixval in (
            ("5.5.1.1", "PASS_MAX_DAYS", 4, "99999", lambda v: v is not None and 0 < v <= 365,
             "365 or less (and more than 0)", "365"),
            ("5.5.1.2", "PASS_MIN_DAYS", 3, "0", lambda v: v is not None and v >= 1,
             "1 or more", "1"),
            ("5.5.1.3", "PASS_WARN_AGE", 5, "7", lambda v: v is not None and v >= 7,
             "7 or more", "7")):
        raw, where = defs(key)
        val = _int(raw if raw is not None else default)
        problems = []
        if not judge(val):
            problems.append((f"{key} is {raw} ({where})" if raw is not None else
                             f"{key} is not set in /etc/login.defs (shadow-utils' default "
                             f"{default})") + f". The benchmark requires {need}")
        if shadow is None:
            problems.append(f"/etc/shadow {acc.why('/etc/shadow')}")
        else:
            bad = [u[0] for u in users if not judge(_int(u[field_ix]))]
            if bad:
                problems.append(f"{len(bad)} account(s) with a password have a value in "
                                f"/etc/shadow that does not comply: {_some(bad)}")
        if problems:
            out.append(Decision(rec, FS04, FAIL, "; ".join(problems),
                                f"sed -ri 's/^\\s*{key}\\s+.*/{key} {fixval}/' /etc/login.defs "
                                f"&& grep -q '^{key}' /etc/login.defs || echo '{key} {fixval}' "
                                f">> /etc/login.defs; then chage --{_CHAGE[key]} {fixval} "
                                f"<USER> for each existing account named"))
        else:
            out.append(Decision(rec, FS04, PASS, f"{key} = {val} and every account with a "
                                                 f"password complies"))
    raw, where = defs("ENCRYPT_METHOD")
    if raw is not None and raw.upper() in ("SHA512", "YESCRYPT"):
        out.append(Decision("5.5.1.4", FS04, PASS, f"ENCRYPT_METHOD is {raw} ({where})"))
    else:
        out.append(Decision("5.5.1.4", FS04, FAIL,
                            (f"ENCRYPT_METHOD is {raw} ({where})" if raw is not None else
                             "ENCRYPT_METHOD is not set, so shadow-utils falls back to DES or "
                             "MD5 (MD5_CRYPT_ENAB)") + ". The benchmark requires SHA512 or "
                                                       "YESCRYPT",
                            "sed -ri 's/^\\s*ENCRYPT_METHOD\\s+.*/ENCRYPT_METHOD SHA512/' "
                            "/etc/login.defs && grep -q '^ENCRYPT_METHOD' /etc/login.defs || "
                            "echo 'ENCRYPT_METHOD SHA512' >> /etc/login.defs"))
    ua = rd.need("/etc/default/useradd")
    inactive = None
    if ua is not None:
        kv = _keyval(ua, lower_keys=False)
        if "INACTIVE" in kv:
            inactive = (kv["INACTIVE"][0], f"/etc/default/useradd:{kv['INACTIVE'][1]}")
    problems = []
    iv = _int(inactive[0]) if inactive else -1
    if iv is None or not (0 <= iv <= 45):
        problems.append((f"INACTIVE is {inactive[0]} ({inactive[1]})" if inactive else
                         "INACTIVE is not set in /etc/default/useradd (default -1: never)")
                        + ". The benchmark requires 45 days or less")
    if shadow is not None:
        bad = [u[0] for u in users if not (0 <= (_int(u[6], -1) if u[6] else -1) <= 45)]
        if bad:
            problems.append(f"{len(bad)} account(s) with a password never lock after expiry "
                            f"or wait more than 45 days: {_some(bad)}")
    if problems:
        out.append(Decision("5.5.1.5", FS04, FAIL, "; ".join(problems),
                            "useradd -D -f 45 && chage --inactive 45 <USER> for each account "
                            "named"))
    else:
        out.append(Decision("5.5.1.5", FS04, PASS, f"INACTIVE is {iv} and every account with a "
                                                   f"password complies"))
    if shadow is None:
        out.append(Decision("5.5.1.6", FS04, WARN, _ne(acc, "/etc/shadow")))
    else:
        today = ctx.now_epoch // 86400
        future = [u[0] for u in shadow if u[2].strip().isdigit() and int(u[2]) > today]
        if future:
            out.append(Decision("5.5.1.6", FS04, FAIL,
                                f"{len(future)} account(s) record a last password change in "
                                f"the future. This stops password ageing from working: "
                                f"{_some(future)}",
                                "passwd --expire <USER> (or chage -d $(date +%Y-%m-%d) <USER>) "
                                "for each account named, then investigate the clock"))
        else:
            out.append(Decision("5.5.1.6", FS04, PASS, "no account records a last password "
                                                       "change after the scan date"))
    return out


_CHAGE = {"PASS_MAX_DAYS": "maxdays", "PASS_MIN_DAYS": "mindays", "PASS_WARN_AGE": "warndays"}


def _sudoers(rd: Reader, ctx: _Ctx) -> Optional[dict]:
    """Every sudoers line in the order sudo reads them (sudoers(5)): /etc/sudoers, and
    each ``#include``/``@include`` file or ``#includedir``/``@includedir`` directory in
    place — a directory's files in lexical order, skipping names ending in '~' or
    containing '.'. Returns None when /etc/sudoers is absent."""
    if ctx.sudo is not None:
        return ctx.sudo
    lines: List[Tuple[str, str]] = []
    files: List[str] = []

    def read(path: str, depth: int) -> None:
        t = rd.need(path)
        if t is None:
            return
        files.append(path)
        for n, line in _joined_lines(t):
            s = line.strip()
            m = re.match(r"^[#@](include|includedir)\s+(\S+)", s)
            if m:
                target = m.group(2)
                if not target.startswith("/"):
                    target = path.rsplit("/", 1)[0] + "/" + target
                if depth > 8:
                    continue
                if m.group(1) == "include":
                    read(target, depth + 1)
                else:
                    for name in rd.listdir(target) or []:
                        if name.endswith("~") or "." in name:
                            continue
                        read(f"{target}/{name}", depth + 1)
                continue
            if not s or s.startswith("#"):
                continue
            lines.append((f"{path}:{n}", s))

    if rd.need("/etc/sudoers") is None:
        ctx.sudo = {"absent": True}
        return ctx.sudo
    read("/etc/sudoers", 0)
    defaults: Dict[str, Tuple[str, str]] = {}
    for where, s in lines:
        m = re.match(r"^Defaults\s+(.*)$", s)
        if not m:
            continue
        for param in _split_params(m.group(1)):
            p = param.strip()
            if not p:
                continue
            if p.startswith("!"):
                defaults[p[1:].strip()] = ("!", where)
            elif "=" in p:
                k, v = p.split("=", 1)
                defaults[k.strip().rstrip("+-")] = (v.strip().strip('"'), where)
            else:
                defaults[p] = ("", where)
    ctx.sudo = {"absent": False, "lines": lines, "defaults": defaults, "files": files}
    return ctx.sudo


def _split_params(s: str) -> List[str]:
    out, buf, q = [], "", False
    for c in s:
        if c == '"':
            q = not q
        if c == "," and not q:
            out.append(buf)
            buf = ""
            continue
        buf += c
    out.append(buf)
    return out


def _sudo_family(rd: Reader, ctx: _Ctx) -> List[Decision]:
    sd = _sudoers(rd, ctx)
    recs = _span("5.3", 2, 6)
    if sd.get("absent"):
        return [Decision(r, FS04, NA, "sudo is not configured on this host (/etc/sudoers is "
                                      "absent, and AL2-02 reports a missing sudo package)")
                for r in recs]
    d = sd["defaults"]
    out: List[Decision] = []
    v = d.get("use_pty")
    visudo = "echo 'Defaults use_pty' > /etc/sudoers.d/01-cis && chmod 0440 " \
             "/etc/sudoers.d/01-cis && visudo -c"
    if v and v[0] == "":
        out.append(Decision("5.3.2", FS04, PASS, f"Defaults use_pty ({v[1]})"))
    elif v and v[0] == "!":
        out.append(Decision("5.3.2", FS04, FAIL, f"Defaults !use_pty ({v[1]}) runs sudo "
                                                 f"commands on the user's own terminal",
                            f"remove the !use_pty at {v[1]}, then {visudo}"))
    else:
        ver = ctx.version("sudo")
        if ver is None:
            out.append(Decision("5.3.2", FS04, WARN,
                                "not established: use_pty is not set, and sudo enables it by "
                                "default only from 1.9.14 (Amazon Linux 2 ships 1.8). The "
                                "installed sudo version was not read"))
        elif _vercmp(ver, "1.9.14") >= 0:
            out.append(Decision("5.3.2", FS04, PASS, f"use_pty is not set and sudo {ver} "
                                                     f"enables it by default"))
        else:
            out.append(Decision("5.3.2", FS04, FAIL, f"use_pty is not set and sudo {ver} "
                                                     f"leaves it off by default", visudo))
    lf = d.get("logfile")
    if lf and lf[0] not in ("", "!"):
        out.append(Decision("5.3.3", FS04, PASS, f"sudo logs to {lf[0]} ({lf[1]})"))
    else:
        out.append(Decision("5.3.3", FS04, FAIL, "sudo writes no log file of its own (Defaults "
                                                 "logfile is not set)",
                            "echo 'Defaults logfile=\"/var/log/sudo.log\"' > "
                            "/etc/sudoers.d/01-cis-log && chmod 0440 /etc/sudoers.d/01-cis-log "
                            "&& visudo -c"))
    nop = [w for w, s in sd["lines"] if not s.startswith("Defaults") and "NOPASSWD" in s]
    out.append(Decision("5.3.4", FS04, FAIL, f"sudo grants commands without a password "
                        f"(NOPASSWD) at {_some(nop)}", "remove NOPASSWD: from each line named "
                        "(cloud-init writes one for the default user in "
                        "/etc/sudoers.d/90-cloud-init-users), then visudo -c") if nop else
               Decision("5.3.4", FS04, PASS, "no sudoers line grants NOPASSWD"))
    noauth = [w for w, s in sd["lines"] if re.search(r"!\s*authenticate\b", s)]
    out.append(Decision("5.3.5", FS04, FAIL, "re-authentication is disabled (!authenticate) at "
                        + _some(noauth), "remove !authenticate from each line named, then "
                        "visudo -c") if noauth else
               Decision("5.3.5", FS04, PASS, "no sudoers line disables authentication"))
    tt = d.get("timestamp_timeout")
    if tt is None:
        out.append(Decision("5.3.6", FS04, PASS, "timestamp_timeout is not set, so sudo's "
                                                 "default of 5 minutes applies"))
    else:
        val = _int(tt[0])
        if val is not None and 0 <= val <= 15:
            out.append(Decision("5.3.6", FS04, PASS, f"timestamp_timeout = {tt[0]} ({tt[1]})"))
        else:
            out.append(Decision("5.3.6", FS04, FAIL, f"timestamp_timeout = {tt[0]} ({tt[1]}). "
                                                     f"The benchmark requires 15 minutes or "
                                                     f"less, and never -1",
                                f"set Defaults timestamp_timeout=15 at {tt[1]}, then visudo -c"))
    return out


def _su(rd: Reader, ctx: _Ctx) -> Decision:
    stack = _pam_stack(rd, "su")
    fix = ("groupadd sugroup && sed -i '/pam_rootok.so/a auth required pam_wheel.so use_uid "
           "group=sugroup' /etc/pam.d/su (after pam_rootok, so root itself is unaffected; keep "
           "sugroup empty)")
    if stack is None:
        return Decision("5.3.7", FS04, WARN, "not established: /etc/pam.d/su is absent")
    wheel = [l for l in stack if l.module == "pam_wheel.so" and l.type == "auth"
             and l.control in ("required", "requisite")]
    if not wheel:
        return Decision("5.3.7", FS04, FAIL, "su is not restricted: /etc/pam.d/su requires no "
                                             "pam_wheel group membership", fix)
    l = wheel[0]
    grp = _arg(l.args, "group")
    if "use_uid" not in l.args or not grp:
        return Decision("5.3.7", FS04, FAIL, f"pam_wheel at {l.where} does not name an explicit "
                                             f"group with use_uid", fix)
    acc = _accounts(rd, ctx)
    if acc.group is None:
        return Decision("5.3.7", FS04, WARN, _ne(acc, "/etc/group"))
    entry = next((g for g in acc.group if g[0] == grp), None)
    if entry is None:
        return Decision("5.3.7", FS04, FAIL, f"pam_wheel names group {grp}, which does not "
                                             f"exist", fix)
    members = [m for m in entry[3].strip().split(",") if m]
    if members:
        return Decision("5.3.7", FS04, FAIL, f"the su group {grp} has members "
                                             f"({_some(members)}). The benchmark says it must be "
                                             f"empty",
                        f"gpasswd -M '' {grp}")
    return Decision("5.3.7", FS04, PASS, f"su requires membership of the empty group {grp} "
                                         f"({l.where})")


def _shell_files(rd: Reader) -> List[str]:
    return ["/etc/profile", "/etc/bashrc"] + rd.glob("/etc/profile.d", "*.sh")


_UMASK = re.compile(r"^\s*umask\s+(?:-S\s+)?([0-7]{3,4})\b", re.M)


def _umask_ok(v: str) -> bool:
    return (int(v, 8) & 0o027) == 0o027


def _shell_family(rd: Reader, ctx: _Ctx) -> List[Decision]:
    out: List[Decision] = []
    acc = _accounts(rd, ctx)
    if acc.shells_raw is None:
        out.append(Decision("5.5.3.1", FS04, WARN, _ne(acc, "/etc/shells")))
    else:
        nl = [s for s in acc.shells_raw if s.rstrip("/").endswith("nologin")]
        out.append(Decision("5.5.3.1", FS04, FAIL, f"/etc/shells lists {_some(nl)}, which "
                            f"makes nologin count as a login shell",
                            "sed -ri '/nologin\\s*$/d' /etc/shells") if nl else
                   Decision("5.5.3.1", FS04, PASS, "/etc/shells lists no nologin shell"))
    # 5.5.3.2 — TMOUT
    good, bad = [], []
    for p in _shell_files(rd):
        t = rd.need(p)
        if t is None:
            continue
        body = "\n".join(l for l in t.splitlines() if not l.strip().startswith("#"))
        for m in re.finditer(r"\bTMOUT=(\d+)", body):
            val = int(m.group(1))
            ro = re.search(r"\breadonly\b[^\n;]*\bTMOUT\b", body) or \
                re.search(r"\b(declare|typeset)\s+-\w*r\w*\s+TMOUT\b", body)
            ex = re.search(r"\bexport\b[^\n;]*\bTMOUT\b", body) or \
                re.search(r"\b(declare|typeset)\s+-\w*x\w*\s+TMOUT\b", body)
            if 0 < val <= 900 and ro and ex:
                good.append(f"{p} (TMOUT={val})")
            else:
                bad.append(f"{p} sets TMOUT={val}" + ("" if ro else " without readonly")
                           + ("" if ex else " without export"))
    tfix = ("printf 'TMOUT=900\\nreadonly TMOUT\\nexport TMOUT\\n' > /etc/profile.d/cis-tmout.sh "
            "(and remove any other TMOUT setting)")
    if bad:
        out.append(Decision("5.5.3.2", FS04, FAIL, "; ".join(bad), tfix))
    elif not good:
        out.append(Decision("5.5.3.2", FS04, FAIL, "no shell start-up file sets a readonly, "
                                                   "exported TMOUT, so idle shells never time "
                                                   "out", tfix))
    else:
        out.append(Decision("5.5.3.2", FS04, PASS, "idle shells time out: " + _some(good)))
    # 5.5.3.3 — default umask
    good, bad = [], []
    for p in _shell_files(rd):
        t = rd.need(p)
        if t is None:
            continue
        body = "\n".join(l for l in t.splitlines() if not l.strip().startswith("#"))
        for m in _UMASK.finditer(body):
            (good if _umask_ok(m.group(1)) else bad).append(f"{p}: umask {m.group(1)}")
    um = acc.defs.get("UMASK")
    if um:
        (good if re.fullmatch(r"[0-7]{3,4}", um[0]) and _umask_ok(um[0]) else bad).append(
            f"/etc/login.defs:{um[1]}: UMASK {um[0]}")
    for f in ("postlogin", "system-auth", "password-auth"):
        st = None
        try:
            st = _pam_stack(rd, f)
        except _Unread:
            st = None
        for l in st or []:
            if l.module == "pam_umask.so":
                v = _arg(l.args, "umask")
                if v:
                    (good if _umask_ok(v) else bad).append(f"{l.where}: pam_umask umask={v}")
    ufix = ("sed -ri 's/^(\\s*)umask\\s+[0-7]+/\\1umask 027/' /etc/profile /etc/bashrc "
            "/etc/profile.d/*.sh && sed -ri 's/^\\s*UMASK\\s+.*/UMASK 027/' /etc/login.defs")
    if bad:
        out.append(Decision("5.5.3.3", FS04, FAIL, "a default umask less restrictive than 027 "
                            "is set: " + _some(bad), ufix))
    elif not good:
        out.append(Decision("5.5.3.3", FS04, FAIL, "no default umask of 027 or stricter is set "
                                                   "anywhere a login reads one", ufix))
    else:
        out.append(Decision("5.5.3.3", FS04, PASS, "default umask is 027 or stricter: "
                            + _some(good, 3)))
    # 5.5.2.6 — root's umask
    bad = []
    for p in ("/root/.bash_profile", "/root/.bashrc"):
        t = rd.need(p)
        if t is None:
            continue
        body = "\n".join(l for l in t.splitlines() if not l.strip().startswith("#"))
        for m in _UMASK.finditer(body):
            if not _umask_ok(m.group(1)):
                bad.append(f"{p}: umask {m.group(1)}")
    out.append(Decision("5.5.2.6", FS04, FAIL, "root's umask is less restrictive than 0027: "
                        + _some(bad), "sed -ri 's/^(\\s*)umask\\s+[0-7]+/\\1umask 0027/' "
                        "/root/.bash_profile /root/.bashrc") if bad else
               Decision("5.5.2.6", FS04, PASS, "root's start-up files set no umask weaker than "
                                               "0027"))
    return out


# ══════════════════════════════════════════════════════════════════════════════
# AL2-FS-05 — accounts
# ══════════════════════════════════════════════════════════════════════════════
def _fam_accounts(rd: Reader, ctx: _Ctx) -> List[Decision]:
    acc = _accounts(rd, ctx)
    recs = [r for r, (c, _) in DECIDES.items() if c == FS05]
    if acc.passwd is None:
        return [Decision(r, FS05, WARN, _ne(acc, "/etc/passwd")) for r in recs]
    out: List[Decision] = []
    pw = acc.passwd
    uid0 = [u[0] for u in pw if u[2].strip() == "0" and u[0] != "root"]
    out.append(Decision("5.5.2.1", FS05, FAIL, f"account(s) other than root have UID 0: "
                        f"{_some(uid0)}. Each one is root under another name",
                        "usermod -u <NEW_UID> <USER> for each account named (or userdel it)")
               if uid0 else Decision("5.5.2.1", FS05, PASS, "root is the only UID 0 account"))
    gid0 = [u[0] for u in pw if u[3].strip() == "0"
            and u[0] not in ("root", "sync", "shutdown", "halt", "operator")]
    out.append(Decision("5.5.2.2", FS05, FAIL, f"account(s) other than root have primary "
                        f"GID 0: {_some(gid0)}", "usermod -g <GROUP> <USER> for each account "
                        "named") if gid0 else
               Decision("5.5.2.2", FS05, PASS, "only root (and the halt/sync/shutdown/operator "
                                               "system accounts) have primary GID 0"))
    if acc.group is None:
        out.append(Decision("5.5.2.3", FS05, WARN, _ne(acc, "/etc/group")))
    else:
        g0 = [g[0] for g in acc.group if g[2].strip() == "0" and g[0] != "root"]
        out.append(Decision("5.5.2.3", FS05, FAIL, f"group(s) other than root have GID 0: "
                            f"{_some(g0)}", "groupmod -g <NEW_GID> <GROUP> for each group "
                            "named") if g0 else
                   Decision("5.5.2.3", FS05, PASS, "root is the only GID 0 group"))
    sh = {s[0]: s for s in acc.shadow} if acc.shadow is not None else None
    if sh is None:
        out.append(Decision("5.5.2.4", FS05, WARN, _ne(acc, "/etc/shadow")))
    elif "root" not in sh:
        out.append(Decision("5.5.2.4", FS05, WARN, "not established: root has no /etc/shadow "
                                                   "entry"))
    elif sh["root"][1] == "":
        out.append(Decision("5.5.2.4", FS05, FAIL, "root's password field is empty. Root has "
                                                   "no password at all",
                            "passwd root (set one), or usermod -L root to lock it"))
    else:
        state = "locked" if _locked(sh["root"][1]) else "set"
        out.append(Decision("5.5.2.4", FS05, PASS, f"root's password is {state}"))
    if acc.shells is None:
        for r in ("5.5.2.7", "5.5.2.8"):
            out.append(Decision(r, FS05, WARN, _ne(acc, "/etc/shells") + ", so "
                                               "which shells are valid login shells is unknown"))
    else:
        valid = set(acc.shells)
        uid_min = acc.uid_min
        sysbad = []
        for u in pw:
            uid = _int(u[2])
            if u[0] in ("root", "halt", "sync", "shutdown", "nfsnobody") or uid is None:
                continue
            if (uid < uid_min or uid == 65534) and u[6].strip() in valid:
                sysbad.append(f"{u[0]} ({u[6].strip()})")
        out.append(Decision("5.5.2.7", FS05, FAIL, f"system account(s) have a valid login "
                            f"shell: {_some(sysbad)}", "usermod -s $(command -v nologin) <USER> "
                            "for each account named") if sysbad else
                   Decision("5.5.2.7", FS05, PASS, "no system account has a valid login shell"))
        if sh is None:
            out.append(Decision("5.5.2.8", FS05, WARN, f"not established: /etc/shadow "
                                                       f"{acc.why('/etc/shadow')}"))
        else:
            unl = [u[0] for u in pw if u[0] != "root" and u[6].strip() not in valid
                   and u[0] in sh and not _locked(sh[u[0]][1])]
            out.append(Decision("5.5.2.8", FS05, FAIL, f"account(s) without a valid login "
                                f"shell are not locked: {_some(unl)}", "usermod -L <USER> for "
                                "each account named") if unl else
                       Decision("5.5.2.8", FS05, PASS, "every account without a valid login "
                                                       "shell is locked"))
    # 7.2.x
    unsh = [u[0] for u in pw if u[1] != "x"]
    out.append(Decision("7.2.1", FS05, FAIL, f"account(s) do not use a shadowed password "
                        f"(their /etc/passwd password field is not 'x'): {_some(unsh)}",
                        "pwconv") if unsh else
               Decision("7.2.1", FS05, PASS, "every account uses a shadowed password"))
    if sh is None:
        out.append(Decision("7.2.2", FS05, WARN, _ne(acc, "/etc/shadow")))
    else:
        empty = [s[0] for s in acc.shadow if s[1] == ""]
        out.append(Decision("7.2.2", FS05, FAIL, f"account(s) have an EMPTY password field and "
                            f"log in without one: {_some(empty)}", "passwd -l <USER> for each "
                            "account named, then set a password if it is needed") if empty else
                   Decision("7.2.2", FS05, PASS, "no /etc/shadow password field is empty"))
    if acc.group is None:
        for r in ("7.2.3", "7.2.5", "7.2.7"):
            out.append(Decision(r, FS05, WARN, _ne(acc, "/etc/group")))
    else:
        gids = {g[2].strip() for g in acc.group}
        orphan = [f"{u[0]} (GID {u[3]})" for u in pw if u[3].strip() not in gids]
        out.append(Decision("7.2.3", FS05, FAIL, f"account(s) name a primary group that "
                            f"/etc/group does not define: {_some(orphan)}",
                            "groupadd -g <GID> <GROUP>, or usermod -g <GROUP> <USER>")
                   if orphan else
                   Decision("7.2.3", FS05, PASS, "every primary group exists in /etc/group"))
        out.append(_dups("7.2.5", [g[2].strip() for g in acc.group], "GID",
                         "groupmod -g <NEW_GID> <GROUP>"))
        out.append(_dups("7.2.7", [g[0] for g in acc.group], "group name",
                         "groupmod -n <NEW_NAME> <GROUP>"))
    out.append(_dups("7.2.4", [u[2].strip() for u in pw], "UID", "usermod -u <NEW_UID> <USER>"))
    out.append(_dups("7.2.6", [u[0] for u in pw], "user name", "usermod -l <NEW_NAME> <USER>"))
    out.extend(_homes(rd, ctx, acc))
    return out


def _dups(rec: str, values: List[str], what: str, fix: str) -> Decision:
    seen: Dict[str, int] = {}
    for v in values:
        seen[v] = seen.get(v, 0) + 1
    d = sorted(v for v, c in seen.items() if c > 1)
    if d:
        return Decision(rec, FS05, FAIL, f"duplicate {what}(s): {_some(d)}", fix)
    return Decision(rec, FS05, PASS, f"no duplicate {what}s")


def _interactive(acc: _Accounts) -> List[List[str]]:
    valid = set(acc.shells or [])
    out = []
    for u in acc.passwd or []:
        uid = _int(u[2])
        if uid is None or u[0] == "root":
            continue
        if uid >= acc.uid_min and uid != 65534 and u[6].strip() in valid:
            out.append(u)
    return out


def _homes(rd: Reader, ctx: _Ctx, acc: _Accounts) -> List[Decision]:
    if acc.shells is None:
        return [Decision(r, FS05, WARN, _ne(acc, "/etc/shells") + ", so which "
                                        "accounts are interactive is unknown")
                for r in ("7.2.8", "7.2.9")]
    users = _interactive(acc)
    if not users:
        return [Decision(r, FS05, NA, "no local interactive account") for r in ("7.2.8", "7.2.9")]
    gid_of = {u[0]: _int(u[3]) for u in users}
    bad_home, bad_dot, unread, nometa = [], [], [], False
    for u in users:
        name, uid, home = u[0], _int(u[2]), u[5].strip()
        st, n = rd.node(home)
        if st == NOMETA:
            nometa = True
            break
        if st == UNREADABLE:
            unread.append(home)
            continue
        if st == ABSENT or not n.is_dir:
            bad_home.append(f"{name}: {home} does not exist")
            continue
        if n.uid != uid or not _mode_ok(n.mode, 0o750):
            bad_home.append(f"{name}: {home} is {_octal(n.mode)} owned by {n.uid}")
        for entry in rd.listdir(home) or []:
            if not entry.startswith("."):
                continue
            p = f"{home.rstrip('/')}/{entry}"
            st2, f = rd.node(p, False)
            if st2 != OK or not f.is_reg:
                continue
            if entry in (".forward", ".rhosts"):
                bad_dot.append(f"{p} exists")
                continue
            limit = 0o600 if entry in (".netrc", ".bash_history") else 0o644
            if not _mode_ok(f.mode, limit) or f.uid != uid or f.gid != gid_of.get(name):
                bad_dot.append(f"{p} is {_octal(f.mode)} {f.uid}:{f.gid}")
    if nometa:
        return [Decision(r, FS05, WARN, "not established: this reader exposes no file modes or "
                                        "owners") for r in ("7.2.8", "7.2.9")]
    out = []
    if bad_home:
        out.append(Decision("7.2.8", FS05, FAIL, "local interactive home directories: "
                            + _some(bad_home), "chown <USER> <HOME> && chmod 0750 <HOME> for "
                            "each named (mkhomedir_helper <USER> where it is missing)"))
    elif unread:
        out.append(Decision("7.2.8", FS05, WARN, "not established: could not read "
                            + _some(unread)))
    else:
        out.append(Decision("7.2.8", FS05, PASS, f"{len(users)} interactive home "
                                                 f"director(ies) exist, owned by their user, "
                                                 f"0750 or stricter"))
    if bad_dot:
        out.append(Decision("7.2.9", FS05, FAIL, "dot files: " + _some(bad_dot),
                            "rm -f ~<USER>/.forward ~<USER>/.rhosts; chmod 0600 "
                            "~<USER>/.netrc ~<USER>/.bash_history; chmod go-w ~<USER>/.[!.]*; "
                            "chown <USER>:<GROUP> on each named"))
    elif unread:
        out.append(Decision("7.2.9", FS05, WARN, "not established: could not read "
                            + _some(unread)))
    else:
        out.append(Decision("7.2.9", FS05, PASS, "interactive users' dot files are owned by "
                                                 "them and are not too open"))
    return out


# ══════════════════════════════════════════════════════════════════════════════
# AL2-FS-06 — audit
# ══════════════════════════════════════════════════════════════════════════════
def _audit_conf(rd: Reader, ctx: _Ctx) -> Optional[Dict[str, Tuple[str, int]]]:
    if ctx.audit_conf is None:
        t = rd.need("/etc/audit/auditd.conf")
        ctx.audit_conf = {} if t is None else {k: (v.lower() if k != "log_file" else v, n)
                                               for k, (v, n) in _keyval(t).items()}
        ctx.audit_conf["__present__"] = ("1" if t is not None else "", 0)
    return ctx.audit_conf


@dataclass
class _AuditRule:
    kind: str                       # 'w' (watch) | 'a' (syscall) | 'ctl'
    where: str
    path: str = ""
    perms: str = ""
    actions: Tuple[str, ...] = ()
    syscalls: Set[str] = field(default_factory=set)
    fields: List[Tuple[str, str, str]] = field(default_factory=list)
    compare: List[Tuple[str, str, str]] = field(default_factory=list)
    opt: str = ""
    value: str = ""


_FIELD = re.compile(r"^([a-zA-Z0-9_]+)(!=|>=|<=|&=|=|>|<|&)(.*)$")


def _audit_rules(rd: Reader) -> Tuple[str, List[_AuditRule], str]:
    """The rules as ``augenrules`` would load them: every *.rules file in
    /etc/audit/rules.d in lexical order; /etc/audit/audit.rules when rules.d has none."""
    files = rd.glob("/etc/audit/rules.d", "*.rules")
    source = "/etc/audit/rules.d/*.rules"
    if not files:
        files = ["/etc/audit/audit.rules"]
        source = "/etc/audit/audit.rules"
    rules: List[_AuditRule] = []
    found = False
    for p in sorted(files):
        t = rd.need(p)
        if t is None:
            continue
        found = True
        for n, raw in enumerate(t.splitlines(), 1):
            s = _strip_comment(raw)
            if not s:
                continue
            tok = s.split()
            where = f"{p}:{n}"
            if tok[0] in ("-w", "-W"):
                r = _AuditRule("w", where)
                i = 0
                while i < len(tok):
                    if tok[i] in ("-w", "-W") and i + 1 < len(tok):
                        r.path = tok[i + 1].rstrip("/") or "/"
                        i += 2
                    elif tok[i] == "-p" and i + 1 < len(tok):
                        r.perms = tok[i + 1]
                        i += 2
                    else:
                        i += 1
                if tok[0] == "-w":
                    rules.append(r)
                continue
            if tok[0] in ("-a", "-A"):
                r = _AuditRule("a", where)
                i = 0
                while i < len(tok):
                    t0 = tok[i]
                    nxt = tok[i + 1] if i + 1 < len(tok) else ""
                    if t0 in ("-a", "-A"):
                        r.actions = tuple(sorted(x.strip().lower() for x in nxt.split(",")))
                        i += 2
                    elif t0 == "-S":
                        r.syscalls.update(x for x in nxt.split(",") if x)
                        i += 2
                    elif t0 == "-F":
                        m = _FIELD.match(nxt)
                        if m:
                            r.fields.append((m.group(1).lower(), m.group(2), m.group(3)))
                        i += 2
                    elif t0 == "-C":
                        m = _FIELD.match(nxt)
                        if m:
                            r.compare.append((m.group(1).lower(), m.group(2),
                                              m.group(3).lower()))
                        i += 2
                    else:
                        i += 1
                rules.append(r)
                continue
            if tok[0] in ("-e", "-c", "-b", "-f", "-D", "-r", "--backlog_wait_time"):
                rules.append(_AuditRule("ctl", where, opt=tok[0],
                                        value=tok[1] if len(tok) > 1 else ""))
    return (OK if found else ABSENT), rules, source


def _field(r: _AuditRule, name: str) -> List[Tuple[str, str]]:
    return [(op, v) for f, op, v in r.fields if f == name]


def _arch(r: _AuditRule) -> str:
    a = _field(r, "arch")
    return a[0][1] if a else "b64"


def _auid_min_ok(r: _AuditRule, uid_min: int) -> bool:
    for op, v in _field(r, "auid"):
        n = _int(v)
        if n is None:
            continue
        if op == ">=" and n <= uid_min:
            return True
        if op == ">" and n < uid_min:
            return True
    return False


def _auid_unset(r: _AuditRule) -> bool:
    return any(op == "!=" and v.lower() in ("unset", "-1", "4294967295")
               for op, v in _field(r, "auid"))


def _always_exit(r: _AuditRule) -> bool:
    return set(r.actions) == {"always", "exit"}


def _watched(rules: List[_AuditRule], path: str, perms: str = "wa") -> bool:
    alts = {path.rstrip("/")}
    if path.startswith("/var/run/"):
        alts.add("/run/" + path[len("/var/run/"):])
    for r in rules:
        if r.kind == "w" and r.path in alts and set(perms) <= set(r.perms or "rwxa"):
            return True
        if r.kind == "a" and _always_exit(r):
            p = [v.rstrip("/") for op, v in _field(r, "path") + _field(r, "dir") if op == "="]
            pr = [v for op, v in _field(r, "perm") if op == "="]
            if any(x in alts for x in p) and pr and set(perms) <= set(pr[0]):
                return True
    return False


def _syscalls_covered(rules: List[_AuditRule], arch: str, need: Set[str],
                      pred: Callable[[_AuditRule], bool]) -> Set[str]:
    got: Set[str] = set()
    for r in rules:
        if r.kind == "a" and _always_exit(r) and _arch(r) == arch and pred(r):
            got |= r.syscalls
    return need - got


def _exec_watched(rules: List[_AuditRule], path: str, uid_min: int) -> bool:
    for r in rules:
        if r.kind == "a" and _always_exit(r):
            if ("=", path) in _field(r, "path") and any(op == "=" and "x" in v
                                                        for op, v in _field(r, "perm")) \
                    and _auid_min_ok(r, uid_min) and _auid_unset(r):
                return True
    return False


def _fam_audit(rd: Reader, ctx: _Ctx) -> List[Decision]:
    out: List[Decision] = []
    out.extend(_guard(lambda: _audit_boot(rd, ctx), FS06, ["6.2.1.2", "6.2.1.3"]))
    out.extend(_guard(lambda: _audit_conf_family(rd, ctx), FS06, _span("6.2.2", 2, 4)))
    out.extend(_guard(lambda: _audit_rules_family(rd, ctx), FS06, _span("6.2.3", 1, 21)))
    out.extend(_guard(lambda: _audit_modes(rd, ctx), FS06, _span("6.2.4", 1, 10)))
    out.extend(_guard(lambda: [_aide(rd, ctx)], FS06, ["6.3.3"]))
    return out


def _audit_boot(rd: Reader, ctx: _Ctx) -> List[Decision]:
    st, lines, where = _grub(rd, ctx)
    gfix = ("grubby --update-kernel ALL --args '{a}' (or add {a} to GRUB_CMDLINE_LINUX in "
            "/etc/default/grub and run grub2-mkconfig -o /boot/grub2/grub.cfg)")
    if st != OK:
        return [Decision(r, FS06, WARN, f"not established: {where}")
                for r in ("6.2.1.2", "6.2.1.3")]
    out = []
    miss = [i for i, a in enumerate(lines, 1) if _cmdline_value(a, "audit") != "1"]
    out.append(Decision("6.2.1.2", FS06, FAIL, f"{len(miss)} of {len(lines)} kernel entries in "
                        f"{where} boot without audit=1, so processes started before auditd "
                        f"are never audited", gfix.format(a="audit=1")) if miss else
               Decision("6.2.1.2", FS06, PASS, f"every kernel entry in {where} boots with "
                                               f"audit=1"))
    low = []
    for i, a in enumerate(lines, 1):
        v = _int(_cmdline_value(a, "audit_backlog_limit"))
        if v is None or v < 8192:
            low.append(i)
    out.append(Decision("6.2.1.3", FS06, FAIL, f"{len(low)} of {len(lines)} kernel entries in "
                        f"{where} set no audit_backlog_limit of 8192 or more",
                        gfix.format(a="audit_backlog_limit=8192")) if low else
               Decision("6.2.1.3", FS06, PASS, f"every kernel entry in {where} sets "
                                               f"audit_backlog_limit 8192 or more"))
    return out


def _audit_conf_family(rd: Reader, ctx: _Ctx) -> List[Decision]:
    conf = _audit_conf(rd, ctx)
    recs = _span("6.2.2", 2, 4)
    if not conf.get("__present__", ("",))[0]:
        return [Decision(r, FS06, NA, "auditd is not configured on this host "
                                      "(/etc/audit/auditd.conf is absent, and AL2-02 reports a "
                                      "missing audit package)") for r in recs]

    def val(k: str, default: str) -> Tuple[str, str]:
        if k in conf:
            return conf[k][0], f"{k} = {conf[k][0]} (/etc/audit/auditd.conf:{conf[k][1]})"
        return default, f"{k} is not set (auditd's default {default})"

    sedfix = ("sed -ri 's/^\\s*{k}\\s*=.*/{k} = {v}/' /etc/audit/auditd.conf && grep -q "
              "'^{k}' /etc/audit/auditd.conf || echo '{k} = {v}' >> /etc/audit/auditd.conf; "
              "then service auditd restart")
    out = []
    v, s = val("max_log_file_action", "rotate")
    out.append(Decision("6.2.2.2", FS06, PASS, s) if v == "keep_logs" else
               Decision("6.2.2.2", FS06, FAIL, s + ". Old audit logs are deleted when the "
                                                  "file rotates",
                        sedfix.format(k="max_log_file_action", v="keep_logs")))
    probs, oks = [], []
    v, s = val("disk_full_action", "suspend")
    (oks if v in ("halt", "single") else probs).append(s)
    v, s = val("disk_error_action", "suspend")
    (oks if v in ("syslog", "single", "halt") else probs).append(s)
    out.append(Decision("6.2.2.3", FS06, FAIL, "; ".join(probs) + ". Auditing stops without "
                        "any warning when the disk fills or fails",
                        sedfix.format(k="disk_full_action", v="halt") + " ; "
                        + sedfix.format(k="disk_error_action", v="halt"))
               if probs else Decision("6.2.2.3", FS06, PASS, "; ".join(oks)))
    probs, oks = [], []
    v, s = val("space_left_action", "syslog")
    (oks if v in ("email", "exec", "single", "halt") else probs).append(s)
    v, s = val("admin_space_left_action", "suspend")
    (oks if v in ("single", "halt") else probs).append(s)
    out.append(Decision("6.2.2.4", FS06, FAIL, "; ".join(probs),
                        sedfix.format(k="space_left_action", v="email") + " ; "
                        + sedfix.format(k="admin_space_left_action", v="single"))
               if probs else Decision("6.2.2.4", FS06, PASS, "; ".join(oks)))
    return out


_B = ("b64", "b32")

#: rec -> list of requirements: ('w', path) | ('s', syscalls, extra predicate name)
_AUDIT_REQS: Dict[str, List[tuple]] = {
    "6.2.3.1": [("w", "/etc/sudoers"), ("w", "/etc/sudoers.d")],
    "6.2.3.2": [("s", {"execve"}, "euid")],
    "6.2.3.4": [("s", {"adjtimex", "settimeofday", "clock_settime"}, None),
                ("w", "/etc/localtime")],
    "6.2.3.5": [("s", {"sethostname", "setdomainname"}, None), ("w", "/etc/issue"),
                ("w", "/etc/issue.net"), ("w", "/etc/hosts"), ("w", "/etc/sysconfig/network"),
                ("w", "/etc/sysconfig/network-scripts")],
    "6.2.3.7": [("s", {"creat", "open", "openat", "truncate", "ftruncate"}, "eacces"),
                ("s", {"creat", "open", "openat", "truncate", "ftruncate"}, "eperm")],
    "6.2.3.8": [("w", "/etc/group"), ("w", "/etc/passwd"), ("w", "/etc/gshadow"),
                ("w", "/etc/shadow"), ("w", "/etc/security/opasswd")],
    "6.2.3.9": [("s", {"chmod", "fchmod", "fchmodat"}, "auid"),
                ("s", {"chown", "fchown", "lchown", "fchownat"}, "auid"),
                ("s", {"setxattr", "lsetxattr", "fsetxattr", "removexattr", "lremovexattr",
                       "fremovexattr"}, "auid")],
    "6.2.3.10": [("s", {"mount"}, "auid")],
    "6.2.3.11": [("w", "/var/run/utmp"), ("w", "/var/log/wtmp"), ("w", "/var/log/btmp")],
    "6.2.3.12": [("w", "/var/log/lastlog"), ("w", "/var/run/faillock")],
    "6.2.3.13": [("s", {"unlink", "unlinkat", "rename", "renameat"}, "auid")],
    "6.2.3.14": [("w", "/etc/selinux"), ("w", "/usr/share/selinux")],
    "6.2.3.15": [("x", "/usr/bin/chcon")],
    "6.2.3.16": [("x", "/usr/bin/setfacl")],
    "6.2.3.17": [("x", "/usr/bin/chacl")],
    "6.2.3.18": [("x", "/usr/sbin/usermod")],
    "6.2.3.19": [("s", {"init_module", "finit_module", "delete_module", "create_module",
                        "query_module"}, "auid"), ("x", "/usr/bin/kmod")],
}

_AUDIT_RULE_TEXT = {
    "6.2.3.1": "-w /etc/sudoers -p wa -k scope\n-w /etc/sudoers.d -p wa -k scope",
    "6.2.3.2": "-a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k "
               "user_emulation\n-a always,exit -F arch=b32 -C euid!=uid -F auid!=unset -S "
               "execve -k user_emulation",
    "6.2.3.4": "-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k "
               "time-change\n-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime "
               "-k time-change\n-w /etc/localtime -p wa -k time-change",
}


def _audit_fix(rec: str) -> str:
    body = _AUDIT_RULE_TEXT.get(rec)
    if body:
        args = " ".join(f"'{line}'" for line in body.splitlines())
        return (f"printf '%s\\n' {args} >> /etc/audit/rules.d/50-cis.rules && augenrules "
                f"--load (a reboot is needed while the rules are immutable, -e 2)")
    return (f"add the rules recommendation {rec} names to /etc/audit/rules.d/50-cis.rules "
            f"(each syscall rule for both arch=b64 and arch=b32, with -F auid>=<UID_MIN> -F "
            f"auid!=unset), then augenrules --load")


def _audit_rules_family(rd: Reader, ctx: _Ctx) -> List[Decision]:
    recs = _span("6.2.3", 1, 21)
    conf = _audit_conf(rd, ctx)
    st, rules, source = _audit_rules(rd)
    if st == ABSENT and not conf.get("__present__", ("",))[0]:
        return [Decision(r, FS06, NA, "auditd is not configured on this host (no rules and no "
                                      "auditd.conf, and AL2-02 reports a missing audit package)")
                for r in recs]
    acc = _accounts(rd, ctx)
    uid_min = acc.uid_min
    preds = {
        None: lambda r: True,
        "auid": lambda r: _auid_min_ok(r, uid_min) and _auid_unset(r),
        "euid": lambda r: _auid_unset(r) and any(
            {a, b} == {"euid", "uid"} and op == "!=" for a, op, b in r.compare),
        "eacces": lambda r: _auid_min_ok(r, uid_min) and _auid_unset(r) and any(
            op == "=" and v.upper() in ("-EACCES", "-13") for op, v in _field(r, "exit")),
        "eperm": lambda r: _auid_min_ok(r, uid_min) and _auid_unset(r) and any(
            op == "=" and v.upper() in ("-EPERM", "-1") for op, v in _field(r, "exit")),
    }
    claim = (f"in the rules configured on disk ({source}, and a snapshot does not show "
             f"which rules auditd has loaded)")
    out: List[Decision] = []
    for rec, reqs in _AUDIT_REQS.items():
        missing = []
        for req in reqs:
            if req[0] == "w":
                if not _watched(rules, req[1]):
                    missing.append(f"a write/attribute watch on {req[1]}")
            elif req[0] == "x":
                if not _exec_watched(rules, req[1], uid_min):
                    missing.append(f"an execution rule for {req[1]} (perm=x, "
                                   f"auid>={uid_min}, auid!=unset)")
            else:
                for arch in _B:
                    gap = _syscalls_covered(rules, arch, set(req[1]), preds[req[2]])
                    if gap:
                        missing.append(f"arch={arch} {','.join(sorted(gap))}"
                                       + ({"auid": f" with auid>={uid_min} and auid!=unset",
                                           "euid": " with euid!=uid and auid!=unset",
                                           "eacces": " failing with -EACCES",
                                           "eperm": " failing with -EPERM"}.get(req[2], "")))
        if missing:
            out.append(Decision(rec, FS06, FAIL, f"not audited {claim}: missing "
                                + _some(missing, 4), _audit_fix(rec)))
        else:
            out.append(Decision(rec, FS06, PASS, f"audited {claim}"))
    # 6.2.3.3 — the sudo log file
    sd = _sudoers(rd, ctx)
    lf = (sd.get("defaults") or {}).get("logfile") if sd and not sd.get("absent") else None
    if not lf or lf[0] in ("", "!"):
        out.append(Decision("6.2.3.3", FS06, FAIL, "no sudo log file is configured (5.3.3), so "
                                                   "there is no file to watch for tampering",
                            "configure Defaults logfile (5.3.3), then add -w <LOGFILE> -p wa -k "
                            "sudo_log_file to /etc/audit/rules.d/50-cis.rules && augenrules "
                            "--load"))
    elif _watched(rules, lf[0]):
        out.append(Decision("6.2.3.3", FS06, PASS, f"the sudo log {lf[0]} is watched {claim}"))
    else:
        out.append(Decision("6.2.3.3", FS06, FAIL, f"the sudo log {lf[0]} is not watched "
                                                   f"{claim}",
                            f"echo '-w {lf[0]} -p wa -k sudo_log_file' >> "
                            f"/etc/audit/rules.d/50-cis.rules && augenrules --load"))
    # 6.2.3.6 — privileged commands
    out.append(_privileged(rd, ctx, rules, uid_min, claim))
    # 6.2.3.20 / 6.2.3.21 — the control lines
    has_c = any(r.kind == "ctl" and r.opt == "-c" for r in rules)
    out.append(Decision("6.2.3.20", FS06, PASS, f"-c is set {claim}") if has_c else
               Decision("6.2.3.20", FS06, FAIL, f"-c is not set {claim}, so one bad rule stops "
                                                f"every rule after it from loading",
                        "echo '-c' > /etc/audit/rules.d/01-initialize.rules && augenrules "
                        "--load"))
    es = [r for r in rules if r.kind == "ctl" and r.opt == "-e"]
    if es and es[-1].value == "2":
        out.append(Decision("6.2.3.21", FS06, PASS, f"the last -e is 2 ({es[-1].where}) "
                                                    f"{claim}. The configuration cannot be "
                                                    f"changed once loaded"))
    else:
        out.append(Decision("6.2.3.21", FS06, FAIL,
                            ("the last -e is " + es[-1].value + f" ({es[-1].where})" if es else
                             "no -e 2 is set") + f" {claim}, so anyone with root can change or "
                                                  f"remove the rules without a reboot",
                            "echo '-e 2' > /etc/audit/rules.d/99-finalize.rules && augenrules "
                            "--load (takes effect at the next boot)"))
    return out


_WALK_SKIP = ("/proc", "/sys", "/dev", "/run", "/snap/")
#: The benchmark's own whole-tree audits exclude container-runtime trees: they hold other
#: images' filesystems, not this host's.
_WALK_CONTAINER = ("/containerd/", "/kubelet/pods/", "/kubelet/plugins/")


def _skipped(p: str) -> bool:
    return p.startswith(_WALK_SKIP) or any(c in p for c in _WALK_CONTAINER)


def _nosuid_mounts(rd: Reader) -> List[str]:
    """Mount points configured nosuid or noexec: a setuid file on one cannot run with
    privilege, and the benchmark's privileged-command audit skips those filesystems."""
    t = rd.text("/etc/fstab")[1] or ""
    out = []
    for mp, (_spec, _fstype, opts, _w) in _fstab(t).items():
        st = _opt_state(opts)
        if mp != "/" and (st["nosuid"] or st["noexec"]):
            out.append(mp.rstrip("/"))
    return out


def _walk(rd: Reader, ctx: _Ctx):
    if ctx.walk is None:
        ctx.walk = rd.walk_nodes("/")
    return ctx.walk


def _privileged(rd: Reader, ctx: _Ctx, rules: List[_AuditRule], uid_min: int,
                claim: str) -> Decision:
    entries, complete = _walk(rd, ctx)
    if entries is None:
        return Decision("6.2.3.6", FS06, WARN, "not established: finding setuid/setgid "
                                               "programs needs file modes, which this reader "
                                               "does not expose")
    off = _nosuid_mounts(rd)
    priv = sorted(p for p, n in entries
                  if not _skipped(p) and n.is_reg
                  and n.mode & (_stat.S_ISUID | _stat.S_ISGID)
                  and not any(p.startswith(m + "/") for m in off))
    missing = [p for p in priv if not _exec_watched(rules, p, uid_min)]
    if missing:
        return Decision("6.2.3.6", FS06, FAIL,
                        f"{len(missing)} of {len(priv)} setuid/setgid program(s) are not "
                        f"audited {claim}: {_some(missing)}",
                        "for f in <PATHS>; do echo \"-a always,exit -F path=$f -F perm=x -F "
                        f"auid>={uid_min} -F auid!=unset -k privileged\"; done >> "
                        "/etc/audit/rules.d/50-privileged.rules && augenrules --load")
    if not complete:
        return Decision("6.2.3.6", FS06, WARN, "not established: the filesystem walk was "
                                               "incomplete, so setuid/setgid programs may have "
                                               "been missed")
    return Decision("6.2.3.6", FS06, PASS, f"all {len(priv)} setuid/setgid program(s) are "
                                           f"audited {claim}")


def _perm_rows(rd: Reader, rec_mode: str, rec_owner: str, rec_group: str, paths: List[str],
               maxmode: int, groups: Set[int], what: str, fixes: Tuple[str, str, str],
               check: str) -> List[Decision]:
    bm, bo, bg, unread, seen = [], [], [], [], 0
    for p in paths:
        st, n = rd.node(p)
        if st == NOMETA:
            return [Decision(r, check, WARN, "not established: this reader exposes no file "
                                             "modes or owners")
                    for r in (rec_mode, rec_owner, rec_group) if r]
        if st == UNREADABLE:
            unread.append(p)
            continue
        if st != OK:
            continue
        seen += 1
        if not _mode_ok(n.mode, maxmode):
            bm.append(f"{p} ({_octal(n.mode)})")
        if n.uid != 0:
            bo.append(f"{p} (uid {n.uid})")
        if n.gid not in groups:
            bg.append(f"{p} (gid {n.gid})")
    out = []
    for rec, bad, desc, fix in ((rec_mode, bm, f"more permissive than {_octal(maxmode)}",
                                 fixes[0]),
                                (rec_owner, bo, "not owned by root", fixes[1]),
                                (rec_group, bg, "group-owned outside the allowed group(s)",
                                 fixes[2])):
        if not rec:
            continue
        if bad:
            out.append(Decision(rec, check, FAIL, f"{what} {desc}: {_some(bad)}", fix))
        elif unread:
            out.append(Decision(rec, check, WARN, "not established: could not stat "
                                + _some(unread)))
        elif not seen:
            out.append(Decision(rec, check, NA, f"no {what} on disk"))
        else:
            out.append(Decision(rec, check, PASS, f"{seen} {what}: none {desc}"))
    return out


def _audit_modes(rd: Reader, ctx: _Ctx) -> List[Decision]:
    conf = _audit_conf(rd, ctx)
    out: List[Decision] = []
    log_file = conf.get("log_file", ("/var/log/audit/audit.log", 0))[0]
    log_dir = log_file.rsplit("/", 1)[0] or "/"
    log_group = conf.get("log_group", ("root", 0))[0]
    acc = _accounts(rd, ctx)
    allowed = {0}
    if log_group not in ("root", "adm"):
        allowed_bad = True
    else:
        allowed_bad = False
        gid = _group_gid(acc, log_group)
        if gid is not None:
            allowed.add(gid)
    st, n = rd.node(log_dir)
    if st == NOMETA:
        return [Decision(r, FS06, WARN, "not established: this reader exposes no file modes or "
                                        "owners") for r in _span("6.2.4", 1, 10)]
    if st == UNREADABLE:
        out.append(Decision("6.2.4.1", FS06, WARN, f"not established: {log_dir} is not on this "
                                                   f"volume or could not be read"))
    elif st == ABSENT:
        out.append(Decision("6.2.4.1", FS06, NA, f"the audit log directory {log_dir} does not "
                                                 f"exist on disk"))
    elif not _mode_ok(n.mode, 0o750):
        out.append(Decision("6.2.4.1", FS06, FAIL, f"the audit log directory {log_dir} is "
                                                   f"{_octal(n.mode)}",
                            f"chmod g-w,o-rwx {log_dir}"))
    else:
        out.append(Decision("6.2.4.1", FS06, PASS, f"{log_dir} is {_octal(n.mode)}"))
    logs = []
    if st == OK:
        logs = [f"{log_dir}/{x}" for x in rd.listdir(log_dir) or []
                if x.startswith(log_file.rsplit("/", 1)[-1])]
    if st == UNREADABLE:
        for r in ("6.2.4.2", "6.2.4.3", "6.2.4.4"):
            out.append(Decision(r, FS06, WARN, f"not established: {log_dir} is not on this "
                                               f"volume or could not be read"))
    else:
        rows = _perm_rows(rd, "6.2.4.2", "6.2.4.3", "6.2.4.4", logs, 0o640, allowed,
                          "audit log file(s)",
                          (f"chmod u-x,g-wx,o-rwx {log_dir}/*", f"chown root {log_dir}/*",
                           f"chgrp root {log_dir}/* (or set log_group = adm in auditd.conf "
                           f"and chgrp adm)"), FS06)
        if allowed_bad:
            rows = [r if r.rec != "6.2.4.4" else
                    Decision("6.2.4.4", FS06, FAIL, f"auditd.conf sets log_group = {log_group}. "
                                                    f"The benchmark allows only root or adm",
                             "sed -ri 's/^\\s*log_group\\s*=.*/log_group = adm/' "
                             "/etc/audit/auditd.conf && chgrp adm /var/log/audit/*")
                    for r in rows]
        out.extend(rows)
    cfgs = (rd.glob("/etc/audit", "*.conf") + rd.glob("/etc/audit/rules.d", "*.rules")
            + [p for p in ("/etc/audit/audit.rules",) if rd.exists(p)])
    out.extend(_perm_rows(rd, "6.2.4.5", "6.2.4.6", "6.2.4.7", cfgs, 0o640, {0},
                          "audit configuration file(s)",
                          ("chmod u-x,g-wx,o-rwx /etc/audit/*.conf /etc/audit/rules.d/*.rules",
                           "chown root /etc/audit/*.conf /etc/audit/rules.d/*.rules",
                           "chgrp root /etc/audit/*.conf /etc/audit/rules.d/*.rules"), FS06))
    tools = [p for p in ("/sbin/auditctl", "/sbin/aureport", "/sbin/ausearch", "/sbin/autrace",
                         "/sbin/auditd", "/sbin/augenrules")]
    out.extend(_perm_rows(rd, "6.2.4.8", "6.2.4.9", "6.2.4.10", tools, 0o755, {0},
                          "audit tool(s)",
                          ("chmod go-w /sbin/auditctl /sbin/aureport /sbin/ausearch "
                           "/sbin/autrace /sbin/auditd /sbin/augenrules",
                           "chown root /sbin/auditctl /sbin/aureport /sbin/ausearch "
                           "/sbin/autrace /sbin/auditd /sbin/augenrules",
                           "chgrp root /sbin/auditctl /sbin/aureport /sbin/ausearch "
                           "/sbin/autrace /sbin/auditd /sbin/augenrules"), FS06))
    return out


_AIDE_ATTRS = {"p", "i", "n", "u", "g", "s", "b", "acl", "xattrs", "sha512"}


def _aide(rd: Reader, ctx: _Ctx) -> Decision:
    t = rd.need("/etc/aide.conf")
    if t is None:
        return Decision("6.3.3", FS06, NA, "AIDE is not configured on this host "
                                           "(/etc/aide.conf is absent, and AL2-02 reports a "
                                           "missing aide package)")
    groups: Dict[str, str] = {}
    rules: Dict[str, str] = {}
    for raw in t.splitlines():
        s = _strip_comment(raw)
        if not s or s.startswith("@@"):
            continue
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\S+)", s)
        if m:
            groups[m.group(1)] = m.group(2)
            continue
        m = re.match(r"^=?(/\S*)\s+(\S+)", s)
        if m:
            rules[m.group(1)] = m.group(2)

    def expand(expr: str, depth: int = 0) -> Set[str]:
        out: Set[str] = set()
        for part in re.split(r"[+]", expr):
            part = part.strip()
            if not part:
                continue
            if part in groups and depth < 8:
                out |= expand(groups[part], depth + 1)
            else:
                out.add(part)
        return out

    tools = ("auditctl", "auditd", "ausearch", "aureport", "autrace", "augenrules")
    missing = []
    for tool in tools:
        expr = rules.get(f"/sbin/{tool}") or rules.get(f"/usr/sbin/{tool}")
        if expr is None or not _AIDE_ATTRS <= expand(expr):
            missing.append(tool)
    if missing:
        return Decision("6.3.3", FS06, FAIL, f"AIDE does not protect the audit tool(s) "
                                             f"{', '.join(missing)} with "
                                             f"p+i+n+u+g+s+b+acl+xattrs+sha512",
                        "for t in auditctl auditd ausearch aureport autrace augenrules; do "
                        "echo \"/sbin/$t p+i+n+u+g+s+b+acl+xattrs+sha512\"; done >> "
                        "/etc/aide.conf && aide --init && mv /var/lib/aide/aide.db.new.gz "
                        "/var/lib/aide/aide.db.gz")
    return Decision("6.3.3", FS06, PASS, "AIDE protects all six audit tools")


# ══════════════════════════════════════════════════════════════════════════════
# AL2-FS-07 — logging
# ══════════════════════════════════════════════════════════════════════════════
def _rsyslog_text(rd: Reader) -> Optional[List[Tuple[str, str]]]:
    t = rd.need("/etc/rsyslog.conf")
    if t is None:
        return None
    out: List[Tuple[str, str]] = []

    def add(path: str, text: str, depth: int) -> None:
        text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
        body = "\n".join(l for l in text.splitlines() if not l.strip().startswith("#"))
        out.append((path, body))
        if depth > 4:
            return
        incs = re.findall(r"^\s*\$IncludeConfig\s+(\S+)", body, re.M)
        incs += re.findall(r'include\s*\(\s*file\s*=\s*"([^"]+)"', body)
        for inc in incs:
            d, base = inc.rsplit("/", 1) if "/" in inc else ("/etc", inc)
            if not base:                      # $IncludeConfig /etc/rsyslog.d/ : every file
                base = "*"
            for p in (rd.glob(d, base) if any(c in base for c in "*?[") else [inc]):
                if p.endswith("/"):
                    continue
                tt = rd.need(p)
                if tt is not None:
                    add(p, tt, depth + 1)

    add("/etc/rsyslog.conf", t, 0)
    return out


def _fam_logging(rd: Reader, ctx: _Ctx) -> List[Decision]:
    out: List[Decision] = []
    rs = _rsyslog_text(rd)
    jd = _systemd_conf(_systemd_conf_files(rd, "/etc/systemd/journald.conf",
                                           "journald.conf.d"), "Journal")
    jfix = ("mkdir -p /etc/systemd/journald.conf.d && printf '[Journal]\\n{k}={v}\\n' > "
            "/etc/systemd/journald.conf.d/60-cis-{k}.conf && systemctl restart systemd-journald")
    # 6.1.1.2 — systemd-journal-remote
    en = [u for u in ("systemd-journal-remote.socket", "systemd-journal-remote.service")
          if _unit_enabled(rd, u)]
    out.append(Decision("6.1.1.2", FS07, FAIL, "systemd-journal-remote is enabled on disk ("
                        + ", ".join(en) + "), so this host accepts journal uploads from others",
                        "systemctl --now mask systemd-journal-remote.socket "
                        "systemd-journal-remote.service") if en else
               Decision("6.1.1.2", FS07, PASS, "systemd-journal-remote is not enabled on disk "
                                               "(a snapshot does not show whether it is running)"))
    c = jd.get("Compress")
    if c is None or c[0].lower() in ("yes", "true", "1", "on"):
        out.append(Decision("6.1.1.3", FS07, PASS, f"Compress={c[0]} ({c[1]})" if c else
                            "Compress is not set, so journald's default (yes) applies"))
    else:
        out.append(Decision("6.1.1.3", FS07, FAIL, f"Compress={c[0]} ({c[1]})",
                            jfix.format(k="Compress", v="yes")))
    s = jd.get("Storage")
    sv = s[0].lower() if s else "auto"
    if sv == "persistent":
        out.append(Decision("6.1.1.4", FS07, PASS, f"Storage=persistent ({s[1]})"))
    elif sv == "auto" and rd.state("/var/log/journal") == UNREADABLE:
        out.append(Decision("6.1.1.4", FS07, WARN,
                            "not established: Storage is auto, which persists only if "
                            "/var/log/journal exists, and that path could not be read"))
    elif sv == "auto" and rd.is_dir("/var/log/journal"):
        out.append(Decision("6.1.1.4", FS07, PASS, ("Storage=auto" if s else "Storage is not "
                            "set (default auto)") + " and /var/log/journal exists, so the "
                            "journal persists across reboots"))
    else:
        out.append(Decision("6.1.1.4", FS07, FAIL,
                            (f"Storage={s[0]} ({s[1]})" if s else "Storage is not set (default "
                             "auto)") + (" and /var/log/journal does not exist" if sv == "auto"
                                         else "") + ", so the journal is lost at reboot",
                            jfix.format(k="Storage", v="persistent")))
    f = jd.get("ForwardToSyslog")
    want = "yes" if rs is not None else "no"
    method = "rsyslog is configured, so" if rs is not None else "rsyslog is not configured, " \
                                                                "so journald is the log and"
    if f is None:
        out.append(Decision("6.1.1.5", FS07, WARN,
                            f"not established: {method} ForwardToSyslog should be {want}. It is "
                            f"not set, and systemd's default for it has changed between "
                            f"releases"))
    elif f[0].lower() in (("yes", "true", "1", "on") if want == "yes" else
                          ("no", "false", "0", "off")):
        out.append(Decision("6.1.1.5", FS07, PASS, f"ForwardToSyslog={f[0]} ({f[1]}). {method} "
                                                   f"that is the right value"))
    else:
        out.append(Decision("6.1.1.5", FS07, FAIL, f"ForwardToSyslog={f[0]} ({f[1]}), but "
                                                   f"{method} it should be {want}",
                            jfix.format(k="ForwardToSyslog", v=want)))
    if rs is None:
        for r in ("6.1.2.3", "6.1.2.5", "6.1.2.6"):
            out.append(Decision(r, FS07, NA, "rsyslog is not configured on this host "
                                             "(/etc/rsyslog.conf is absent). journald is the "
                                             "log"))
        return out
    alltext = "\n".join(t for _p, t in rs)
    modes = re.findall(r"^\s*\$FileCreateMode\s+([0-7]{3,4})", alltext, re.M)
    modes += re.findall(r'fileCreateMode\s*=\s*"([0-7]{3,4})"', alltext, re.I)
    rfix = "printf '$FileCreateMode 0640\\n' > /etc/rsyslog.d/00-cis-mode.conf && " \
           "systemctl restart rsyslog"
    if not modes:
        out.append(Decision("6.1.2.3", FS07, FAIL, "rsyslog sets no $FileCreateMode, so it "
                                                   "creates log files 0644 (world-readable)",
                            rfix))
    else:
        bad = [m for m in modes if not _mode_ok(int(m, 8), 0o640)]
        out.append(Decision("6.1.2.3", FS07, FAIL, f"rsyslog creates log files {', '.join(bad)}",
                            rfix) if bad else
                   Decision("6.1.2.3", FS07, PASS, f"rsyslog creates log files "
                                                   f"{', '.join(sorted(set(modes)))}"))
    fwd = re.search(r'type\s*=\s*"omfwd"', alltext) or \
        re.search(r"^\s*[^\s$#][^\s]*\s+@@?[\[\w]", alltext, re.M)
    out.append(Decision("6.1.2.5", FS07, PASS, "rsyslog forwards logs to a remote host") if fwd
               else Decision("6.1.2.5", FS07, FAIL, "rsyslog forwards nothing off the host, so "
                                                    "its logs are lost with it",
                             "printf '*.* action(type=\"omfwd\" target=\"<LOGHOST>\" "
                             "port=\"514\" protocol=\"tcp\")\\n' > /etc/rsyslog.d/60-cis-fwd.conf "
                             "&& systemctl restart rsyslog"))
    recv = []
    for m in re.finditer(r'module\s*\(\s*load\s*=\s*"(imtcp|imudp|imrelp)"', alltext):
        recv.append(f'module(load="{m.group(1)}")')
    for m in re.finditer(r'input\s*\(\s*type\s*=\s*"(imtcp|imudp|imrelp)"', alltext):
        recv.append(f'input(type="{m.group(1)}")')
    for m in re.finditer(r"^\s*\$(ModLoad\s+(?:imtcp|imudp|imrelp)|InputTCPServerRun|"
                         r"UDPServerRun|InputUDPServerRun|InputRELPServerRun)\b", alltext, re.M):
        recv.append("$" + m.group(1))
    out.append(Decision("6.1.2.6", FS07, FAIL, "rsyslog is configured to receive logs from "
                        "other hosts: " + _some(sorted(set(recv))),
                        "remove the listed imtcp/imudp/imrelp module and input lines from "
                        "/etc/rsyslog.conf and /etc/rsyslog.d, then systemctl restart rsyslog")
               if recv else
               Decision("6.1.2.6", FS07, PASS, "rsyslog does not listen for remote logs"))
    return out


# ══════════════════════════════════════════════════════════════════════════════
# AL2-FS-08 — file permissions
# ══════════════════════════════════════════════════════════════════════════════
#: rec -> (path, maximum mode)
_SYSFILES: Dict[str, Tuple[str, int]] = {
    "7.1.1": ("/etc/passwd", 0o644), "7.1.2": ("/etc/passwd-", 0o644),
    "7.1.3": ("/etc/group", 0o644), "7.1.4": ("/etc/group-", 0o644),
    "7.1.5": ("/etc/shadow", 0o000), "7.1.6": ("/etc/shadow-", 0o000),
    "7.1.7": ("/etc/gshadow", 0o000), "7.1.8": ("/etc/gshadow-", 0o000),
    "7.1.9": ("/etc/shells", 0o644), "7.1.10": ("/etc/security/opasswd", 0o600),
    "1.6.4": ("/etc/motd", 0o644), "1.6.5": ("/etc/issue", 0o644),
    "1.6.6": ("/etc/issue.net", 0o644),
}

_CRON: Dict[str, Tuple[str, int]] = {
    "5.1.1.2": ("/etc/crontab", 0o600), "5.1.1.3": ("/etc/cron.hourly", 0o700),
    "5.1.1.4": ("/etc/cron.daily", 0o700), "5.1.1.5": ("/etc/cron.weekly", 0o700),
    "5.1.1.6": ("/etc/cron.monthly", 0o700), "5.1.1.7": ("/etc/cron.d", 0o700),
}


def _single_file(rd: Reader, rec: str, path: str, maxmode: int, groups: Set[int],
                 absent_ok: bool, check: str) -> Decision:
    st, n = rd.node(path)
    fix = (f"chown root:root {path} && chmod {_octal(maxmode)} {path}")
    if st == NOMETA:
        return Decision(rec, check, WARN, "not established: this reader exposes no file modes "
                                          "or owners")
    if st == UNREADABLE:
        return Decision(rec, check, WARN, f"not established: {path} could not be read")
    if st == ABSENT:
        if absent_ok:
            return Decision(rec, check, PASS, f"{path} does not exist")
        return Decision(rec, check, WARN, f"not established: {path} does not exist, and the "
                                          f"benchmark expects it to")
    probs = []
    if not _mode_ok(n.mode, maxmode):
        probs.append(f"mode {_octal(n.mode)} (at most {_octal(maxmode)})")
    if n.uid != 0:
        probs.append(f"owner uid {n.uid} (root required)")
    if n.gid not in groups:
        probs.append(f"group gid {n.gid}")
    if probs:
        return Decision(rec, check, FAIL, f"{path}: " + ", ".join(probs), fix)
    return Decision(rec, check, PASS, f"{path} is {_octal(n.mode)} {n.uid}:{n.gid}")


def _fam_perms(rd: Reader, ctx: _Ctx) -> List[Decision]:
    out: List[Decision] = []
    for rec, (path, mx) in _SYSFILES.items():
        absent_ok = path.endswith("-") or rec in ("7.1.10", "1.6.4", "1.6.5", "1.6.6")
        out.append(_single_file(rd, rec, path, mx, {0}, absent_ok, FS08))
    cron = rd.presence("/etc/crontab", "/usr/sbin/crond")
    unknown = ("not established: no {f} was found, and part of the disk could not be read, "
               "so whether {w} is installed is unknown")
    for rec, (path, mx) in _CRON.items():
        if cron == UNREADABLE:
            out.append(Decision(rec, FS08, WARN, unknown.format(f="crontab or crond",
                                                                 w="cron")))
            continue
        if cron == ABSENT:
            out.append(Decision(rec, FS08, NA, "cron is not installed (no /etc/crontab and no "
                                               "crond)"))
            continue
        out.append(_single_file(rd, rec, path, mx, {0}, rec != "5.1.1.2", FS08))
    acc = None
    try:
        acc = _accounts(rd, ctx)
    except _Unread:
        acc = None
    if cron == UNREADABLE:
        out.append(Decision("5.1.1.8", FS08, WARN, unknown.format(f="crontab or crond",
                                                                  w="cron")))
    elif cron == ABSENT:
        out.append(Decision("5.1.1.8", FS08, NA, "cron is not installed"))
    else:
        out.append(_allow_deny(rd, "5.1.1.8", "/etc/cron.allow", "/etc/cron.deny", {0},
                               "crontab"))
    at = rd.presence("/usr/bin/at", "/etc/at.deny", "/etc/at.allow")
    if at == UNREADABLE:
        out.append(Decision("5.1.2.1", FS08, WARN, unknown.format(f="at binary or allow/deny "
                                                                    "file", w="at")))
    elif at == ABSENT:
        out.append(Decision("5.1.2.1", FS08, NA, "at is not installed"))
    else:
        groups = {0}
        dg = _group_gid(acc, "daemon")
        if dg is not None:
            groups.add(dg)
        out.append(_allow_deny(rd, "5.1.2.1", "/etc/at.allow", "/etc/at.deny", groups, "at"))
    out.extend(_walk_rows(rd, ctx))
    return out


def _allow_deny(rd: Reader, rec: str, allow: str, deny: str, groups: Set[int],
                what: str) -> Decision:
    fix = (f"touch {allow} && chown root:root {allow} && chmod 0640 {allow}; if {deny} exists, "
           f"chown root:root {deny} && chmod 0640 {deny}")
    st, n = rd.node(allow)
    if st == NOMETA:
        return Decision(rec, FS08, WARN, "not established: this reader exposes no file modes "
                                         "or owners")
    if st == UNREADABLE:
        return Decision(rec, FS08, WARN, f"not established: {allow} could not be read")
    probs = []
    if st == ABSENT:
        probs.append(f"{allow} does not exist, so who may use {what} is decided only by a "
                     f"deny list")
    else:
        if not _mode_ok(n.mode, 0o640) or n.uid != 0 or n.gid not in groups:
            probs.append(f"{allow} is {_octal(n.mode)} {n.uid}:{n.gid}")
    st2, d = rd.node(deny)
    if st2 == OK and (not _mode_ok(d.mode, 0o640) or d.uid != 0 or d.gid not in groups):
        probs.append(f"{deny} is {_octal(d.mode)} {d.uid}:{d.gid}")
    if probs:
        return Decision(rec, FS08, FAIL, "; ".join(probs), fix)
    return Decision(rec, FS08, PASS, f"{allow} exists, 0640 or stricter, root-owned")


def _walk_rows(rd: Reader, ctx: _Ctx) -> List[Decision]:
    entries, complete = _walk(rd, ctx)
    if entries is None:
        return [Decision(r, FS08, WARN, "not established: this reader exposes no file modes or "
                                        "owners") for r in ("7.1.11", "7.1.12")]
    ww_files, ww_dirs = [], []
    for p, n in entries:
        if _skipped(p) or n.is_link:
            continue
        if n.mode & _stat.S_IWOTH:
            if n.is_dir:
                if not n.mode & _stat.S_ISVTX:
                    ww_dirs.append(p)
            elif n.is_reg:
                ww_files.append(p)
    out = []
    probs = []
    if ww_files:
        probs.append(f"{len(ww_files)} world-writable file(s): {_some(sorted(ww_files))}")
    if ww_dirs:
        probs.append(f"{len(ww_dirs)} world-writable director(ies) without the sticky bit: "
                     f"{_some(sorted(ww_dirs))}")
    if probs:
        out.append(Decision("7.1.11", FS08, FAIL, "; ".join(probs),
                            "chmod o-w <FILE> for each file named; chmod a+t <DIR> for each "
                            "directory named"))
    elif not complete:
        out.append(Decision("7.1.11", FS08, WARN, "not established: the filesystem walk was "
                                                  "incomplete"))
    else:
        out.append(Decision("7.1.11", FS08, PASS, f"{len(entries)} entries walked: no "
                                                  f"world-writable file, and every world-writable "
                                                  f"directory is sticky"))
    acc = _accounts(rd, ctx)
    if acc.passwd is None or acc.group is None:
        miss = "/etc/passwd" if acc.passwd is None else "/etc/group"
        out.append(Decision("7.1.12", FS08, WARN, f"not established: {miss} {acc.why(miss)}"))
        return out
    uids = {_int(u[2]) for u in acc.passwd}
    gids = {_int(g[2]) for g in acc.group}
    orphans = sorted(p for p, n in entries if not _skipped(p)
                     and (n.uid not in uids or n.gid not in gids))
    if orphans:
        out.append(Decision("7.1.12", FS08, FAIL, f"{len(orphans)} entr(ies) owned by a UID or "
                                                  f"GID no account or group has: "
                                                  f"{_some(orphans)}",
                            "chown <USER>:<GROUP> <PATH> for each path named"))
    elif not complete:
        out.append(Decision("7.1.12", FS08, WARN, "not established: the filesystem walk was "
                                                  "incomplete"))
    else:
        out.append(Decision("7.1.12", FS08, PASS, "every entry is owned by a known user and "
                                                  "group"))
    return out


# ══════════════════════════════════════════════════════════════════════════════
# AL2-FS-09 — platform hardening
# ══════════════════════════════════════════════════════════════════════════════
def _ini(text: str) -> Dict[str, Dict[str, Tuple[str, int]]]:
    out: Dict[str, Dict[str, Tuple[str, int]]] = {}
    cur = ""
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s[0] in "#;":
            continue
        if s.startswith("[") and s.endswith("]"):
            cur = s[1:-1].strip()
            out.setdefault(cur, {})
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            out.setdefault(cur, {})[k.strip().lower()] = (v.strip(), n)
    return out


def _bool(v: str) -> Optional[bool]:
    v = v.strip().lower()
    if v in ("1", "yes", "true", "on"):
        return True
    if v in ("0", "no", "false", "off"):
        return False
    return None


def _fam_platform(rd: Reader, ctx: _Ctx) -> List[Decision]:
    out: List[Decision] = []
    out.extend(_guard(lambda: _yum(rd), FS09, ["1.2.2", "1.2.3"]))
    out.extend(_guard(lambda: [_single_user(rd)], FS09, ["1.3.1"]))
    out.extend(_guard(lambda: _selinux(rd, ctx), FS09, ["1.4.1.2", "1.4.1.3", "1.4.1.4",
                                                        "1.4.1.5"]))
    out.extend(_guard(lambda: _coredump(rd), FS09, ["1.5.1", "1.5.9", "1.5.10"]))
    out.extend(_guard(lambda: _banners(rd, ctx), FS09, ["1.6.1", "1.6.2", "1.6.3"]))
    out.extend(_guard(lambda: _chrony(rd), FS09, ["2.1.2", "2.1.3"]))
    out.extend(_guard(lambda: [_mta(rd)], FS09, ["2.2.21"]))
    return out


def _yum(rd: Reader) -> List[Decision]:
    t = rd.need("/etc/yum.conf")
    if t is None:
        return [Decision(r, FS09, WARN, "not established: /etc/yum.conf is absent")
                for r in ("1.2.2", "1.2.3")]
    main = _ini(t).get("main", {})
    repos: List[Tuple[str, str, Dict[str, Tuple[str, int]]]] = []
    for p in rd.glob("/etc/yum.repos.d", "*.repo"):
        rt = rd.need(p)
        if rt is None:
            continue
        for sec, kv in _ini(rt).items():
            if sec:
                repos.append((p, sec, kv))
    out = []
    for rec, key, desc in (("1.2.2", "gpgcheck", "package signatures"),
                           ("1.2.3", "repo_gpgcheck", "repository metadata signatures")):
        mv = main.get(key)
        gval = _bool(mv[0]) if mv else False
        probs = []
        if not gval:
            probs.append(f"{key} is " + (f"{mv[0]} in /etc/yum.conf:{mv[1]}" if mv else
                                         "not set in /etc/yum.conf [main] (yum's default is "
                                         "off)"))
        off = [f"{sec} ({p}:{kv[key][1]})" for p, sec, kv in repos
               if key in kv and _bool(kv[key][0]) is False]
        if off:
            probs.append(f"{len(off)} repositor(ies) turn it off: {_some(off)}")
        if probs:
            out.append(Decision(rec, FS09, FAIL, "yum does not verify " + desc + ": "
                                + "; ".join(probs),
                                f"sed -ri 's/^\\s*{key}\\s*=.*/{key}=1/' /etc/yum.conf "
                                f"/etc/yum.repos.d/*.repo && grep -q '^{key}' /etc/yum.conf || "
                                f"sed -i '/^\\[main\\]/a {key}=1' /etc/yum.conf"))
        else:
            out.append(Decision(rec, FS09, PASS, f"yum verifies {desc} ({key}=1, no repository "
                                                 f"turns it off)"))
    return out


def _exec_starts(rd: Reader, unit: str) -> Tuple[str, Optional[List[str]], str]:
    state, path, text = _unit(rd, unit)
    if state != "found":
        return state, None, path or ""
    execs: List[str] = []
    for where, t in [(path, text)] + _unit_dropins(rd, unit):
        sec = None
        for _n, line in _joined_lines(t):
            s = line.strip()
            if s.startswith("[") and s.endswith("]"):
                sec = s[1:-1]
                continue
            if sec == "Service" and s.startswith("ExecStart="):
                v = s.split("=", 1)[1].strip()
                if v == "":
                    execs = []
                else:
                    execs.append(v)
    return "found", execs, path


def _single_user(rd: Reader) -> Decision:
    probs, oks = [], []
    for unit in ("rescue.service", "emergency.service"):
        st, execs, path = _exec_starts(rd, unit)
        if st == "absent":
            return Decision("1.3.1", FS09, WARN, f"not established: {unit} is not on disk")
        if st == "masked":
            oks.append(f"{unit} is masked")
            continue
        if any(re.search(r"(/sbin/sulogin|systemd-sulogin-shell)", e) for e in execs or []):
            oks.append(f"{unit} runs sulogin ({path})")
        else:
            probs.append(f"{unit} does not run sulogin ({path})")
    if probs:
        return Decision("1.3.1", FS09, FAIL, "; ".join(probs) + ". Single-user mode gives a "
                                                                "root shell with no password",
                        "mkdir -p /etc/systemd/system/rescue.service.d && printf '[Service]\\n"
                        "ExecStart=\\nExecStart=-/bin/sh -c \"/usr/sbin/sulogin; "
                        "/usr/bin/systemctl --fail --no-block default\"\\n' > "
                        "/etc/systemd/system/rescue.service.d/cis.conf (the same for "
                        "emergency.service), then systemctl daemon-reload")
    return Decision("1.3.1", FS09, PASS, "; ".join(oks))


def _selinux(rd: Reader, ctx: _Ctx) -> List[Decision]:
    out = []
    st, lines, where = _grub(rd, ctx)
    if st != OK:
        out.append(Decision("1.4.1.2", FS09, WARN, f"not established: {where}"))
        boot_bad: List[str] = []
    else:
        boot_bad = []
        for a in lines:
            for k in ("selinux", "enforcing"):
                if _cmdline_value(a, k) == "0":
                    boot_bad.append(f"{k}=0")
        boot_bad = sorted(set(boot_bad))
        out.append(Decision("1.4.1.2", FS09, FAIL, f"kernel entries in {where} boot with "
                            f"{', '.join(boot_bad)}",
                            "grubby --update-kernel ALL --remove-args 'selinux=0 enforcing=0'")
                   if boot_bad else
                   Decision("1.4.1.2", FS09, PASS, f"no kernel entry in {where} disables "
                                                   f"SELinux"))
    t = rd.need("/etc/selinux/config")
    kv = _keyval(t, lower_keys=False) if t is not None else {}
    mode = kv.get("SELINUX", ("", 0))
    typ = kv.get("SELINUXTYPE", ("", 0))
    cfgfix = "sed -ri 's/^\\s*{k}\\s*=.*/{k}={v}/' /etc/selinux/config (takes effect at the " \
             "next boot; relabel with touch /.autorelabel if SELinux was disabled)"
    if t is None:
        for r in ("1.4.1.3", "1.4.1.4", "1.4.1.5"):
            out.append(Decision(r, FS09, FAIL, "/etc/selinux/config is absent, so SELinux is "
                                               "configured off at boot",
                                "yum install -y selinux-policy-targeted && " +
                                cfgfix.format(k="SELINUX", v="enforcing")))
        return out
    tv = typ[0].strip().lower()
    out.append(Decision("1.4.1.3", FS09, PASS, f"SELINUXTYPE={tv} configured on disk (a "
                                               f"snapshot does not show the policy actually "
                                               f"loaded)")
               if tv in ("targeted", "mls") else
               Decision("1.4.1.3", FS09, FAIL, f"SELINUXTYPE is '{typ[0]}' in "
                                               f"/etc/selinux/config on disk",
                        cfgfix.format(k="SELINUXTYPE", v="targeted")))
    mv = mode[0].strip().lower()
    cmd = (" and a kernel entry boots with " + ", ".join(boot_bad)) if boot_bad else ""
    if mv in ("enforcing", "permissive") and "selinux=0" not in boot_bad:
        out.append(Decision("1.4.1.4", FS09, PASS, f"SELINUX={mv} configured on disk (a "
                                                   f"snapshot does not show the mode in effect "
                                                   f"now)"))
    else:
        out.append(Decision("1.4.1.4", FS09, FAIL, f"SELINUX={mode[0] or 'unset'} configured "
                                                   f"on disk{cmd}",
                            cfgfix.format(k="SELINUX", v="enforcing")))
    if mv == "enforcing" and not boot_bad:
        out.append(Decision("1.4.1.5", FS09, PASS, "SELINUX=enforcing configured on disk, "
                                                   "applied at next boot"))
    else:
        out.append(Decision("1.4.1.5", FS09, FAIL, f"SELinux is not configured on disk to "
                                                   f"enforce at boot (SELINUX={mode[0] or 'unset'}"
                                                   f"{cmd})",
                            cfgfix.format(k="SELINUX", v="enforcing")))
    return out


def _coredump(rd: Reader) -> List[Decision]:
    out = []
    val, where = None, ""
    files = [p for p in ["/etc/security/limits.conf"]
             + sorted(rd.glob("/etc/security/limits.d", "*.conf"))]
    for p in files:
        t = rd.need(p)
        if t is None:
            continue
        for n, raw in enumerate(t.splitlines(), 1):
            s = _strip_comment(raw)
            tok = s.split()
            if len(tok) >= 4 and tok[0] == "*" and tok[1] in ("hard", "-") and tok[2] == "core":
                val, where = tok[3], f"{p}:{n}"
    out.append(Decision("1.5.1", FS09, PASS, f"'* hard core 0' ({where})") if val == "0" else
               Decision("1.5.1", FS09, FAIL, (f"the hard core limit for every user is {val} "
                                              f"({where})" if val is not None else
                                              "no '* hard core 0' limit is set")
                        + ", so a crashing setuid program can write its memory to disk",
                        "echo '* hard core 0' >> /etc/security/limits.d/60-cis-core.conf"))
    cd = _systemd_conf(_systemd_conf_files(rd, "/etc/systemd/coredump.conf",
                                           "coredump.conf.d"), "Coredump")
    fix = ("mkdir -p /etc/systemd/coredump.conf.d && printf '[Coredump]\\n{k}={v}\\n' > "
           "/etc/systemd/coredump.conf.d/60-cis-{k}.conf")
    p = cd.get("ProcessSizeMax")
    out.append(Decision("1.5.9", FS09, PASS, f"ProcessSizeMax={p[0]} ({p[1]})")
               if p and p[0].strip() == "0" else
               Decision("1.5.9", FS09, FAIL, (f"ProcessSizeMax={p[0]} ({p[1]})" if p else
                                              "ProcessSizeMax is not set (systemd's default "
                                              "2G)") + ", so systemd-coredump keeps core dumps",
                        fix.format(k="ProcessSizeMax", v="0")))
    s = cd.get("Storage")
    out.append(Decision("1.5.10", FS09, PASS, f"Storage={s[0]} ({s[1]})")
               if s and s[0].strip().lower() == "none" else
               Decision("1.5.10", FS09, FAIL, (f"Storage={s[0]} ({s[1]})" if s else
                                               "Storage is not set (systemd's default "
                                               "external)") + ", so core dumps are written to "
                                                              "disk",
                        fix.format(k="Storage", v="none")))
    return out


def _banners(rd: Reader, ctx: _Ctx) -> List[Decision]:
    out = []
    for rec, path in (("1.6.1", "/etc/motd"), ("1.6.2", "/etc/issue"),
                      ("1.6.3", "/etc/issue.net")):
        st, t = rd.text(path)
        if st == UNREADABLE:
            out.append(Decision(rec, FS09, WARN, f"not established: {path} could not be read"))
            continue
        if t is None:
            out.append(Decision(rec, FS09, PASS, f"{path} does not exist, so it reveals "
                                                 f"nothing (whether a banner that the site "
                                                 f"requires is shown is a question of site "
                                                 f"policy)"))
            continue
        prob = _banner_problem(t, ctx.os_id)
        if prob:
            out.append(Decision(rec, FS09, FAIL, f"{path} shows the platform: {prob}",
                                f"printf '%s\\n' 'Authorized users only. All activity may be "
                                f"monitored and reported.' > {path}"))
        else:
            out.append(Decision(rec, FS09, PASS, f"{path} shows no OS details (whether its text "
                                                 f"matches site policy is not judged)"))
    return out


def _chrony(rd: Reader) -> List[Decision]:
    out = []
    t = rd.need("/etc/chrony.conf")
    if t is None:
        out.append(Decision("2.1.2", FS09, NA, "chrony is not configured on this host "
                                               "(/etc/chrony.conf is absent, and AL2-02 reports "
                                               "a missing chrony package)"))
    else:
        sources: List[str] = []
        runtime_dirs: List[str] = []

        def scan(text: str, where: str, depth: int) -> None:
            for n, raw in enumerate(text.splitlines(), 1):
                s = _strip_comment(raw, "#!;%")
                tok = s.split()
                if not tok:
                    continue
                d = tok[0].lower()
                if d in ("server", "pool") and len(tok) > 1:
                    sources.append(f"{d} {tok[1]} ({where}:{n})")
                elif d in ("include", "confdir", "sourcedir") and depth < 4:
                    targets = tok[1:]
                    for tg in targets:
                        if tg.startswith(("/run", "/var/run")):
                            runtime_dirs.append(tg)
                            continue
                        if d == "include":
                            dd, base = tg.rsplit("/", 1)
                            paths = rd.glob(dd, base) if any(c in base for c in "*?[") else [tg]
                        else:
                            paths = rd.glob(tg, "*.sources" if d == "sourcedir" else "*.conf")
                        for p in paths:
                            tt = rd.need(p)
                            if tt is not None:
                                scan(tt, p, depth + 1)

        scan(t, "/etc/chrony.conf", 0)
        if sources:
            out.append(Decision("2.1.2", FS09, PASS, "chrony has time sources: "
                                + _some(sources, 3)))
        elif runtime_dirs:
            out.append(Decision("2.1.2", FS09, WARN, f"not established: chrony reads its sources "
                                                     f"from {_some(runtime_dirs)}, which exists "
                                                     f"only at runtime"))
        else:
            out.append(Decision("2.1.2", FS09, FAIL, "chrony is configured with no server or "
                                                     "pool, so the clock is not synchronised",
                                "echo 'server 169.254.169.123 prefer iburst minpoll 4 maxpoll "
                                "4' >> /etc/chrony.conf && systemctl restart chronyd"))
    st, sc = rd.text("/etc/sysconfig/chronyd")
    if st == UNREADABLE:
        out.append(Decision("2.1.3", FS09, WARN, "not established: /etc/sysconfig/chronyd could "
                                                 "not be read"))
    elif t is None and sc is None:
        out.append(Decision("2.1.3", FS09, NA, "chrony is not configured on this host"))
    else:
        opts = ""
        for raw in (sc or "").splitlines():
            m = re.match(r'^\s*OPTIONS\s*=\s*"?([^"#]*)', raw)
            if m:
                opts = m.group(1)
        if re.search(r"(^|\s)-u\s*root\b", opts):
            out.append(Decision("2.1.3", FS09, FAIL, "chronyd is started with -u root "
                                                     "(/etc/sysconfig/chronyd)",
                                "sed -ri 's/-u\\s*root//' /etc/sysconfig/chronyd && systemctl "
                                "restart chronyd"))
        else:
            out.append(Decision("2.1.3", FS09, PASS, "chronyd is not told to run as root (it "
                                                     "switches to the user its package sets)"))
    return out


_LOOPBACK = {"loopback-only", "localhost", "127.0.0.1", "[::1]", "::1", "127.0.0.1/8"}


def _mta(rd: Reader) -> Decision:
    t = rd.need("/etc/postfix/main.cf")
    if t is not None:
        val, where = None, ""
        lines = t.splitlines()
        i = 0
        while i < len(lines):
            raw = lines[i]
            if raw.strip().startswith("#") or not raw.strip():
                i += 1
                continue
            m = re.match(r"^inet_interfaces\s*=\s*(.*)$", raw)
            if m:
                v = m.group(1)
                j = i + 1
                while j < len(lines) and lines[j][:1] in (" ", "\t") and lines[j].strip():
                    v += " " + lines[j].strip()
                    j += 1
                val, where = v.strip(), f"/etc/postfix/main.cf:{i + 1}"
            i += 1
        fix = ("postconf -e 'inet_interfaces = loopback-only' && systemctl restart postfix")
        if val is None:
            return Decision("2.2.21", FS09, FAIL, "postfix is configured on disk with no "
                                                  "inet_interfaces, so it listens on every "
                                                  "interface (postfix's default is all) once "
                                                  "started", fix)
        items = {x.strip().lower() for x in re.split(r"[,\s]+", val) if x.strip()}
        if items and items <= _LOOPBACK:
            return Decision("2.2.21", FS09, PASS, f"postfix is configured on disk to listen on "
                                                  f"loopback only (inet_interfaces = {val}, "
                                                  f"{where})")
        return Decision("2.2.21", FS09, FAIL, f"postfix is configured on disk to listen on "
                                              f"{val} ({where})", fix)
    if rd.exists("/etc/mail/sendmail.mc") or rd.exists("/etc/exim/exim.conf"):
        return Decision("2.2.21", FS09, WARN, "not established: a sendmail or exim "
                                              "configuration is present and is not parsed here")
    return Decision("2.2.21", FS09, PASS, "no mail transfer agent configuration is on disk")


# ══════════════════════════════════════════════════════════════════════════════
# orchestration
# ══════════════════════════════════════════════════════════════════════════════
def _guard(fn: Callable[[], List[Decision]], check: str, recs: List[str]) -> List[Decision]:
    """Run one family. A file that could not be read, or a parser that fails, makes every
    row of the family NOT ESTABLISHED — never a PASS, and never a crash of the side-scan."""
    try:
        return fn()
    except _Unread as e:
        return [Decision(r, check, WARN, f"not established: {e} exists and could not be read")
                for r in recs]
    except Exception as e:                                   # defensive: never a phantom
        return [Decision(r, check, WARN, f"not established: the configuration could not be "
                                         f"parsed ({type(e).__name__})") for r in recs]


_FAMILIES: Tuple[Tuple[str, Callable[[Reader, _Ctx], List[Decision]]], ...] = (
    (FS01, _fam_sshd), (FS02, _fam_sysctl), (FS02, _fam_modules), (FS03, _fam_mounts),
    (FS04, _fam_auth), (FS05, _fam_accounts), (FS06, _fam_audit), (FS07, _fam_logging),
    (FS08, _fam_perms), (FS09, _fam_platform),
)


def _versions(packages) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for p in packages or ():
        name = getattr(p, "name", None)
        ver = getattr(p, "version", None)
        if name and ver:
            v = str(ver).split(":", 1)[-1].split("-", 1)[0]
            out[str(name)] = v
    return out


def _os_release(rd: Reader) -> Tuple[str, str, str]:
    for p in ("/etc/os-release", "/usr/lib/os-release"):
        st, t = rd.text(p)
        if t:
            kv = {}
            for raw in t.splitlines():
                if "=" in raw and not raw.strip().startswith("#"):
                    k, v = raw.split("=", 1)
                    kv[k.strip()] = v.strip().strip("'\"")
            return kv.get("ID", ""), kv.get("VERSION_ID", ""), kv.get("PRETTY_NAME", "")
    return "", "", ""


def evaluate(ext, *, now_epoch: int, packages=None, os_id: str = "") -> Assessment:
    """Decide every recommendation in ``DECIDES`` for the tree ``ext`` holds, whatever the
    distribution says it is. ``assess`` is the gate the scanner calls; this is the engine
    beneath it, and what the golden-image tests drive."""
    rd = Reader(ext)
    if not os_id:
        os_id = _os_release(rd)[0]
    ctx = _Ctx(now_epoch=int(now_epoch), os_id=os_id, versions=_versions(packages))
    decisions: List[Decision] = []
    for check, fam in _FAMILIES:
        recs = [r for r, (c, _cl) in DECIDES.items() if c == check]
        got = _guard(lambda: fam(rd, ctx), check, recs)
        decisions.extend(got)
    by_rec: Dict[str, Decision] = {}
    for d in decisions:
        if d.rec not in DECIDES:
            raise AssertionError(f"{d.rec} decided but not in DECIDES")   # a bug, loudly
        by_rec.setdefault(d.rec, d)
    for rec, (check, _cl) in DECIDES.items():
        if rec not in by_rec:
            by_rec[rec] = Decision(rec, check, WARN, "not established: no decision was produced")
    ordered = [by_rec[r] for r in sorted(by_rec, key=_rec_key)]
    notes: List[str] = []
    if rd.unreadable:
        notes.append(f"{len(rd.unreadable)} path(s) could not be read and decided nothing: "
                     + _some(rd.unreadable))
    if rd.missing_mounts:
        notes.append("the snapshot does not hold these /etc/fstab mounts, so nothing under "
                     "them was judged: " + _some(rd.missing_mounts))
    if not rd.meta:
        notes.append("this reader exposes no file modes or owners, so the permission and "
                     "ownership recommendations are not established")
    if ctx.accounts and ctx.accounts.notes:
        notes.extend(ctx.accounts.notes)
    return Assessment(True, "", ordered, notes)


def _rec_key(rec: str) -> Tuple[int, ...]:
    parts = [int(p) for p in rec.split(".")]
    return tuple(parts + [0] * (6 - len(parts)))


def assess(ext, *, now_epoch: int, packages=None) -> Assessment:
    """The scanner's entry point: the benchmark applies to Amazon Linux 2 only. Any other
    host gets a statement that it was not assessed, and why — never an empty result that
    would read as a clean one."""
    rd = Reader(ext)
    os_id, ver, pretty = _os_release(rd)
    if not os_id:
        return Assessment(False, "NOT assessed against CIS Amazon Linux 2. There is no "
                                 "os-release on this volume, so the operating system is unknown")
    if os_id != "amzn" or ver != "2":
        name = pretty or f"{os_id} {ver}".strip()
        return Assessment(False, f"NOT assessed against CIS Amazon Linux 2. This host runs "
                                 f"{name}, and no benchmark for it is mapped yet (Ubuntu and "
                                 f"RHEL are recorded as follow-ups, docs/DECISIONS.md D28)")
    a = evaluate(ext, now_epoch=now_epoch, packages=packages, os_id=os_id)
    c = a.counts()
    a.statement = (f"assessed against CIS Amazon Linux 2 v4.0.0 from the snapshot's filesystem: "
                   f"{len(a.decisions)} recommendations. {c[FAIL]} fail, {c[PASS]} pass, "
                   f"{c[WARN]} not established, {c[NA]} not applicable. These results show the "
                   f"configuration ON DISK when the snapshot was taken, not the running state")
    return a


# ══════════════════════════════════════════════════════════════════════════════
# the declarations
# ══════════════════════════════════════════════════════════════════════════════
def _steps(*extra: str) -> Tuple[str, ...]:
    return ("Read the failing rows for this instance. Each row names the recommendation, what "
            "was found on disk, and the exact shell command that fixes it",
            *extra,
            "Build the change into the golden AMI (EC2 Image Builder or Packer) so replacement "
            "instances start compliant. Then run the side-scan again to confirm")


#: The one ALWAYS-ON read on this path. The side-scan confirms the scanner-owned snapshot
#: of the instance's volume is complete before reading its blocks. The block read itself
#: (ebs:ListSnapshotBlocks / ebs:GetSnapshotBlock) returns disk CONTENT, so it is granted
#: only by the opt-in side-scan block in deploy/cnapp-scanner-role.yaml and is never part
#: of the additive policy this ledger feeds — the line MART-04 and FLOW-00 hold.
_SNAPSHOT_READ = _P(
    "ec2:DescribeSnapshots",
    "confirm the side-scan's own snapshot of the instance volume completed before its "
    "filesystem is read; the block read itself is the separate opt-in side-scan grant")


def _ssm(cmd: str) -> str:
    return _SSM + "'commands=[\"" + cmd.replace('"', '\\"') + "\"]'"


CHECKS = _cd.register(
    _C(id=FS01, section="SIDESCAN", severity="HIGH",
       compliance={"CIS-AL2": "5.2.20", "PCI-DSS": "2.2.6", "HIPAA": "164.312(d)",
                   "SOC2": "CC6.1", "NIST": "CM-6"},
       remediation=(
           "Each failing row has its own fix. sshd uses the FIRST value it reads for "
           "most keywords, so a setting goes at the top of the file, not the bottom: "
           + _ssm("sed -i '1i PermitRootLogin no' /etc/ssh/sshd_config && sshd -t && "
                  "systemctl reload sshd")),
       risk=("SSH is the main administrative entry to every Linux instance. These settings "
             "decide who may try to log in and how long they may keep trying. Root logins, "
             "empty passwords, unlimited authentication attempts, weak ciphers and MACs, and "
             "forwarding that lets an attacker move from the host to other systems are each a "
             "direct route from a stolen or guessed credential to the host. The configuration "
             "is read the way sshd reads it: Include files are expanded in place, the first "
             "value of a keyword is used, and Match blocks are judged separately. This matters "
             "because a Match block that enables root login again for one address range is "
             "exactly how a hardened global section is cancelled."),
       impact=("With a weakened SSH daemon, a leaked key or a guessed password gives an "
               "interactive root shell on the instance."),
       steps=_steps("Test the edited configuration before reloading: sshd -t",
                    "Reload, do not restart, so an existing session stays open after a mistake: "
                    "systemctl reload sshd"),
       permissions=(_SNAPSHOT_READ,)),
    _C(id=FS02, section="SIDESCAN", severity="MEDIUM",
       compliance={"CIS-AL2": "1.5.8", "PCI-DSS": "2.2.6", "HIPAA": "164.308(a)(5)(ii)(B)",
                   "SOC2": "CC6.8", "NIST": "CM-6"},
       remediation=(
           "Set the parameter in a file systemd-sysctl reads at boot and apply it now: "
           + _ssm("printf 'net.ipv4.ip_forward = 0\\n' >> /etc/sysctl.d/60-cis.conf && "
                  "sysctl -w net.ipv4.ip_forward=0")
           + " ; deny a module with: printf 'install cramfs /bin/false\\nblacklist "
             "cramfs\\n' > /etc/modprobe.d/cramfs.conf"),
       risk=("Kernel parameters decide whether the instance routes packets between networks, "
             "accepts ICMP redirects that rewrite its routing table, follows source-routed "
             "packets, randomises its address space and lets one user trace another's "
             "processes. Filesystem and network modules that nothing on a server uses (cramfs, "
             "hfs, udf, sctp, tipc and others) are kernel code that can be loaded on demand "
             "and attacked. These rows read the configuration the host applies at its next "
             "boot. They do not and cannot claim what the running kernel holds. A value set "
             "with sysctl -w and never written to a file cannot be seen in a snapshot. That "
             "is why every finding says 'configured on disk'."),
       impact=("A host configured to forward, to trust redirects or to load unused kernel "
               "modules starts with more ways to be attacked every time it restarts."),
       steps=_steps("Write the setting to /etc/sysctl.d or /etc/modprobe.d (a file in /etc "
                    "overrides a vendor file of the same name in /usr/lib)",
                    "Apply it to the running kernel too (sysctl -w, modprobe -r), because the "
                    "file only takes effect at the next boot"),
       permissions=(_SNAPSHOT_READ,)),
    _C(id=FS03, section="SIDESCAN", severity="MEDIUM",
       compliance={"CIS-AL2": "1.1.2.2.4", "PCI-DSS": "2.2.6",
                   "HIPAA": "164.308(a)(5)(ii)(B)", "SOC2": "CC6.8", "NIST": "CM-7"},
       remediation=(
           "Give the directory its own filesystem with the restrictive options, in /etc/fstab: "
           + _ssm("echo 'tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0' >> /etc/fstab "
                  "&& mount -o remount /dev/shm")),
       risk=("World-writable directories such as /tmp, /var/tmp and /dev/shm are where an "
             "attacker without privileges places tools. When they are mounted nodev, nosuid and "
             "noexec, a binary copied there cannot be executed in place, a setuid file placed "
             "there grants nothing, and a device node created there opens nothing. Separate "
             "filesystems for /var, /var/log and /var/log/audit stop a full log partition "
             "from also stopping the root filesystem and auditing. The rows read /etc/fstab "
             "and systemd mount units. What is mounted now is runtime state and is not "
             "claimed."),
       impact=("Writable temporary space that can execute programs and honour setuid bits is "
               "the first place an attacker uses after any remote code execution."),
       steps=_steps("Add or edit the /etc/fstab entry (or the systemd mount unit) for the mount "
                    "point named in the row",
                    "Remount to apply without a reboot: mount -o remount <MOUNTPOINT>"),
       permissions=(_SNAPSHOT_READ,)),
    _C(id=FS04, section="SIDESCAN", severity="MEDIUM",
       compliance={"CIS-AL2": "5.4.2.1.2", "PCI-DSS": "8.3.6",
                   "HIPAA": "164.308(a)(5)(ii)(D)", "SOC2": "CC6.1", "NIST": "IA-5"},
       remediation=(
           "Each failing row has its own fix. On Amazon Linux 2 the PAM stacks are "
           "managed by authconfig, so lockout is set through it. An example for password "
           "ageing: "
           + _ssm("sed -ri 's/^\\s*PASS_MAX_DAYS\\s+.*/PASS_MAX_DAYS 365/' /etc/login.defs "
                  "&& chage -M 365 <USER>")),
       risk=("These settings are what protects an account from a guessed password: "
             "account lockout after repeated failures (pam_faillock), password length and "
             "reuse rules (pam_pwquality, pam_pwhistory), password ageing in login.defs and "
             "/etc/shadow, how sudo authenticates (NOPASSWD rules, use_pty, a log of what was "
             "run), who may use su, and idle-shell timeouts and default file-creation masks. "
             "On a host that accepts empty passwords (nullok), never locks an account and "
             "grants sudo without a password, any one compromised login becomes root."),
       impact=("With a weak authentication policy, password guessing, credential reuse and "
               "an unattended terminal lead to privileged access."),
       steps=_steps("Change PAM through authconfig where it manages the stack, so the change "
                    "is kept after the next authconfig --update",
                    "Validate sudoers after any edit: visudo -c"),
       permissions=(_SNAPSHOT_READ,)),
    _C(id=FS05, section="SIDESCAN", severity="HIGH",
       compliance={"CIS-AL2": "5.5.2.1", "PCI-DSS": "8.2.1", "HIPAA": "164.312(a)(2)(i)",
                   "SOC2": "CC6.2", "NIST": "IA-2"},
       remediation=(
           "Each failing row names the accounts and the fix. For a second UID 0 account: "
           + _ssm("usermod -u <NEW_UID> <USER> && find / -xdev -uid 0 -user <USER> -ls")),
       risk=("The account files decide who exists on the host and what they are. A second "
             "UID 0 account is root under another name, and anyone looking for 'root' does "
             "not see it. An empty password field allows login without a password. An account "
             "that is not shadowed exposes its hash to every user. A system account with a "
             "login shell is a service identity somebody can log in as. Duplicate UIDs make "
             "two people the same for every access decision and every audit record. The "
             "findings name accounts and facts about them. They never contain a password hash "
             "or any other secret."),
       impact=("A hidden root account, a passwordless login or a shared UID gives an attacker "
               "lasting access that cannot be attributed to a person."),
       steps=_steps("Investigate any unexpected UID 0 or empty-password account as a possible "
                    "compromise before changing it",
                    "Lock, do not delete, an account whose owner is unknown: usermod -L "
                    "<USER>"),
       permissions=(_SNAPSHOT_READ,)),
    _C(id=FS06, section="SIDESCAN", severity="MEDIUM",
       compliance={"CIS-AL2": "6.2.3.8", "PCI-DSS": "10.2.1", "HIPAA": "164.312(b)",
                   "SOC2": "CC7.2", "NIST": "AU-2"},
       remediation=(
           "Add the missing rules to /etc/audit/rules.d and load them: "
           + _ssm("printf '%s\\n' '-w /etc/passwd -p wa -k identity' '-w /etc/shadow -p wa -k "
                  "identity' >> /etc/audit/rules.d/50-cis.rules && service auditd restart")
           + " (on Amazon Linux 2 auditd is restarted through service, whose start runs "
             "augenrules)"),
       risk=("auditd is the host's record of who changed what: identity files, sudo scope, "
             "the clock, kernel modules, permissions, and every use of a privileged program. "
             "Without audit=1 at boot, processes that start before auditd are never "
             "recorded. With the default disk-full action, auditing stops without any warning "
             "when the log partition fills, and an attacker can cause that. Without -e 2, "
             "anyone with root can remove the rules and leave no record of doing so. The "
             "rules are judged as configured on disk in /etc/audit/rules.d. The rule set the "
             "kernel has loaded is runtime state a snapshot does not show."),
       impact=("Without these rules and settings an intrusion on the host leaves no record of "
               "what was changed or by whom."),
       steps=_steps("Add rules under /etc/audit/rules.d (augenrules compiles them). Do not "
                    "edit /etc/audit/audit.rules directly",
                    "Load them with augenrules --load; when -e 2 is already in force the new "
                    "rules take effect at the next boot"),
       permissions=(_SNAPSHOT_READ,)),
    _C(id=FS07, section="SIDESCAN", severity="MEDIUM",
       compliance={"CIS-AL2": "6.1.2.5", "PCI-DSS": "10.3.2", "HIPAA": "164.312(b)",
                   "SOC2": "CC7.2", "NIST": "AU-9"},
       remediation=(
           "Make journald persistent and rsyslog forward off the host: "
           + _ssm("mkdir -p /etc/systemd/journald.conf.d && printf '[Journal]\\nStorage="
                  "persistent\\n' > /etc/systemd/journald.conf.d/60-cis.conf && systemctl "
                  "restart systemd-journald")),
       risk=("Logs that exist only on the instance are lost when it is lost, and whoever "
             "compromises it can edit them. These settings decide whether the journal is kept "
             "after a reboot, whether rsyslog sends a copy to a host the attacker does not "
             "control, whether log files are created readable by every user, and whether this "
             "host is accepting logs from other hosts without anyone noticing."),
       impact=("When an instance is compromised or terminated, the evidence of what happened "
               "on it is lost with it."),
       steps=_steps("Choose one logging path (rsyslog or journald) as the benchmark's "
                    "section 6.1 describes, and configure the other to match",
                    "Restart the service the row names so the setting takes effect"),
       permissions=(_SNAPSHOT_READ,)),
    _C(id=FS08, section="SIDESCAN", severity="MEDIUM",
       compliance={"CIS-AL2": "7.1.5", "PCI-DSS": "7.2.1", "HIPAA": "164.312(a)(1)",
                   "SOC2": "CC6.1", "NIST": "AC-3"},
       remediation=(
           "Each failing row names the file and its exact chown/chmod: "
           + _ssm("chown root:root /etc/shadow && chmod 0000 /etc/shadow")),
       risk=("File permissions are the host's access control. If /etc/shadow is readable "
             "beyond root, every password hash is available for offline cracking. A "
             "world-writable file in a system path lets any user change what root later runs. "
             "A world-writable directory without the sticky bit lets one user delete or "
             "replace another's files. Files owned by a UID no account holds pass to whoever "
             "is next given that UID. Cron directories and the cron/at allow lists decide who "
             "may schedule code to run as root. Modes and owners are read from the inode "
             "records on the snapshot."),
       impact=("Over-permissive system files let an unprivileged user read password hashes or "
               "change what root executes."),
       steps=_steps("Apply the chown/chmod the row names",
                    "For world-writable or unowned entries, find out what created them before "
                    "changing them. An unexpected one is a sign that should be investigated"),
       permissions=(_SNAPSHOT_READ,)),
    _C(id=FS09, section="SIDESCAN", severity="MEDIUM",
       compliance={"CIS-AL2": "1.2.2", "PCI-DSS": "2.2.6", "HIPAA": "164.308(a)(5)(ii)(B)",
                   "SOC2": "CC6.8", "NIST": "SI-7"},
       remediation=(
           "Each failing row has its own fix. For package signature checking: "
           + _ssm("sed -ri 's/^\\s*gpgcheck\\s*=.*/gpgcheck=1/' /etc/yum.conf "
                  "/etc/yum.repos.d/*.repo")),
       risk=("A set of platform settings that each remove one weakness: yum installing packages "
             "without verifying their signatures, single-user mode giving a root shell without "
             "a password, SELinux configured off or permissive at boot, core dumps of setuid "
             "programs written to disk, login banners that tell an attacker the exact OS "
             "release, an unsynchronised clock that breaks log correlation, and a mail agent "
             "listening on every interface. SELinux mode and the MTA's listening state are "
             "judged as configured on disk. What is in effect now is runtime state."),
       impact=("Each of these is a small, independent weakness that an attacker already on "
               "the network or the host can use to continue the attack."),
       steps=_steps("Apply the fix the row names",
                    "Where a setting only takes effect at boot (SELinux mode, kernel "
                    "arguments), schedule the reboot"),
       permissions=(_SNAPSHOT_READ,)),
)
