#!/usr/bin/env python3
"""aws_cis_al2_map.py — the CIS Amazon Linux 2 Benchmark v4.0.0 mapping, as DATA.

All 287 recommendations, what kind of state each one's audit reads, and whether MonitorCloud
can reach it. GENERATED from the classified benchmark by a scratch script and committed as
source; the analysis in ``SUBSECTIONS`` and the blocker register are hand-written.

WHY THIS MAPPING LOOKS DIFFERENT FROM THE OTHERS. The Foundations, Compute and Database
mappings ask "does a check decide this?", because everything in those documents is an AWS
control-plane setting and the answer is a yes/no about coverage. This benchmark is an
OPERATING SYSTEM benchmark: 250 of its 287 recommendations read state that is inside the
instance, and the honest question is not "did we build it" but "can we see it at all".
So every row carries the SOURCE — the kind of state its audit reads — and a row that is
not covered names the CAPABILITY it is blocked on rather than being filed as a backlog
item somebody could pick up tomorrow.

THE HEADLINE. Until P2.2, 35 of 287 were decided: the package rows SSM Inventory can see.
P2.1 made the instance's filesystem readable from an EBS snapshot, and P2.2
(``aws_cis_al2_fs``) reads it: 256 of 287 are now decided, 221 of them by nine
``AL2-FS-xx`` checks that run inside the agentless side-scan. A row leaves BLOCKED when a
check reads it, not before — and the side-scan is opt-in, so a host nobody snapshotted is
still unread, which the scanner says per host (``AL2-FS-00``).

TWO KINDS OF DECIDED, AND THE DIFFERENCE IS THE POINT. A snapshot shows configuration ON
DISK at the moment it was taken. Where the benchmark's audit reads a file (sshd_config, a
PAM stack, /etc/shadow, a file's mode) the check reads the same file: COVERED. Where the
audit reads running state AND the durable configuration behind it (a sysctl value and its
file in /etc/sysctl.d, a mount and its /etc/fstab line, the loaded audit rules and
/etc/audit/rules.d), the check decides the durable half and every finding says so:
CONFIGURED. Rows whose audit reads ONLY running state stay BLOCKED on RUNTIME; claiming
them from a disk image would be inventing an answer.

WHY 31 ARE STILL BLOCKED, AND WHY NOT ALL ON THE SAME THING. Thirteen read only the running
system (RUNTIME). Nine are judgements the benchmark itself hands to a person against site
policy — which keys to trust, which services may listen, how big a log may grow
(SITE_POLICY). Two compare installed packages with what the distribution's repositories
offer now, which is a network read this product's zero-telemetry boundary does not make
(REPOSITORY). Six read systemd unit state through SSM Inventory (SERVICE_INVENTORY). One is
readable from the disk and has no check yet (FILESYSTEM) — a gap, named as one.

ON THE SOURCE DOCUMENT. CIS Benchmarks may not be redistributed. This file carries
recommendation NUMBERS, which are references, and a classification of each one's audit
that is this project's own analysis. It reproduces NO recommendation titles at all — not
even paraphrased — which is a stronger position than the sibling mappings needed to take,
and the reason the rows below carry a source bucket instead of a label. The v4.0.0
numbering was cross-checked against two independent public sources (Tenable's published
audit item listings and the ansible-lockdown AMAZON2-CIS role); see docs/DECISIONS.md D28.
"""
from __future__ import annotations

from typing import Dict, Tuple

__all__ = [
    "SOURCES", "VERDICTS", "DECIDED", "COVERED", "CONFIGURED", "BLOCKED", "BLOCKERS",
    "SUBSECTIONS", "RECOMMENDATIONS", "checks_for", "blocker_for", "by_source", "decided",
]

# ─── what kind of state a recommendation's audit reads ───────────────────────────
#: file CONTENT — /etc/ssh/sshd_config, PAM stacks, auditd rules, sysctl.conf
FILE = "FILE"
#: file permissions and ownership, read with stat
FILEMODE = "FILEMODE"
#: /etc/passwd, /etc/shadow, /etc/group and account ageing
ACCOUNT = "ACCOUNT"
#: running kernel state — sysctl values, loaded modules
KERNEL = "KERNEL"
#: installed packages
PKG = "PKG"
#: systemd unit state
SERVICE = "SERVICE"
#: could not be classified from the audit text; named rather than folded into FILE, so
#: the number is visible instead of quietly improving the others
OTHER = "OTHER"

SOURCES = (FILE, FILEMODE, ACCOUNT, KERNEL, PKG, SERVICE, OTHER)

#: A named check decides it, reading what the benchmark's own audit reads, and can FAIL.
COVERED = "COVERED"
#: A named check decides it ON THE WEAKER CLAIM of what the host is configured to do at
#: its next boot: the benchmark's audit also reads running state (sysctl, findmnt,
#: auditctl -l, getenforce), and a snapshot cannot. Every finding for one of these rows
#: says "configured on disk", and none claims the running state.
CONFIGURED = "CONFIGURED"
#: Not decided. Each blocked row names WHY, and the reason is not always a capability
#: that is missing: see BLOCKERS. NOT the same as the `gap` verdict the sibling mappings
#: use; the one row here that is simply unbuilt says so through its blocker.
BLOCKED = "BLOCKED"

VERDICTS = (COVERED, CONFIGURED, BLOCKED)
#: the verdicts a check stands behind
DECIDED = (COVERED, CONFIGURED)

#: THE STIG BENCHMARK IS NOT MAPPED HERE, and that is a scoping decision rather than an
#: oversight. The CIS Amazon Linux 2 STIG Benchmark v2.0.0 is a separate 1,013-page
#: document carrying 380 further recommendations (338 Automated, 42 Manual). It is the
#: same shape of problem — in-guest file, kernel and account state — so it would land in
#: the same place: a handful decidable through SSM Inventory and the rest waiting on the
#: same FILESYSTEM capability. Mapping it before that capability exists would add 380 more
#: rows that all say BLOCKED, which is length without information. It is worth doing next,
#: now that the extractor has landed (P2.1) and aws_cis_al2_fs reads the AL2 rows (P2.2);
#: an estate audited against the STIG specifically should start from the file, account and
#: package overlap with this file.

#: capability -> what it is, and what would unblock it. Held as data so the generated
#: document and the tests read the same list.
BLOCKERS: Dict[str, str] = {
    "FILESYSTEM": (
        "a file the side-scan CAN read and no check reads yet — a gap, stated as one. The "
        "capability is P2.1's aws_sidescan_fs.DissectExtractor (ext2/3/4, XFS, linear LVM, "
        "GPT/MBR, held to golden images the real mkfs tools wrote) and P2.2's "
        "aws_cis_al2_fs reads 221 rows through it. The row left here asks for a mode and "
        "owner table across every log file under /var/log, whose per-file allowances "
        "(lastlog, wtmp, the journal, sssd) were not built rather than guessed"),
    "RUNTIME": (
        "reading the RUNNING system and nothing else: the loaded module list, which "
        "processes run unconfined, which sockets are listening, firewalld's active zones "
        "and their interfaces, root's computed PATH, whether the loaded audit rules match "
        "the files. A disk image records none of it, and there is no read-only path to it "
        "at all: ssm:SendCommand would answer it and executes code, which is a write and "
        "outside this product's charter. Rows whose audit reads running state AND a durable "
        "configuration are not here: they are decided on the configuration as CONFIGURED"),
    "SITE_POLICY": (
        "a judgement the benchmark itself hands to a person: which repository keys to "
        "trust, which repositories are approved, what password complexity the site "
        "requires, how large logs may grow and how long they are kept, which logs go "
        "where, and whether each setuid program is expected. The files are readable; "
        "the verdict depends on a policy this product does not hold, so computing one "
        "would be inventing the policy"),
    "REPOSITORY": (
        "comparing the installed packages with what the distribution's repositories offer "
        "today. That needs the current repository metadata (or the Amazon Linux security "
        "advisories, which are not published to OSV), a network read the zero-telemetry "
        "boundary does not make. An operator-supplied advisory bundle would lift it"),
    "SERVICE_INVENTORY": (
        "SSM Inventory reporting systemd unit state for the host. AWS:Service is "
        "collected for Windows services; whether a given Linux instance reports anything "
        "under it is not something this mapping asserts, so AL2-03 reads what is there "
        "and states it when the type is absent rather than assuming"),
}

#: (number, this project's own description, recommendation count, DECIDED count —
#: COVERED plus CONFIGURED)
SUBSECTIONS: Tuple[Tuple[str, str, int, int], ...] = (
    ("1.1", "Filesystem kernel modules, and mount options on /tmp, /dev/shm, /var and /home", 33, 32),
    ("1.2", "Package repository trust: GPG key configuration and gpgcheck enforcement", 5, 2),
    ("1.3", "Authentication required for single-user mode", 1, 1),
    ("1.4", "SELinux: installed, not disabled at boot, and actually enforcing", 7, 6),
    ("1.5", "Core dumps, ASLR and kernel memory-protection parameters", 10, 10),
    ("1.6", "Login banners and the permissions on the files that hold them", 6, 6),
    ("2.1", "Time synchronisation", 3, 3),
    ("2.2", "Special-purpose server daemons that should not be present on a server", 22, 21),
    ("2.3", "Client packages for protocols that authenticate in cleartext", 5, 5),
    ("3.1", "Unused interface kinds: IPv6, wireless and Bluetooth", 3, 1),
    ("3.2", "Kernel modules for uncommon network protocols", 3, 3),
    ("3.3", "Network-stack sysctl parameters", 26, 26),
    ("4.1", "Host firewall: installed, running, and with a default-deny zone", 8, 1),
    ("5.1", "cron and at: the daemon, and access to the files that schedule work", 9, 8),
    ("5.2", "The SSH daemon's configuration and host-key file permissions", 22, 22),
    ("5.3", "sudo: logging, pty use, and re-authentication", 7, 7),
    ("5.4", "PAM: password quality, account lockout and password hashing", 20, 18),
    ("5.5", "Shadow-suite account ageing, and the state of root and system accounts", 17, 16),
    ("6.1", "journald and rsyslog: retention, forwarding and file permissions", 15, 8),
    ("6.2", "auditd: rule coverage, buffer sizing and protection of the audit log", 40, 37),
    ("6.3", "Filesystem integrity checking with AIDE", 3, 2),
    ("7.1", "Permissions and ownership on the system account files", 13, 12),
    ("7.2", "Local user and group account hygiene", 9, 9),)

#: number -> (source, verdict, checks, blocker). No titles: see the module docstring.
RECOMMENDATIONS: Dict[str, Tuple[str, str, Tuple[str, ...], str]] = {
    "1.1.1.1": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "1.1.1.2": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "1.1.1.3": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "1.1.1.4": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "1.1.1.5": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "1.1.1.6": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "1.1.1.7": ("KERNEL", BLOCKED, (), "RUNTIME"),
    "1.1.2.1.1": ("SERVICE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.1.2": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.1.3": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.1.4": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.2.1": ("OTHER", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.2.2": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.2.3": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.2.4": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.3.1": ("OTHER", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.3.2": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.3.3": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.4.1": ("OTHER", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.4.2": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.4.3": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.5.1": ("OTHER", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.5.2": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.5.3": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.5.4": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.6.1": ("OTHER", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.6.2": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.6.3": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.6.4": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.7.1": ("OTHER", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.7.2": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.7.3": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.1.2.7.4": ("FILE", CONFIGURED, ("AL2-FS-03",), ""),
    "1.2.1": ("PKG", BLOCKED, (), "SITE_POLICY"),
    "1.2.2": ("FILE", COVERED, ("AL2-FS-09",), ""),
    "1.2.3": ("FILE", COVERED, ("AL2-FS-09",), ""),
    "1.2.4": ("FILE", BLOCKED, (), "SITE_POLICY"),
    "1.2.5": ("OTHER", BLOCKED, (), "REPOSITORY"),
    "1.3.1": ("FILE", COVERED, ("AL2-FS-09",), ""),
    "1.4.1.1": ("PKG", COVERED, ("AL2-02",), ""),
    "1.4.1.2": ("FILE", COVERED, ("AL2-FS-09",), ""),
    "1.4.1.3": ("FILE", CONFIGURED, ("AL2-FS-09",), ""),
    "1.4.1.4": ("FILE", CONFIGURED, ("AL2-FS-09",), ""),
    "1.4.1.5": ("FILE", CONFIGURED, ("AL2-FS-09",), ""),
    "1.4.1.6": ("FILE", BLOCKED, (), "RUNTIME"),
    "1.4.1.7": ("PKG", COVERED, ("AL2-01",), ""),
    "1.5.1": ("FILE", COVERED, ("AL2-FS-09",), ""),
    "1.5.2": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "1.5.3": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "1.5.4": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "1.5.5": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "1.5.6": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "1.5.7": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "1.5.8": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "1.5.9": ("FILE", COVERED, ("AL2-FS-09",), ""),
    "1.5.10": ("FILE", COVERED, ("AL2-FS-09",), ""),
    "1.6.1": ("FILE", COVERED, ("AL2-FS-09",), ""),
    "1.6.2": ("FILE", COVERED, ("AL2-FS-09",), ""),
    "1.6.3": ("FILE", COVERED, ("AL2-FS-09",), ""),
    "1.6.4": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "1.6.5": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "1.6.6": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "2.1.1": ("PKG", COVERED, ("AL2-02",), ""),
    "2.1.2": ("FILE", COVERED, ("AL2-FS-09",), ""),
    "2.1.3": ("FILE", COVERED, ("AL2-FS-09",), ""),
    "2.2.1": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.2": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.3": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.4": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.5": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.6": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.7": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.8": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.9": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.10": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.11": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.12": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.13": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.14": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.15": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.16": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.17": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.18": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.19": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "2.2.20": ("PKG", COVERED, ("AL2-01",), ""),
    "2.2.21": ("FILE", CONFIGURED, ("AL2-FS-09",), ""),
    "2.2.22": ("OTHER", BLOCKED, (), "RUNTIME"),
    "2.3.1": ("PKG", COVERED, ("AL2-01",), ""),
    "2.3.2": ("PKG", COVERED, ("AL2-01",), ""),
    "2.3.3": ("PKG", COVERED, ("AL2-01",), ""),
    "2.3.4": ("PKG", COVERED, ("AL2-01",), ""),
    "2.3.5": ("PKG", COVERED, ("AL2-01",), ""),
    "3.1.1": ("KERNEL", BLOCKED, (), "RUNTIME"),
    "3.1.2": ("KERNEL", BLOCKED, (), "RUNTIME"),
    "3.1.3": ("PKG", COVERED, ("AL2-01", "AL2-03"), ""),
    "3.2.1": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.2.2": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.2.3": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.1.1": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.1.2": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.1.3": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.1.4": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.1.5": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.1.6": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.1.7": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.1.8": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.1.9": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.1.10": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.1.11": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.1.12": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.1.13": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.1.14": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.1.15": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.1.16": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.1.17": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.1.18": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.2.1": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.2.2": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.2.3": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.2.4": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.2.5": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.2.6": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.2.7": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "3.3.2.8": ("KERNEL", CONFIGURED, ("AL2-FS-02",), ""),
    "4.1.1": ("PKG", COVERED, ("AL2-02",), ""),
    "4.1.2": ("SERVICE", BLOCKED, (), "SERVICE_INVENTORY"),
    "4.1.3": ("ACCOUNT", BLOCKED, (), "RUNTIME"),
    "4.1.4": ("FILE", BLOCKED, (), "RUNTIME"),
    "4.1.5": ("FILE", BLOCKED, (), "RUNTIME"),
    "4.1.6": ("ACCOUNT", BLOCKED, (), "RUNTIME"),
    "4.1.7": ("FILE", BLOCKED, (), "RUNTIME"),
    "4.1.8": ("OTHER", BLOCKED, (), "RUNTIME"),
    "5.1.1.1": ("SERVICE", BLOCKED, (), "SERVICE_INVENTORY"),
    "5.1.1.2": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "5.1.1.3": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "5.1.1.4": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "5.1.1.5": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "5.1.1.6": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "5.1.1.7": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "5.1.1.8": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "5.1.2.1": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "5.2.1": ("FILEMODE", COVERED, ("AL2-FS-01",), ""),
    "5.2.2": ("FILEMODE", COVERED, ("AL2-FS-01",), ""),
    "5.2.3": ("FILEMODE", COVERED, ("AL2-FS-01",), ""),
    "5.2.4": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.2.5": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.2.6": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.2.7": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.2.8": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.2.9": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.2.10": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.2.11": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.2.12": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.2.13": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.2.14": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.2.15": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.2.16": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.2.17": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.2.18": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.2.19": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.2.20": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.2.21": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.2.22": ("FILE", COVERED, ("AL2-FS-01",), ""),
    "5.3.1": ("PKG", COVERED, ("AL2-02",), ""),
    "5.3.2": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.3.3": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.3.4": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.3.5": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.3.6": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.3.7": ("ACCOUNT", COVERED, ("AL2-FS-04",), ""),
    "5.4.1.1": ("PKG", BLOCKED, (), "REPOSITORY"),
    "5.4.1.2": ("PKG", COVERED, ("AL2-02",), ""),
    "5.4.2.1.1": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.4.2.1.2": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.4.2.1.3": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.4.2.1.4": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.4.2.2.1": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.4.2.2.2": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.4.2.2.3": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.4.2.2.4": ("FILE", BLOCKED, (), "SITE_POLICY"),
    "5.4.2.2.5": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.4.2.2.6": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.4.2.3.1": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.4.2.3.2": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.4.2.3.3": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.4.2.3.4": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.4.2.4.1": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.4.2.4.2": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.4.2.4.3": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.4.2.4.4": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.5.1.1": ("ACCOUNT", COVERED, ("AL2-FS-04",), ""),
    "5.5.1.2": ("ACCOUNT", COVERED, ("AL2-FS-04",), ""),
    "5.5.1.3": ("ACCOUNT", COVERED, ("AL2-FS-04",), ""),
    "5.5.1.4": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.5.1.5": ("ACCOUNT", COVERED, ("AL2-FS-04",), ""),
    "5.5.1.6": ("ACCOUNT", COVERED, ("AL2-FS-04",), ""),
    "5.5.2.1": ("ACCOUNT", COVERED, ("AL2-FS-05",), ""),
    "5.5.2.2": ("ACCOUNT", COVERED, ("AL2-FS-05",), ""),
    "5.5.2.3": ("ACCOUNT", COVERED, ("AL2-FS-05",), ""),
    "5.5.2.4": ("OTHER", COVERED, ("AL2-FS-05",), ""),
    "5.5.2.5": ("FILEMODE", BLOCKED, (), "RUNTIME"),
    "5.5.2.6": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.5.2.7": ("ACCOUNT", COVERED, ("AL2-FS-05",), ""),
    "5.5.2.8": ("ACCOUNT", COVERED, ("AL2-FS-05",), ""),
    "5.5.3.1": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.5.3.2": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "5.5.3.3": ("FILE", COVERED, ("AL2-FS-04",), ""),
    "6.1.1.1": ("SERVICE", BLOCKED, (), "SERVICE_INVENTORY"),
    "6.1.1.2": ("FILE", CONFIGURED, ("AL2-FS-07",), ""),
    "6.1.1.3": ("FILE", COVERED, ("AL2-FS-07",), ""),
    "6.1.1.4": ("FILE", COVERED, ("AL2-FS-07",), ""),
    "6.1.1.5": ("FILE", COVERED, ("AL2-FS-07",), ""),
    "6.1.1.6": ("FILE", BLOCKED, (), "SITE_POLICY"),
    "6.1.1.7": ("FILEMODE", BLOCKED, (), "SITE_POLICY"),
    "6.1.2.1": ("PKG", COVERED, ("AL2-02",), ""),
    "6.1.2.2": ("SERVICE", BLOCKED, (), "SERVICE_INVENTORY"),
    "6.1.2.3": ("FILE", COVERED, ("AL2-FS-07",), ""),
    "6.1.2.4": ("FILE", BLOCKED, (), "SITE_POLICY"),
    "6.1.2.5": ("FILE", COVERED, ("AL2-FS-07",), ""),
    "6.1.2.6": ("FILE", COVERED, ("AL2-FS-07",), ""),
    "6.1.2.7": ("FILE", BLOCKED, (), "SITE_POLICY"),
    "6.1.3.1": ("FILEMODE", BLOCKED, (), "FILESYSTEM"),
    "6.2.1.1": ("PKG", COVERED, ("AL2-02",), ""),
    "6.2.1.2": ("FILE", COVERED, ("AL2-FS-06",), ""),
    "6.2.1.3": ("FILE", COVERED, ("AL2-FS-06",), ""),
    "6.2.1.4": ("SERVICE", BLOCKED, (), "SERVICE_INVENTORY"),
    "6.2.2.1": ("FILE", BLOCKED, (), "SITE_POLICY"),
    "6.2.2.2": ("FILE", COVERED, ("AL2-FS-06",), ""),
    "6.2.2.3": ("FILE", COVERED, ("AL2-FS-06",), ""),
    "6.2.2.4": ("FILE", COVERED, ("AL2-FS-06",), ""),
    "6.2.3.1": ("FILE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.2": ("FILE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.3": ("FILE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.4": ("FILE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.5": ("FILE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.6": ("FILEMODE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.7": ("FILE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.8": ("ACCOUNT", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.9": ("FILE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.10": ("FILE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.11": ("FILE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.12": ("FILE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.13": ("FILE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.14": ("FILE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.15": ("FILE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.16": ("FILE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.17": ("FILE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.18": ("FILE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.19": ("KERNEL", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.20": ("FILE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.21": ("FILE", CONFIGURED, ("AL2-FS-06",), ""),
    "6.2.3.22": ("FILE", BLOCKED, (), "RUNTIME"),
    "6.2.4.1": ("FILEMODE", COVERED, ("AL2-FS-06",), ""),
    "6.2.4.2": ("FILEMODE", COVERED, ("AL2-FS-06",), ""),
    "6.2.4.3": ("FILEMODE", COVERED, ("AL2-FS-06",), ""),
    "6.2.4.4": ("FILEMODE", COVERED, ("AL2-FS-06",), ""),
    "6.2.4.5": ("FILEMODE", COVERED, ("AL2-FS-06",), ""),
    "6.2.4.6": ("FILE", COVERED, ("AL2-FS-06",), ""),
    "6.2.4.7": ("FILE", COVERED, ("AL2-FS-06",), ""),
    "6.2.4.8": ("FILEMODE", COVERED, ("AL2-FS-06",), ""),
    "6.2.4.9": ("FILEMODE", COVERED, ("AL2-FS-06",), ""),
    "6.2.4.10": ("FILEMODE", COVERED, ("AL2-FS-06",), ""),
    "6.3.1": ("PKG", COVERED, ("AL2-02",), ""),
    "6.3.2": ("SERVICE", BLOCKED, (), "SERVICE_INVENTORY"),
    "6.3.3": ("FILE", COVERED, ("AL2-FS-06",), ""),
    "7.1.1": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "7.1.2": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "7.1.3": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "7.1.4": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "7.1.5": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "7.1.6": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "7.1.7": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "7.1.8": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "7.1.9": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "7.1.10": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "7.1.11": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "7.1.12": ("FILEMODE", COVERED, ("AL2-FS-08",), ""),
    "7.1.13": ("FILEMODE", BLOCKED, (), "SITE_POLICY"),
    "7.2.1": ("ACCOUNT", COVERED, ("AL2-FS-05",), ""),
    "7.2.2": ("ACCOUNT", COVERED, ("AL2-FS-05",), ""),
    "7.2.3": ("ACCOUNT", COVERED, ("AL2-FS-05",), ""),
    "7.2.4": ("ACCOUNT", COVERED, ("AL2-FS-05",), ""),
    "7.2.5": ("ACCOUNT", COVERED, ("AL2-FS-05",), ""),
    "7.2.6": ("ACCOUNT", COVERED, ("AL2-FS-05",), ""),
    "7.2.7": ("ACCOUNT", COVERED, ("AL2-FS-05",), ""),
    "7.2.8": ("FILEMODE", COVERED, ("AL2-FS-05",), ""),
    "7.2.9": ("FILEMODE", COVERED, ("AL2-FS-05",), ""),
}


def _sort_key(rec: str) -> Tuple[int, ...]:
    parts = [int(p) for p in rec.split(".")]
    return tuple(parts + [0] * (5 - len(parts)))


def checks_for(rec: str) -> Tuple[str, ...]:
    """The checks that decide ``rec``, or ``()``."""
    entry = RECOMMENDATIONS.get(rec)
    return entry[2] if entry else ()


def blocker_for(rec: str) -> str:
    """Why ``rec`` is not decided, or ``""`` when a check decides it."""
    entry = RECOMMENDATIONS.get(rec)
    return entry[3] if entry else ""


def by_source() -> Dict[str, int]:
    """How many recommendations read each kind of state — the shape of the problem."""
    out: Dict[str, int] = {s: 0 for s in SOURCES}
    for src, _v, _c, _b in RECOMMENDATIONS.values():
        out[src] = out.get(src, 0) + 1
    return out


def decided(rec: str) -> bool:
    """Whether a check stands behind ``rec`` (COVERED or CONFIGURED)."""
    entry = RECOMMENDATIONS.get(rec)
    return bool(entry) and entry[1] in DECIDED
