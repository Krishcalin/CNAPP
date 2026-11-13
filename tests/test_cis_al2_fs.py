"""CIS Amazon Linux 2 v4.0.0 decided from the snapshot's filesystem (P2.2).

What these tests hold, in order of how badly each would mislead if it broke:

* a runtime-only recommendation is never decided, and a row decided on the weaker
  "configured on disk" claim says so in its finding;
* no password hash, no password field and no key ever appears in a finding;
* an unreadable file, or a path under an /etc/fstab mount the snapshot does not hold,
  decides nothing (WARN), where an ABSENT file follows the tool's documented default;
* each parser follows its tool's semantics, not grep's: sshd's first-value-wins, Include
  and Match; systemd-sysctl's directory precedence and lexical order; kmod's first install
  command; mount(8)'s option order; PAM's include; sudoers' includedir rules;
* every recommendation the engine decides PASSES on a compliant tree and FAILS on a
  non-compliant one — through a DictExtractor-shaped tree and through the real reader on
  the golden images;
* the scanner emits it through the side-scan, one row per recommendation, and the default
  path (no side-scan) is untouched.
"""
from __future__ import annotations

import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _al2_host_tree as T                                          # noqa: E402
from engine import aws_cis_al2_fs as FS                             # noqa: E402
from engine import aws_cis_al2_map as M                             # noqa: E402
from engine.aws_sidescan import DictExtractor, Package              # noqa: E402

NOW = 1_762_819_200          # 2025-11-11T00:00:00Z — fixed, so ageing is reproducible


def run(entries, **kw):
    return FS.evaluate(T.MetaTree(entries, **{k: v for k, v in kw.items()
                                              if k in ("unreadable", "notes")}),
                       now_epoch=NOW, packages=kw.get("packages"))


def by_rec(a):
    return {d.rec: d for d in a.decisions}


def tree(base, **changes):
    e = dict(base)
    for k, v in changes.items():
        path = k
        if v is None:
            e.pop(path, None)
        else:
            e[path] = v
    return e


def sshd(text, extra=None, mode=0o600):
    e = T.good()
    e["/etc/ssh/sshd_config"] = T.F(text, mode)
    e.pop("/etc/ssh/sshd_config.d/50-x11.conf", None)
    for k, v in (extra or {}).items():
        e[k] = v
    return by_rec(run(e))


# ═════════════════════════════════════════════════════════════════════════════════
# the whole benchmark, both ways
# ═════════════════════════════════════════════════════════════════════════════════
def test_every_decided_recommendation_passes_on_a_compliant_host():
    a = run(T.good())
    assert len(a.decisions) == len(FS.DECIDES) == 221
    bad = [(d.rec, d.status, d.statement) for d in a.decisions if d.status != FS.PASS]
    assert not bad, bad


def test_every_decided_recommendation_fails_on_a_non_compliant_host():
    """Between the two broken hosts, every row the engine decides reaches an actual FAIL —
    a check that can only ever pass is a claim, not a control."""
    failed = set()
    for entries in (T.bad(), T.bad_bare()):
        failed |= {d.rec for d in run(entries).decisions if d.status == FS.FAIL}
    missing = sorted(set(FS.DECIDES) - failed, key=FS._rec_key)
    assert not missing, missing


def test_every_failure_carries_a_fix_and_its_recommendation_number():
    for entries in (T.bad(), T.bad_bare()):
        for d in run(entries).decisions:
            assert d.rec in FS.DECIDES and d.check == FS.DECIDES[d.rec][0]
            if d.status == FS.FAIL:
                assert d.fix, f"{d.rec} fails with no fix"


def test_no_secret_material_reaches_a_finding():
    """The account checks report FACTS about a password field — empty, locked, not
    shadowed — and never the field. The BAD tree carries hash-shaped strings, a
    non-shadowed password field and host keys; none may surface."""
    secrets = (T.FAKE_HASH, "fixtureSALT", "secretish", "placeholder host key",
               "AAAAplaceholder", "machine x login y")
    for entries in (T.good(), T.bad(), T.bad_bare()):
        a = run(entries)
        blob = "\n".join(d.statement + " " + d.fix for d in a.decisions) + "\n".join(a.notes)
        for s in secrets:
            assert s not in blob, s


def test_bad_host_findings_name_the_accounts_not_their_passwords():
    r = by_rec(run(T.bad()))
    assert r["5.5.2.1"].status == FS.FAIL and "toor" in r["5.5.2.1"].statement
    assert r["7.2.1"].status == FS.FAIL and "legacy" in r["7.2.1"].statement
    assert r["7.2.2"].status == FS.FAIL and "bob" in r["7.2.2"].statement
    assert r["5.5.2.4"].status == FS.FAIL and "empty" in r["5.5.2.4"].statement


# ═════════════════════════════════════════════════════════════════════════════════
# honesty: runtime rows, claims, absent vs unreadable
# ═════════════════════════════════════════════════════════════════════════════════
RUNTIME_ONLY = {"1.1.1.7", "1.4.1.6", "2.2.22", "3.1.1", "3.1.2", "4.1.3", "4.1.4", "4.1.5",
                "4.1.6", "4.1.7", "4.1.8", "5.5.2.5", "6.2.3.22"}


def test_a_runtime_only_recommendation_is_never_decided():
    assert {r for r, v in M.RECOMMENDATIONS.items() if v[3] == "RUNTIME"} == RUNTIME_ONLY
    assert not RUNTIME_ONLY & set(FS.DECIDES)
    for entries in (T.good(), T.bad(), T.bad_bare(), {}):
        got = {d.rec for d in run(entries).decisions}
        assert not got & RUNTIME_ONLY


def test_the_mapping_and_the_engine_agree_row_for_row():
    for rec, (src, verdict, checks, blocker) in M.RECOMMENDATIONS.items():
        fs_checks = [c for c in checks if c.startswith("AL2-FS-")]
        if rec in FS.DECIDES:
            check, claim = FS.DECIDES[rec]
            assert fs_checks == [check], rec
            assert verdict == (M.COVERED if claim == FS.ON_DISK else M.CONFIGURED), rec
        else:
            assert not fs_checks, rec


def test_a_kernel_row_is_decided_only_as_configured():
    """A KERNEL row's audit reads the running kernel; a snapshot cannot. Each one that is
    decided must carry the CONFIGURED verdict, never COVERED."""
    for rec, (src, verdict, _c, _b) in M.RECOMMENDATIONS.items():
        if src == "KERNEL" and verdict in M.DECIDED:
            assert verdict == M.CONFIGURED, rec


_DISK = re.compile(r"on disk|at (?:next )?boot|configured", re.I)


def test_a_configured_row_says_on_disk_in_its_finding():
    for entries in (T.good(), T.bad(), T.bad_bare()):
        for d in run(entries).decisions:
            if FS.DECIDES[d.rec][1] == FS.CONFIG and d.status in (FS.PASS, FS.FAIL):
                assert _DISK.search(d.statement), (d.rec, d.statement)


def test_every_warn_says_not_established():
    for entries in (T.good(), T.bad(), T.bad_bare(), {}):
        for d in run(entries).decisions:
            if d.status == FS.WARN:
                assert d.statement.startswith("not established"), (d.rec, d.statement)


def test_an_unreadable_file_decides_nothing_where_an_absent_one_follows_the_default():
    # absent login.defs: shadow-utils' defaults apply, and PASS_MAX_DAYS 99999 fails
    absent = by_rec(run(tree(T.good(), **{"/etc/login.defs": None})))
    assert absent["5.5.1.1"].status == FS.FAIL
    # unreadable login.defs: nothing is known
    unread = by_rec(run(T.good(), unreadable={"/etc/login.defs"}))
    for r in ("5.5.1.1", "5.5.1.2", "5.5.1.3", "5.5.1.4", "5.5.1.5", "5.5.1.6"):
        assert unread[r].status == FS.WARN, (r, unread[r])
        assert "login.defs" in unread[r].statement


def test_an_unreadable_shadow_is_not_reported_as_absent():
    r = by_rec(run(T.good(), unreadable={"/etc/shadow"}))
    assert r["7.2.2"].status == FS.WARN and "could not be read" in r["7.2.2"].statement


def test_an_unreadable_sshd_config_decides_no_ssh_row():
    r = by_rec(run(T.good(), unreadable={"/etc/ssh/sshd_config"}))
    assert all(r[x].status == FS.WARN for x in FS._span("5.2", 1, 22))


def test_a_path_under_a_mount_the_snapshot_does_not_hold_decides_nothing():
    note = ("/etc/fstab mounts /var/log/audit from UUID=7, which is not on this volume or "
            "could not be read — nothing under /var/log/audit was scanned, so the side-scan "
            "of this host is PARTIAL")
    a = run(T.good(), notes=[note])
    r = by_rec(a)
    for x in ("6.2.4.1", "6.2.4.2", "6.2.4.3", "6.2.4.4"):
        assert r[x].status == FS.WARN, (x, r[x])
    assert r["7.1.11"].status == FS.WARN          # the walk did not see that filesystem
    assert any("/var/log/audit" in n for n in a.notes)


def test_a_plain_dict_extractor_decides_content_and_withholds_modes():
    """A DictExtractor has no inode metadata. Content rows decide exactly as they do with
    it; every mode/owner row is NOT ESTABLISHED, never a PASS on a made-up 0600."""
    plain = FS.evaluate(DictExtractor(T.MetaTree(T.good()).files()), now_epoch=NOW)
    r = by_rec(plain)
    meta = {"5.2.1", "5.2.2", "5.2.3", "1.6.4", "1.6.5", "1.6.6", "5.1.1.2", "5.1.1.3",
            "5.1.1.4", "5.1.1.5", "5.1.1.6", "5.1.1.7", "5.1.1.8", "5.1.2.1", "7.2.8", "7.2.9",
            "6.2.3.6", "7.1.11", "7.1.12"} | {f"7.1.{i}" for i in range(1, 11)} | \
        {f"6.2.4.{i}" for i in range(1, 11)}
    for rec in meta:
        assert r[rec].status == FS.WARN, (rec, r[rec])
    for rec, d in r.items():
        if rec not in meta:
            assert d.status == FS.PASS, (rec, d)
    assert any("no file modes" in n for n in plain.notes)


def test_the_gate_assesses_amazon_linux_2_only():
    a = FS.assess(T.MetaTree(T.good()), now_epoch=NOW)
    assert a.applicable and "ON DISK" in a.statement and len(a.decisions) == 221
    e = T.good()
    e["/etc/os-release"] = T.F('ID="amzn"\nVERSION_ID="2023"\nPRETTY_NAME="Amazon Linux 2023"\n')
    b = FS.assess(T.MetaTree(e), now_epoch=NOW)
    assert not b.applicable and not b.decisions and "Amazon Linux 2023" in b.statement
    c = FS.assess(DictExtractor({}), now_epoch=NOW)
    assert not c.applicable and "unknown" in c.statement


# ═════════════════════════════════════════════════════════════════════════════════
# sshd_config(5)
# ═════════════════════════════════════════════════════════════════════════════════
def test_sshd_first_value_wins_and_a_later_duplicate_changes_nothing():
    r = sshd(T.GOOD_SSHD.replace("PermitRootLogin no",
                                 "PermitRootLogin no\nPermitRootLogin yes"))
    assert r["5.2.20"].status == FS.PASS
    r = sshd("PermitRootLogin yes\n" + T.GOOD_SSHD)
    assert r["5.2.20"].status == FS.FAIL


def test_sshd_keywords_and_yes_no_values_are_case_insensitive():
    r = sshd(T.GOOD_SSHD.replace("PermitRootLogin no", "permitrootlogin NO")
             .replace("UsePAM yes", "USEPAM Yes"))
    assert r["5.2.20"].status == FS.PASS and r["5.2.22"].status == FS.PASS
    r = sshd("PERMITROOTLOGIN Yes\n" + T.GOOD_SSHD)
    assert r["5.2.20"].status == FS.FAIL


def test_sshd_keyword_equals_value_and_trailing_comments():
    r = sshd(T.GOOD_SSHD.replace("MaxAuthTries 4", "MaxAuthTries=3   # three")
             .replace("LoginGraceTime 60", "LoginGraceTime = 1m"))
    assert r["5.2.16"].status == FS.PASS and "3" in r["5.2.16"].statement
    assert r["5.2.13"].status == FS.PASS


def test_sshd_include_is_read_in_place_and_its_first_value_wins():
    """Include at the top: the included file's value is read FIRST and so it wins over
    the main file's later line — the way RHEL 9 and Ubuntu ship sshd_config.d."""
    main = "Include /etc/ssh/sshd_config.d/*.conf\n" + T.GOOD_SSHD
    r = sshd(main, {"/etc/ssh/sshd_config.d/10-cloud.conf": T.F("PasswordAuthentication yes\n"
                                                               "PermitRootLogin yes\n", 0o600)})
    assert r["5.2.20"].status == FS.FAIL and "10-cloud.conf" in r["5.2.20"].statement
    # the same line in an include placed AFTER the setting loses
    main = (T.GOOD_SSHD.replace("Include /etc/ssh/sshd_config.d/*.conf\n", "")
            + "Include /etc/ssh/sshd_config.d/*.conf\n")
    r = sshd(main, {"/etc/ssh/sshd_config.d/10-cloud.conf": T.F("PermitRootLogin yes\n", 0o600)})
    assert r["5.2.20"].status == FS.PASS


def test_sshd_relative_include_resolves_under_etc_ssh_in_lexical_order():
    main = "Include conf.d/*.conf\n"
    r = sshd(main, {"/etc/ssh/conf.d/20-b.conf": T.F("MaxAuthTries 9\n", 0o600),
                    "/etc/ssh/conf.d/10-a.conf": T.F("MaxAuthTries 2\n", 0o600)})
    assert r["5.2.16"].status == FS.PASS and "10-a.conf" in r["5.2.16"].statement


def test_sshd_match_block_that_weakens_a_setting_fails_the_row():
    text = T.GOOD_SSHD + "Match Address 10.0.0.0/8\n    PermitRootLogin yes\n"
    r = sshd(text)
    assert r["5.2.20"].status == FS.FAIL
    assert "Match Address 10.0.0.0/8" in r["5.2.20"].statement
    assert "global setting passes" in r["5.2.20"].statement


def test_sshd_match_block_values_never_become_the_global_value():
    """A keyword set only under Match is not the global value: PermitRootLogin unset
    globally falls to sshd's default (prohibit-password) and fails, even though the Match
    block says no."""
    text = T.GOOD_SSHD.replace("PermitRootLogin no\n", "") + \
        "Match User admin\n    PermitRootLogin no\n"
    r = sshd(text)
    assert r["5.2.20"].status == FS.FAIL and "default" in r["5.2.20"].statement


def test_sshd_match_context_is_restored_after_an_include():
    """A Match inside an included file ends with that file: the main file's next line is
    global again (servconf.c restores the context after Include)."""
    main = ("Include /etc/ssh/sshd_config.d/*.conf\n" +
            T.GOOD_SSHD.replace("PermitRootLogin no\n", "") + "PermitRootLogin no\n")
    r = sshd(main, {"/etc/ssh/sshd_config.d/50-m.conf":
                    T.F("Match User deploy\n    MaxAuthTries 2\n", 0o600)})
    assert r["5.2.20"].status == FS.PASS


def test_sshd_include_inside_a_match_is_conditional():
    main = (T.GOOD_SSHD + "Match User legacy\n    Include /etc/ssh/legacy.conf\n")
    r = sshd(main, {"/etc/ssh/legacy.conf": T.F("PermitEmptyPasswords yes\n", 0o600)})
    assert r["5.2.19"].status == FS.FAIL and "Match User legacy" in r["5.2.19"].statement


def test_sshd_an_unreadable_include_decides_no_content_row():
    main = "Include /etc/ssh/sshd_config.d/*.conf\n" + T.GOOD_SSHD
    e = T.good()
    e["/etc/ssh/sshd_config"] = T.F(main, 0o600)
    r = by_rec(FS.evaluate(T.MetaTree(e, unreadable={"/etc/ssh/sshd_config.d/50-x11.conf"}),
                           now_epoch=NOW))
    assert r["5.2.20"].status == FS.WARN and "could not be read" in r["5.2.20"].statement
    assert r["5.2.1"].status in (FS.PASS, FS.WARN)


def test_sshd_defaults_follow_the_manual_page():
    """Absent is not off: an unset keyword takes sshd's documented default."""
    r = sshd("AllowGroups x\nBanner /etc/issue.net\nClientAliveInterval 15\n")
    assert r["5.2.19"].status == FS.PASS          # PermitEmptyPasswords defaults to no
    assert r["5.2.11"].status == FS.PASS          # IgnoreRhosts defaults to yes
    assert r["5.2.17"].status == FS.PASS          # MaxSessions defaults to 10
    assert r["5.2.13"].status == FS.FAIL          # LoginGraceTime defaults to 120
    assert r["5.2.16"].status == FS.FAIL          # MaxAuthTries defaults to 6
    assert r["5.2.18"].status == FS.FAIL          # MaxStartups defaults to 10:30:100
    assert r["5.2.22"].status == FS.FAIL          # UsePAM defaults to no
    assert r["5.2.20"].status == FS.FAIL          # prohibit-password is not no
    # the algorithm lists default to a compiled-in list that changed between releases
    for rec in ("5.2.6", "5.2.12", "5.2.15"):
        assert r[rec].status == FS.WARN and "not established" in r[rec].statement


def test_sshd_algorithm_lists():
    r = sshd(T.GOOD_SSHD.replace("Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,"
                                 "aes256-ctr", "Ciphers +aes128-cbc"))
    assert r["5.2.6"].status == FS.FAIL
    r = sshd(T.GOOD_SSHD.replace("Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,"
                                 "aes256-ctr", "Ciphers -3des-cbc"))
    assert r["5.2.6"].status == FS.WARN
    r = sshd(T.GOOD_SSHD.replace("Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,"
                                 "aes256-ctr", "Ciphers chacha20-poly1305@openssh.com,aes256-ctr"))
    assert r["5.2.6"].status == FS.WARN and "Terrapin" in r["5.2.6"].statement


def test_sshd_maxstartups_single_value_means_no_random_early_drop():
    r = sshd(T.GOOD_SSHD.replace("MaxStartups 10:30:60", "MaxStartups 10"))
    assert r["5.2.18"].status == FS.FAIL and "10:100:10" in r["5.2.18"].statement


def test_sshd_absent_and_not_installed_is_not_applicable():
    e = T.good()
    for p in ("/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/50-x11.conf", "/usr/sbin/sshd"):
        e.pop(p)
    r = by_rec(run(e))
    assert all(r[x].status == FS.NA for x in FS._span("5.2", 1, 22))


def test_sshd_private_key_group_ssh_keys_is_allowed_at_0640_only():
    e = T.good()
    e["/etc/ssh/ssh_host_ed25519_key"] = T.F("k\n", 0o660, 0, 994)
    assert by_rec(run(e))["5.2.2"].status == FS.FAIL


# ═════════════════════════════════════════════════════════════════════════════════
# sysctl.d(5), modprobe.d(5)
# ═════════════════════════════════════════════════════════════════════════════════
def test_sysctl_a_file_in_etc_hides_the_same_name_in_usr_lib():
    e = T.good()
    e.pop("/etc/sysctl.d/60-cis.conf")
    e["/usr/lib/sysctl.d/60-cis.conf"] = T.F(T.GOOD_SYSCTL)
    e["/etc/sysctl.d/60-cis.conf"] = T.F("net.ipv4.ip_forward = 1\n")
    r = by_rec(run(e))
    assert r["3.3.1.1"].status == FS.FAIL and "/etc/sysctl.d/60-cis.conf" in r["3.3.1.1"].statement
    assert r["3.3.1.18"].status == FS.FAIL      # the /usr/lib copy is hidden entirely


def test_sysctl_the_lexically_later_file_wins_across_directories():
    e = T.good()
    e["/usr/lib/sysctl.d/99-vendor.conf"] = T.F("kernel.randomize_va_space = 0\n")
    r = by_rec(run(e))
    assert r["1.5.8"].status == FS.FAIL and "99-vendor.conf" in r["1.5.8"].statement


def test_sysctl_slash_separated_keys_and_the_ignore_errors_prefix():
    e = T.good()
    e["/etc/sysctl.d/70-slash.conf"] = T.F("-net/ipv4/ip_forward = 1\n")
    r = by_rec(run(e))
    assert r["3.3.1.1"].status == FS.FAIL


def test_sysctl_only_in_an_unlinked_sysctl_conf_is_not_established():
    e = T.good()
    e["/etc/sysctl.d/60-cis.conf"] = T.F(T.GOOD_SYSCTL.replace("net.ipv4.ip_forward = 0\n", ""))
    e["/etc/sysctl.conf"] = T.F("net.ipv4.ip_forward = 0\n")
    r = by_rec(run(e))
    assert r["3.3.1.1"].status == FS.WARN and "sysctl.conf" in r["3.3.1.1"].statement
    # linked in the RHEL-family way, it is read through the link and decides
    e["/etc/sysctl.d/99-sysctl.conf"] = T.L("../sysctl.conf")
    r = by_rec(run(e))
    assert r["3.3.1.1"].status == FS.PASS and "99-sysctl.conf" in r["3.3.1.1"].statement


def test_sysctl_unset_fails_the_durable_requirement_without_claiming_the_kernel():
    e = T.good()
    e["/etc/sysctl.d/60-cis.conf"] = T.F(T.GOOD_SYSCTL.replace("kernel.dmesg_restrict = 1\n", ""))
    d = by_rec(run(e))["1.5.5"]
    assert d.status == FS.FAIL and "not configured on disk" in d.statement
    assert "not read by a snapshot" in d.statement


def test_ipv6_rows_do_not_apply_when_ipv6_is_disabled_at_boot():
    e = T.good()
    e["/boot/grub2/grub.cfg"] = T.F(T.GRUB_GOOD.replace("audit=1", "audit=1 ipv6.disable=1"))
    r = by_rec(run(e))
    assert all(r[f"3.3.2.{i}"].status == FS.NA for i in range(1, 9))


def test_modprobe_the_first_install_command_wins():
    e = T.good()
    e["/etc/modprobe.d/00-early.conf"] = T.F("install cramfs /sbin/modprobe --ignore-install "
                                             "cramfs\n")
    r = by_rec(run(e))
    assert r["1.1.1.1"].status == FS.FAIL and "00-early.conf" in r["1.1.1.1"].statement


def test_modprobe_needs_both_the_install_and_the_blacklist():
    e = T.good()
    e["/etc/modprobe.d/cis.conf"] = T.F("install cramfs /bin/true\n")
    d = by_rec(run(e))["1.1.1.1"]
    assert d.status == FS.FAIL and "blacklist cramfs" in d.statement


def test_modprobe_dashes_and_underscores_name_the_same_module():
    e = T.good()
    e["/etc/modprobe.d/cis.conf"] = T.F(e["/etc/modprobe.d/cis.conf"][1].decode()
                                        .replace("install can ", "install c-a-n ")
                                        .replace("udf", "u_df"))
    r = by_rec(run(e))
    assert r["1.1.1.6"].status == FS.FAIL      # u_df is not udf
    assert r["3.2.1"].status == FS.FAIL        # c_a_n is not can


def test_a_module_no_installed_kernel_carries_passes_and_a_builtin_one_is_not_established():
    e = T.good()
    e["/etc/modprobe.d/cis.conf"] = T.F("")
    e[f"/lib/modules/{T.KVER}/modules.dep"] = T.F("kernel/fs/xfs/xfs.ko.xz:\n")
    e[f"/lib/modules/{T.KVER}/modules.builtin"] = T.F("kernel/fs/squashfs/squashfs.ko\n")
    r = by_rec(run(e))
    assert r["1.1.1.1"].status == FS.PASS and "not a module of any kernel" in r["1.1.1.1"].statement
    assert r["1.1.1.5"].status == FS.WARN and "compiled into" in r["1.1.1.5"].statement


# ═════════════════════════════════════════════════════════════════════════════════
# mounts
# ═════════════════════════════════════════════════════════════════════════════════
def test_mount_options_apply_in_order():
    e = T.good()
    e["/etc/fstab"] = T.F(T.FSTAB_GOOD.replace("/home xfs defaults,nodev,nosuid",
                                               "/home xfs nodev,nosuid,dev,defaults,nosuid"))
    r = by_rec(run(e))
    assert r["1.1.2.3.2"].status == FS.FAIL and r["1.1.2.3.3"].status == FS.PASS


def test_the_user_option_implies_nodev_nosuid_noexec():
    e = T.good()
    e["/etc/fstab"] = T.F(T.FSTAB_GOOD.replace("/var/tmp xfs defaults,nodev,nosuid,noexec",
                                               "/var/tmp xfs user"))
    r = by_rec(run(e))
    assert all(r[f"1.1.2.5.{i}"].status == FS.PASS for i in range(1, 5))


def test_dev_shm_without_an_fstab_entry_is_systemds_own_mount():
    e = T.good()
    e["/etc/fstab"] = T.F("\n".join(l for l in T.FSTAB_GOOD.splitlines()
                                    if "/dev/shm" not in l) + "\n")
    r = by_rec(run(e))
    assert r["1.1.2.2.1"].status == FS.PASS
    assert r["1.1.2.2.2"].status == FS.PASS and r["1.1.2.2.3"].status == FS.PASS
    assert r["1.1.2.2.4"].status == FS.FAIL and "systemd" in r["1.1.2.2.4"].statement


def test_tmp_through_an_enabled_tmp_mount_unit_reads_its_options():
    e = T.good()
    e["/etc/fstab"] = T.F("\n".join(l for l in T.FSTAB_GOOD.splitlines()
                                    if " /tmp " not in l) + "\n")
    e["/usr/lib/systemd/system/tmp.mount"] = T.F("[Mount]\nWhat=tmpfs\nWhere=/tmp\n"
                                                 "Options=mode=1777,strictatime,nosuid,nodev\n")
    r = by_rec(run(e))
    assert r["1.1.2.1.1"].status == FS.FAIL       # present but not enabled: not mounted
    e["/etc/systemd/system/local-fs.target.wants/tmp.mount"] = T.L(
        "/usr/lib/systemd/system/tmp.mount")
    r = by_rec(run(e))
    assert r["1.1.2.1.1"].status == FS.PASS
    assert r["1.1.2.1.2"].status == FS.PASS and r["1.1.2.1.4"].status == FS.FAIL
    e["/etc/systemd/system/tmp.mount.d/options.conf"] = T.F(
        "[Mount]\nOptions=mode=1777,nosuid,nodev,noexec\n")
    assert by_rec(run(e))["1.1.2.1.4"].status == FS.PASS


def test_a_masked_mount_unit_is_not_a_mount_even_with_an_fstab_line():
    e = T.good()
    e["/etc/systemd/system/tmp.mount"] = T.L("/dev/null")
    d = by_rec(run(e))["1.1.2.1.1"]
    assert d.status == FS.FAIL and "masks" in d.statement


def test_option_rows_are_not_applicable_without_the_mount():
    r = by_rec(run(T.bad_bare()))
    assert r["1.1.2.4.1"].status == FS.FAIL
    assert r["1.1.2.4.2"].status == FS.NA and r["1.1.2.4.3"].status == FS.NA


# ═════════════════════════════════════════════════════════════════════════════════
# PAM, login.defs, sudo
# ═════════════════════════════════════════════════════════════════════════════════
def test_faillock_arguments_on_the_pam_line_override_faillock_conf():
    e = T.good()
    e["/etc/security/faillock.conf"] = T.F("deny = 9\n")
    assert by_rec(run(e))["5.4.2.1.2"].status == FS.PASS      # deny=5 on the line wins
    pam = T.PAM_GOOD.replace(" deny=5 unlock_time=900", " unlock_time=900")
    e["/etc/pam.d/system-auth"] = T.F(pam)
    e["/etc/pam.d/password-auth"] = T.F(pam)
    d = by_rec(run(e))["5.4.2.1.2"]
    assert d.status == FS.FAIL and "faillock.conf" in d.statement


def test_faillock_unset_takes_its_documented_defaults():
    pam = T.PAM_GOOD.replace(" deny=5 unlock_time=900", "")
    e = T.good()
    e["/etc/pam.d/system-auth"] = T.F(pam)
    e["/etc/pam.d/password-auth"] = T.F(pam)
    r = by_rec(run(e))
    assert r["5.4.2.1.2"].status == FS.PASS       # default deny 3
    assert r["5.4.2.1.3"].status == FS.FAIL       # default unlock_time 600


def test_pam_include_is_followed():
    e = T.good()
    e["/etc/pam.d/password-auth"] = T.F("auth include system-auth\naccount include "
                                        "system-auth\npassword include system-auth\n")
    r = by_rec(run(e))
    assert r["5.4.2.1.1"].status == FS.PASS and r["5.4.2.4.1"].status == FS.PASS


def test_pwquality_difok_unset_is_not_established():
    e = T.good()
    e["/etc/security/pwquality.conf"] = T.F("minlen = 14\nmaxrepeat = 3\n")
    r = by_rec(run(e))
    assert r["5.4.2.2.2"].status == FS.WARN
    assert r["5.4.2.2.6"].status == FS.PASS       # dictcheck defaults on


def test_pwquality_conf_d_overrides_pwquality_conf():
    e = T.good()
    e["/etc/security/pwquality.conf.d/90-weak.conf"] = T.F("minlen = 8\n")
    assert by_rec(run(e))["5.4.2.2.3"].status == FS.FAIL


def test_sudo_use_pty_default_depends_on_the_version():
    e = T.good()
    e["/etc/sudoers"] = T.F(e["/etc/sudoers"][1].decode().replace("Defaults use_pty\n", ""),
                            0o440)
    assert by_rec(run(e))["5.3.2"].status == FS.WARN
    new = [Package("sudo", "1.9.15p5-1.amzn2", "x86_64", "sudo", "", "", "", "rpm")]
    old = [Package("sudo", "1.8.23-10.amzn2.2", "x86_64", "sudo", "", "", "", "rpm")]
    assert by_rec(run(e, packages=new))["5.3.2"].status == FS.PASS
    assert by_rec(run(e, packages=old))["5.3.2"].status == FS.FAIL


def test_sudoers_includedir_skips_names_with_a_dot_or_a_tilde():
    e = T.good()
    e["/etc/sudoers.d/bak~"] = T.F("x ALL=(ALL) NOPASSWD: ALL\n", 0o440)
    assert by_rec(run(e))["5.3.4"].status == FS.PASS
    e["/etc/sudoers.d/91-ops"] = T.F("ops ALL=(ALL) NOPASSWD: ALL\n", 0o440)
    d = by_rec(run(e))["5.3.4"]
    assert d.status == FS.FAIL and "91-ops" in d.statement


def test_password_ageing_judges_the_accounts_as_well_as_login_defs():
    e = T.good()
    e["/etc/shadow"] = T.F(T.SHADOW_GOOD.replace(":19000:1:365:7:30::\nbin",
                                                 ":19000:1:99999:7:30::\nbin"), 0o000)
    d = by_rec(run(e))["5.5.1.1"]
    assert d.status == FS.FAIL and "root" in d.statement and T.FAKE_HASH not in d.statement


def test_last_password_change_in_the_future_uses_the_scan_date():
    r = by_rec(run(T.bad()))
    assert r["5.5.1.6"].status == FS.FAIL and "alice" in r["5.5.1.6"].statement


def test_tmout_needs_readonly_and_export():
    e = T.good()
    e["/etc/profile.d/cis-tmout.sh"] = T.F("TMOUT=600\nexport TMOUT\n")
    d = by_rec(run(e))["5.5.3.2"]
    assert d.status == FS.FAIL and "readonly" in d.statement


# ═════════════════════════════════════════════════════════════════════════════════
# audit
# ═════════════════════════════════════════════════════════════════════════════════
def test_an_audit_rule_for_one_arch_only_does_not_count():
    e = T.good()
    rules = T.GOOD_RULES.replace(
        "-a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=unset -k mounts\n", "")
    e["/etc/audit/rules.d/50-cis.rules"] = T.F(rules, 0o640)
    d = by_rec(run(e))["6.2.3.10"]
    assert d.status == FS.FAIL and "b32" in d.statement


def test_audit_rules_fall_back_to_audit_rules_when_rules_d_is_empty():
    e = T.good()
    for k in [k for k in e if k.startswith("/etc/audit/rules.d/")]:
        e.pop(k)
    e["/etc/audit/audit.rules"] = T.F("-c\n" + T.GOOD_RULES + "-e 2\n", 0o640)
    r = by_rec(run(e))
    assert all(r[x].status == FS.PASS for x in FS._span("6.2.3", 1, 21))


def test_a_privileged_program_without_a_rule_fails():
    e = T.good()
    e["/usr/bin/newgrp"] = T.F(b"\x7fELF", 0o4755)
    d = by_rec(run(e))["6.2.3.6"]
    assert d.status == FS.FAIL and "/usr/bin/newgrp" in d.statement


def test_the_last_e_line_decides_immutability():
    e = T.good()
    e["/etc/audit/rules.d/99-zz.rules"] = T.F("-e 1\n", 0o640)
    assert by_rec(run(e))["6.2.3.21"].status == FS.FAIL


# ═════════════════════════════════════════════════════════════════════════════════
# the real reader, on the golden images
# ═════════════════════════════════════════════════════════════════════════════════
@pytest.fixture(scope="module")
def golden():
    from test_sidescan_fs_golden import sparse_image               # noqa: E402
    from engine.aws_sidescan_fs import DissectExtractor
    return sparse_image, DissectExtractor


def test_golden_xfs_image_through_the_real_reader(golden):
    """amzn-gpt: XFS root on GPT with /boot beside it, written by mkfs.xfs. Its tree is
    Amazon Linux 2023, so the gate refuses it — and the engine underneath still reads it
    correctly when driven directly."""
    sparse_image, Dissect = golden
    with Dissect(sparse_image("amzn-gpt")) as ext:
        gated = FS.assess(ext, now_epoch=NOW)
        a = FS.evaluate(ext, now_epoch=NOW)
    assert not gated.applicable and "2023" in gated.statement
    r = by_rec(a)
    assert r["7.1.5"].status == FS.FAIL and "0640" in r["7.1.5"].statement   # /etc/shadow
    assert r["7.1.1"].status == FS.PASS                                       # /etc/passwd
    assert r["1.1.2.1.1"].status == FS.PASS and "tmpfs" in r["1.1.2.1.1"].statement
    assert r["1.1.2.1.2"].status == FS.FAIL
    assert r["1.1.2.3.1"].status == FS.FAIL and r["1.1.2.3.2"].status == FS.NA
    # mkfs.xfs's protofile cannot set the sticky bit, so /tmp really is 0777 on this disk
    assert r["7.1.11"].status == FS.FAIL and "/tmp" in r["7.1.11"].statement
    assert r["5.5.2.1"].status == FS.PASS and r["7.2.4"].status == FS.PASS
    assert r["5.5.2.4"].status == FS.PASS and "locked" in r["5.5.2.4"].statement
    # the image has no /etc/shells: which shells are login shells is not established
    assert r["5.5.2.7"].status == FS.WARN and r["7.2.8"].status == FS.WARN


def test_golden_lvm_image_with_a_mount_the_snapshot_does_not_hold(golden):
    """rhel-lvm: /home is a logical volume on the same disk (read); /data is a second
    volume the snapshot does not hold. Whole-tree rows are NOT ESTABLISHED, not clean."""
    sparse_image, Dissect = golden
    with Dissect(sparse_image("rhel-lvm")) as ext:
        rd = FS.Reader(ext)
        a = FS.evaluate(ext, now_epoch=NOW)
    assert rd.missing_mounts == ["/data"]
    r = by_rec(a)
    assert r["1.1.2.3.1"].status == FS.PASS and "/etc/fstab:3" in r["1.1.2.3.1"].statement
    assert r["1.1.2.3.2"].status == FS.FAIL
    assert r["7.1.11"].status == FS.WARN and r["7.1.12"].status in (FS.WARN, FS.FAIL)
    assert any("/data" in n for n in a.notes)


def test_walk_nodes_reports_every_entry_with_its_inode(golden):
    sparse_image, Dissect = golden
    with Dissect(sparse_image("amzn-gpt")) as ext:
        nodes = dict(ext.walk_nodes("/"))
        assert ext.last_walk_truncated is False
        assert nodes["/"].is_dir
        assert nodes["/tmp"].is_dir and (nodes["/tmp"].mode & 0o7777) == 0o777
        assert nodes["/srv/evil-abs"].is_link          # reported, never followed
        assert nodes["/etc/shadow"].mode & 0o777 == 0o640
        assert nodes["/home/alice"].uid == 1000
        assert "/boot/grub2/grub.cfg" in nodes         # crosses into the /boot filesystem
        before = ext.gap_count
        assert ext.read_file("/no/such/file") is None and ext.gap_count == before
        list(ext.walk_nodes("/", max_entries=5))
        assert ext.last_walk_truncated is True and not ext.complete


# ═════════════════════════════════════════════════════════════════════════════════
# the declarations
# ═════════════════════════════════════════════════════════════════════════════════
def test_nine_checks_each_citing_a_decided_recommendation():
    from engine.aws_live_scanner import CHECK_SEVERITY, COMPLIANCE_MAP, REMEDIATION_MAP
    from engine.aws_finding_detail import FINDING_DETAIL
    ids = [c.id for c in FS.CHECKS]
    assert ids == [f"AL2-FS-0{i}" for i in range(1, 10)]
    for c in FS.CHECKS:
        assert c.id in CHECK_SEVERITY and c.id in REMEDIATION_MAP and c.id in FINDING_DETAIL
        rec = COMPLIANCE_MAP[c.id]["CIS-AL2"]
        assert FS.DECIDES[rec][0] == c.id, c.id
        assert "aws ssm send-command" in REMEDIATION_MAP[c.id]


def test_the_new_checks_add_no_control_to_the_native_scorecards():
    """The golden AWS reports carry each native framework's control universe, derived
    from COMPLIANCE_MAP. A new check citing a control nobody else cites would move every
    golden; these reuse controls the catalogue already holds."""
    from engine.aws_live_scanner import COMPLIANCE_MAP
    ours = {c.id for c in FS.CHECKS}
    for fw in ("PCI-DSS", "HIPAA", "SOC2", "NIST"):
        others = {v.get(fw) for k, v in COMPLIANCE_MAP.items() if k not in ours}
        for c in FS.CHECKS:
            assert c.compliance[fw] in others, (c.id, fw, c.compliance[fw])


# ═════════════════════════════════════════════════════════════════════════════════
# the scanner
# ═════════════════════════════════════════════════════════════════════════════════
class _Ctx:
    def __init__(self, ext):
        self._ext = ext

    def __enter__(self):
        return self._ext

    def __exit__(self, *a):
        return False


def _scan(entries_or_ext):
    from engine.aws_graph import SecurityGraph
    from engine.aws_live_scanner import AWSLiveScanner
    sc = AWSLiveScanner(region="us-east-1", sections=["SIDESCAN"])
    sc.account = "123456789012"
    sc.side_scan = True
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    g.add_node("eni-1", "NetworkInterface")
    g.add_node(sc._instance_arn("i-al2"), "EC2Instance", instance_id="i-al2")
    g.add_edge("internet", "eni-1", "EXPOSED_TO")
    g.add_edge("eni-1", sc._instance_arn("i-al2"), "ATTACHED_TO")
    sc.graph = g
    ext = entries_or_ext if not isinstance(entries_or_ext, dict) else T.MetaTree(entries_or_ext)
    sc._sidescan_extractor_opener = lambda vol_ids, iid: _Ctx(ext)
    sc._load_vuln_db = lambda: None
    sc._check_side_scan()
    return sc


def test_the_side_scan_emits_one_row_per_failing_recommendation():
    sc = _scan(T.bad())
    fails = [r for r in sc.results if r.check_id.startswith("AL2-FS-") and r.status == "FAIL"]
    assert {r.check_id for r in fails} == {c.id for c in FS.CHECKS}
    for r in fails:
        rec = r.resource.split("/", 1)[1]
        assert rec in FS.DECIDES and f"(CIS-AL2 {rec})" in r.message and "fix:" in r.message
        assert r.severity and r.remediation_cmd
    info = [r for r in sc.results if r.check_id == "AL2-FS-00"]
    assert info and "ON DISK" in info[0].message
    pi = sc._side_scan_report["per_instance"][0]["cis_al2"]
    assert pi["assessed"] and pi["fail"] > 100


def test_a_compliant_host_emits_passes_and_no_failure():
    sc = _scan(T.good())
    assert not [r for r in sc.results if r.check_id.startswith("AL2-FS-0")
                and r.status in ("FAIL", "WARN")]
    passes = {r.check_id for r in sc.results if r.status == "PASS"}
    assert {c.id for c in FS.CHECKS} <= passes


def test_a_host_that_is_not_amazon_linux_2_is_stated_not_assessed():
    e = T.good()
    e["/etc/os-release"] = T.F('ID=ubuntu\nVERSION_ID="22.04"\nPRETTY_NAME="Ubuntu 22.04"\n')
    sc = _scan(e)
    rows = [r for r in sc.results if r.check_id.startswith("AL2-FS")]
    assert [r.check_id for r in rows] == ["AL2-FS-00"]
    assert rows[0].status == "INFO" and "NOT assessed" in rows[0].message


class _StoppedCtx(_Ctx):
    """The live opener's shape after a read stopped part-way (P2.1b): the image was
    poisoned by a fetch budget or a block that would not verify, and a reader above it may
    have swallowed the error, so a file the read never reached can look absent."""
    read_failure = RuntimeError("the per-volume fetch budget was reached")


def test_no_recommendation_is_decided_from_a_read_that_stopped_part_way():
    """P2.1b x P2.2: an absent file is judged against the tool's default, so a partial
    read could produce findings about files that exist. The whole host is NOT EVALUATED."""
    from engine.aws_graph import SecurityGraph
    from engine.aws_live_scanner import AWSLiveScanner
    sc = AWSLiveScanner(region="us-east-1", sections=["SIDESCAN"])
    sc.account = "123456789012"
    sc.side_scan = True
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    g.add_node("eni-1", "NetworkInterface")
    g.add_node(sc._instance_arn("i-al2"), "EC2Instance", instance_id="i-al2")
    g.add_edge("internet", "eni-1", "EXPOSED_TO")
    g.add_edge("eni-1", sc._instance_arn("i-al2"), "ATTACHED_TO")
    sc.graph = g
    ext = T.MetaTree(T.bad())
    sc._sidescan_extractor_opener = lambda vol_ids, iid: _StoppedCtx(ext)
    sc._load_vuln_db = lambda: None
    sc._check_side_scan()
    rows = [r for r in sc.results if r.check_id.startswith("AL2-FS")]
    assert [r.check_id for r in rows] == ["AL2-FS-00"]
    assert rows[0].status == "INFO" and "stopped part-way" in rows[0].message
    pi = sc._side_scan_report["per_instance"][0]
    assert pi["cis_al2"] == {"assessed": False} and pi["complete"] is False


def test_a_failing_host_benchmark_never_takes_the_side_scan_down(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("parser exploded")
    monkeypatch.setattr(FS, "assess", boom)
    sc = _scan(T.bad())
    rows = [r for r in sc.results if r.check_id.startswith("AL2-FS")]
    assert [r.check_id for r in rows] == ["AL2-FS-00"] and "NOT EVALUATED" in rows[0].message
    assert sc._side_scan_report["targets_scanned"] == 1


def test_no_side_scan_no_host_benchmark():
    from engine.aws_live_scanner import AWSLiveScanner
    sc = AWSLiveScanner(region="us-east-1", sections=["SIDESCAN"])
    sc.account = "123456789012"
    sc._check_side_scan()
    assert not [r for r in sc.results if r.check_id.startswith("AL2-FS")]


# ═════════════════════════════════════════════════════════════════════════════════
# regressions from the self-review (each was a false PASS, a false FAIL or a misread)
# ═════════════════════════════════════════════════════════════════════════════════
_LOG_MISSING = ("/etc/fstab mounts /var/log from UUID=6, which is not on this volume or could "
                "not be read — nothing under /var/log was scanned, so the side-scan of this "
                "host is PARTIAL")


def test_review_an_fstab_line_with_noauto_is_not_mounted_at_boot():
    e = T.good()
    e["/etc/fstab"] = T.F(T.FSTAB_GOOD.replace("/var/log/audit xfs nodev,nosuid,noexec",
                                               "/var/log/audit xfs noauto,nodev,nosuid,noexec"))
    d = by_rec(run(e))["1.1.2.7.1"]
    assert d.status == FS.FAIL and "noauto" in d.statement


def test_review_a_mount_unit_in_etc_overrides_the_fstab_options():
    """systemd loads /etc/systemd/system/<unit> in place of the unit fstab-generator
    writes, so its Options= are the ones mounted."""
    e = T.good()
    e["/etc/systemd/system/var-tmp.mount"] = T.F("[Mount]\nWhat=/dev/x\nWhere=/var/tmp\n"
                                                 "Options=defaults\n")
    r = by_rec(run(e))
    assert r["1.1.2.5.1"].status == FS.PASS
    assert r["1.1.2.5.4"].status == FS.FAIL and "var-tmp.mount" in r["1.1.2.5.4"].statement


def test_review_journal_storage_under_a_missing_var_log_is_not_established():
    e = T.good()
    e["/etc/systemd/journald.conf"] = T.F("[Journal]\nCompress=yes\nForwardToSyslog=yes\n")
    d = by_rec(run(e, notes=[_LOG_MISSING]))["6.1.1.4"]
    assert d.status == FS.WARN, d


def test_review_not_installed_is_never_concluded_from_a_missing_mount():
    usr = ("/etc/fstab mounts /usr from UUID=9, which is not on this volume or could not be "
           "read — nothing under /usr was scanned, so the side-scan of this host is PARTIAL")
    e = T.good()
    e.pop("/etc/ssh/sshd_config")
    e.pop("/etc/ssh/sshd_config.d/50-x11.conf")
    e.pop("/etc/crontab")
    e.pop("/etc/at.allow")
    r = by_rec(run(e, notes=[usr]))
    assert r["5.2.20"].status == FS.WARN          # sshd may be installed under /usr
    assert r["5.1.1.3"].status == FS.WARN         # crond may be installed under /usr
    assert r["5.1.2.1"].status == FS.WARN         # at may be installed under /usr


def test_review_rsyslog_includeconfig_of_a_directory_reads_every_file():
    e = T.good()
    e["/etc/rsyslog.conf"] = T.F("$FileCreateMode 0640\n$IncludeConfig /etc/rsyslog.d/\n")
    e["/etc/rsyslog.d/60-forward.conf"] = T.F("*.* @@loghost:514\n")
    assert by_rec(run(e))["6.1.2.5"].status == FS.PASS


def test_review_container_runtime_trees_are_excluded_from_the_walk_as_cis_excludes_them():
    e = T.good()
    e["/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs/tmp/x"] = \
        T.F("x", 0o666)
    e["/var/lib/kubelet/pods/abc/volumes/x"] = T.F("x", 0o666, 4242, 4242)
    r = by_rec(run(e))
    assert r["7.1.11"].status == FS.PASS and r["7.1.12"].status == FS.PASS


def test_review_a_setuid_file_on_a_nosuid_mount_needs_no_rule():
    """It cannot run with privilege: the benchmark's own audit skips nosuid/noexec
    filesystems when it lists privileged programs."""
    e = T.good()
    e["/home/ec2-user/suid-copy"] = T.F(b"\x7fELF", 0o4755, 1000, 1000)
    assert by_rec(run(e))["6.2.3.6"].status == FS.PASS


def test_review_an_unreadable_directory_is_not_an_empty_one():
    """A directory whose listing fails is not a directory with nothing in it: no
    sysctl.d file read is not 'nothing configured'."""
    r = by_rec(run(T.good(), unreadable={"/etc/sysctl.d"}))
    assert all(r[x].status == FS.WARN for x in FS._SYSCTL_RULES), \
        {x: r[x].status for x in FS._SYSCTL_RULES}
    r = by_rec(run(T.good(), unreadable={"/etc/ssh"}))
    assert r["5.2.2"].status == FS.WARN and r["5.2.3"].status == FS.WARN


def test_review_match_all_applies_to_every_connection():
    """'Match all' closes a conditional block and matches every connection, so a value
    under it is what every connection gets: sshd -T -C (the benchmark's audit) shows it."""
    base = T.GOOD_SSHD.replace("PermitRootLogin no\n", "")
    r = sshd(base + "Match User sftp\n    ForceCommand internal-sftp\nMatch all\n"
             "PermitRootLogin no\n")
    assert r["5.2.20"].status == FS.PASS and "Match all" in r["5.2.20"].statement
    r = sshd(T.GOOD_SSHD + "Match all\n    PermitRootLogin yes\n")
    assert r["5.2.20"].status == FS.FAIL
    # a specific block BEFORE the 'Match all' still wins for the connections it matches
    r = sshd(base + "Match User admin\n    PermitRootLogin yes\nMatch all\n"
             "    PermitRootLogin no\n")
    assert r["5.2.20"].status == FS.FAIL and "Match User admin" in r["5.2.20"].statement


# ═════════════════════════════════════════════════════════════════════════════════
# the generated document, and the licence condition
# ═════════════════════════════════════════════════════════════════════════════════
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_the_benchmark_document_is_current():
    """GENERATED: hand-editing it, or changing the mapping without regenerating it, turns
    a measurement into an assertion. Regenerate: python scripts/cis_al2_benchmark.py"""
    import io
    sys.path.insert(0, os.path.join(_ROOT, "scripts"))
    import cis_al2_benchmark                                   # noqa: E402
    with io.open(os.path.join(_ROOT, "docs", "CIS_AL2_BENCHMARK.md"), encoding="utf-8") as fh:
        assert fh.read() == cis_al2_benchmark.build()


def test_no_benchmark_prose_in_the_new_files():
    """The mapping reproduces no titles; the checks that read it must not either. CIS's
    imperative title voice is the tell."""
    import io
    for rel in ("engine/aws_cis_al2_fs.py", "docs/CIS_AL2_BENCHMARK.md",
                "tests/_al2_host_tree.py"):
        src = io.open(os.path.join(_ROOT, rel), encoding="utf-8").read()
        for lifted in ('"Ensure ', "'Ensure ", "Ensure the ", '"Configure ', "Rationale:",
                       "Audit:", "Remediation:", "Profile Applicability:"):
            assert lifted not in src, f"{rel}: {lifted!r}"


def test_review_sshd_quoted_arguments_and_several_include_paths():
    main = ('Include "/etc/ssh/a.conf" /etc/ssh/b.conf\n'
            + T.GOOD_SSHD.replace("Banner /etc/issue.net", 'Banner "/etc/ssh/the banner"'))
    r = sshd(main, {"/etc/ssh/a.conf": T.F("MaxSessions 4\n", 0o600),
                    "/etc/ssh/b.conf": T.F("MaxSessions 50\nMaxAuthTries 9\n", 0o600),
                    "/etc/ssh/the banner": T.F(T.BANNER)})
    assert r["5.2.17"].status == FS.PASS and "a.conf" in r["5.2.17"].statement
    assert r["5.2.16"].status == FS.FAIL and "b.conf" in r["5.2.16"].statement
    assert r["5.2.5"].status == FS.PASS and "the banner" in r["5.2.5"].statement


def test_review_every_finding_is_one_line():
    """A finding message and its fix land in one result row, a SARIF message and a ticket
    title; a literal newline inside one splits the row. Shell newlines are written as \n
    for printf to expand."""
    for entries in (T.good(), T.bad(), T.bad_bare(), {}):
        for d in run(entries).decisions:
            assert "\n" not in d.statement and "\n" not in d.fix, (d.rec, d.fix)
