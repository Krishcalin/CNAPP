"""Amazon Linux 2 host trees for the snapshot-filesystem CIS checks (P2.2).

``MetaTree`` is a DictExtractor that also carries inode metadata — mode, owner, group,
symlinks — through the same calls the real reader (``aws_sidescan_vfs.FsExtractor``)
answers: ``read_file``, ``listdir``, ``node_info``, ``readlink``, ``gap_count``, ``notes``.
It deliberately does NOT implement ``walk_nodes``, so the engine's fallback walk is tested
here and the real reader's walk is tested on the golden images.

``GOOD`` is a host configured to pass every recommendation ``aws_cis_al2_fs`` decides.
``BAD`` breaks every one it can with the mounts present (so the mount OPTIONS fail), and
``BAD_BARE`` is the same host with no separate mounts (so the mounts themselves fail).
Between them every decided recommendation fails somewhere; the test asserts it.

No real secret material anywhere: the password fields are the shape of a hash and nothing
more, and the host keys are placeholder text.
"""
from __future__ import annotations

import stat as _st
from typing import Dict, Iterator, List, Optional, Tuple

from engine.aws_sidescan import FileStat
from engine.aws_sidescan_vfs import Node

#: a fake SHA-512 crypt string: the SHAPE of a hash, so a test can prove none leaks
FAKE_HASH = "$6$fixtureSALT$" + "Q" * 40 + "notarealhash"


def F(data, mode=0o644, uid=0, gid=0):
    return ("f", data if isinstance(data, bytes) else data.encode(), mode, uid, gid)


def D(mode=0o755, uid=0, gid=0):
    return ("d", mode, uid, gid)


def L(target):
    return ("l", target)


class MetaTree:
    """In-memory extractor with inode metadata. ``unreadable`` paths fail to read the way
    a corrupt inode does on the real reader: None, and ``gap_count`` goes up."""

    def __init__(self, entries: Dict[str, tuple], unreadable=(), notes=()):
        self._e: Dict[str, tuple] = {"/": D()}
        for path, spec in entries.items():
            parts = [p for p in path.split("/") if p]
            for i in range(1, len(parts)):
                parent = "/" + "/".join(parts[:i])
                self._e.setdefault(parent, D())
            self._e["/" + "/".join(parts)] = spec
        self._ino = {p: i + 2 for i, p in enumerate(sorted(self._e))}
        self.unreadable = set(unreadable)
        self.gap_count = 0
        self.notes: List[str] = list(notes)

    # ── resolution ────────────────────────────────────────────────────────────
    def _resolve(self, path: str, follow: bool) -> Optional[str]:
        comps = [c for c in path.split("/") if c and c != "."]
        cur: List[str] = []
        hops = 0
        while comps:
            c = comps.pop(0)
            if c == "..":
                if cur:
                    cur.pop()
                continue
            cand = "/" + "/".join(cur + [c])
            spec = self._e.get(cand)
            if spec is None:
                return None
            if spec[0] == "l" and (comps or follow):
                hops += 1
                if hops > 40:
                    return None
                tgt = spec[1]
                if tgt.startswith("/"):
                    cur = []
                comps = [x for x in tgt.split("/") if x] + comps
                continue
            cur.append(c)
        return "/" + "/".join(cur)

    def _spec(self, path: str, follow: bool):
        p = self._resolve(path, follow)
        return (p, self._e[p]) if p is not None else (None, None)

    # ── the FilesystemExtractor surface ───────────────────────────────────────
    def read_file(self, path: str) -> Optional[bytes]:
        p, spec = self._spec(path, True)
        if p in self.unreadable or path in self.unreadable:
            self.gap_count += 1
            return None
        if spec is None or spec[0] != "f":
            return None
        return spec[1]

    def exists(self, path: str) -> bool:
        return self._spec(path, True)[1] is not None

    def walk(self, root: str, max_files: int) -> Iterator[str]:
        n = 0
        for p in sorted(self._e):
            if self._e[p][0] == "f" and (p == root or p.startswith(root.rstrip("/") + "/")):
                yield p
                n += 1
                if n >= max_files:
                    return

    def stat(self, path: str) -> Optional[FileStat]:
        n = self.node_info(path, False)
        if n is None:
            return None
        return FileStat(size=n.size, mode=n.mode, mtime=0, is_symlink=n.is_link)

    def listdir(self, path: str) -> Optional[List[str]]:
        p, spec = self._spec(path, True)
        if p in self.unreadable:
            self.gap_count += 1
            return None
        if spec is None or spec[0] != "d":
            return None
        prefix = "/" if p == "/" else p + "/"
        return sorted({q[len(prefix):].split("/", 1)[0] for q in self._e
                       if q.startswith(prefix) and q != p})

    def node_info(self, path: str, follow: bool = False) -> Optional[Node]:
        p, spec = self._spec(path, follow)
        if p in self.unreadable:
            self.gap_count += 1
            return None
        if spec is None:
            return None
        if spec[0] == "f":
            return Node(self._ino[p], _st.S_IFREG | spec[2], len(spec[1]), 0, spec[3], spec[4])
        if spec[0] == "d":
            return Node(self._ino[p], _st.S_IFDIR | spec[1], 4096, 0, spec[2], spec[3])
        return Node(self._ino[p], _st.S_IFLNK | 0o777, len(spec[1]), 0, 0, 0)

    def readlink(self, path: str) -> Optional[str]:
        p, spec = self._spec(path, False)
        return spec[1] if spec is not None and spec[0] == "l" else None

    def files(self) -> Dict[str, bytes]:
        """The regular files only — the same tree as a plain DictExtractor sees it."""
        out = {}
        for p in self._e:
            rp, spec = self._spec(p, True)
            if spec is not None and spec[0] == "f":
                out[p] = spec[1]
        return out


# ══════════════════════════════════════════════════════════════════════════════
# the compliant host
# ══════════════════════════════════════════════════════════════════════════════
OS_RELEASE = (b'NAME="Amazon Linux"\nVERSION="2"\nID="amzn"\nID_LIKE="centos rhel fedora"\n'
              b'VERSION_ID="2"\nPRETTY_NAME="Amazon Linux 2"\n')
KVER = "4.14.355-275.570.amzn2.x86_64"
MODULES_DEP = "".join(f"kernel/{p}.ko.xz:\n" for p in (
    "fs/cramfs/cramfs", "fs/hfs/hfs", "fs/hfsplus/hfsplus", "fs/overlayfs/overlay",
    "fs/squashfs/squashfs", "fs/udf/udf", "net/can/can", "net/sctp/sctp", "net/tipc/tipc",
    "fs/xfs/xfs"))
MODULES = ("cramfs", "hfs", "hfsplus", "overlay", "squashfs", "udf", "can", "sctp", "tipc")

GOOD_SYSCTL = """\
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.yama.ptrace_scope = 1
kernel.randomize_va_space = 2
net.ipv4.ip_forward = 0
net.ipv4.conf.all.forwarding = 0
net.ipv4.conf.default.forwarding = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.tcp_syncookies = 1
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.default.forwarding = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
"""

GOOD_SSHD = """\
# hardened
Include /etc/ssh/sshd_config.d/*.conf
AllowGroups sshusers
Banner /etc/issue.net
Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr
ClientAliveInterval 15
ClientAliveCountMax 3
DisableForwarding yes
GSSAPIAuthentication no
HostbasedAuthentication no
IgnoreRhosts yes
KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256
LoginGraceTime 60
LogLevel VERBOSE
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256
MaxAuthTries 4
MaxSessions 10
MaxStartups 10:30:60
PermitEmptyPasswords no
PermitRootLogin no
PermitUserEnvironment no
UsePAM yes
HostKey /etc/ssh/ssh_host_ed25519_key
"""

PAM_GOOD = """\
auth        required      pam_env.so
auth        required      pam_faillock.so preauth silent deny=5 unlock_time=900 even_deny_root
auth        sufficient    pam_unix.so try_first_pass
auth        [default=die] pam_faillock.so authfail deny=5 unlock_time=900 even_deny_root
auth        required      pam_deny.so
account     required      pam_faillock.so
account     required      pam_unix.so
password    requisite     pam_pwquality.so try_first_pass local_users_only retry=3
password    required      pam_pwhistory.so remember=24 enforce_for_root try_first_pass use_authtok
password    sufficient    pam_unix.so sha512 shadow try_first_pass use_authtok
password    required      pam_deny.so
session     required      pam_unix.so
"""

PASSWD_GOOD = """\
root:x:0:0:root:/root:/bin/bash
bin:x:1:1:bin:/bin:/sbin/nologin
daemon:x:2:2:daemon:/sbin:/sbin/nologin
sync:x:5:0:sync:/sbin:/bin/sync
shutdown:x:6:0:shutdown:/sbin:/sbin/shutdown
halt:x:7:0:halt:/sbin:/sbin/halt
sshd:x:74:74:Privilege-separated SSH:/var/empty/sshd:/sbin/nologin
ec2-user:x:1000:1000:EC2 Default User:/home/ec2-user:/bin/bash
"""
SHADOW_GOOD = (f"root:{FAKE_HASH}:19000:1:365:7:30::\nbin:*:19000:0:99999:7:::\n"
               f"daemon:*:19000:0:99999:7:::\nsync:*:19000:0:99999:7:::\n"
               f"shutdown:*:19000:0:99999:7:::\nhalt:*:19000:0:99999:7:::\n"
               f"sshd:!!:19000::::::\nec2-user:{FAKE_HASH}:19000:1:365:7:30::\n")
GROUP_GOOD = ("root:x:0:\nbin:x:1:\ndaemon:x:2:\nadm:x:4:\nsshd:x:74:\nssh_keys:x:994:\n"
              "ec2-user:x:1000:\nsugroup:x:1001:\nsshusers:x:1002:ec2-user\n")
SHELLS = "/bin/sh\n/bin/bash\n/usr/bin/sh\n/usr/bin/bash\n"

SUID = ("/usr/bin/sudo", "/usr/bin/passwd", "/usr/bin/at")
GOOD_RULES = "\n".join([
    "-w /etc/sudoers -p wa -k scope",
    "-w /etc/sudoers.d/ -p wa -k scope",
    "-a always,exit -F arch=b64 -C euid!=uid -F auid!=unset -S execve -k user_emulation",
    "-a always,exit -F arch=b32 -C euid!=uid -F auid!=unset -S execve -k user_emulation",
    "-w /var/log/sudo.log -p wa -k sudo_log_file",
    "-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change",
    "-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -k time-change",
    "-w /etc/localtime -p wa -k time-change",
    "-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale",
    "-a always,exit -F arch=b32 -S sethostname,setdomainname -k system-locale",
    "-w /etc/issue -p wa -k system-locale",
    "-w /etc/issue.net -p wa -k system-locale",
    "-w /etc/hosts -p wa -k system-locale",
    "-w /etc/sysconfig/network -p wa -k system-locale",
    "-w /etc/sysconfig/network-scripts/ -p wa -k system-locale",
] + [f"-a always,exit -F path={p} -F perm=x -F auid>=1000 -F auid!=unset -k privileged"
     for p in SUID] + [
    f"-a always,exit -F arch={a} -S creat,open,openat,truncate,ftruncate -F exit={e} "
    f"-F auid>=1000 -F auid!=unset -k access"
    for a in ("b64", "b32") for e in ("-EACCES", "-EPERM")] + [
    "-w /etc/group -p wa -k identity",
    "-w /etc/passwd -p wa -k identity",
    "-w /etc/gshadow -p wa -k identity",
    "-w /etc/shadow -p wa -k identity",
    "-w /etc/security/opasswd -p wa -k identity",
] + [f"-a always,exit -F arch={a} -S {s} -F auid>=1000 -F auid!=unset -k perm_mod"
     for a in ("b64", "b32") for s in (
        "chmod,fchmod,fchmodat", "chown,fchown,lchown,fchownat",
        "setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr")] + [
    f"-a always,exit -F arch={a} -S mount -F auid>=1000 -F auid!=unset -k mounts"
    for a in ("b64", "b32")] + [
    "-w /var/run/utmp -p wa -k session",
    "-w /var/log/wtmp -p wa -k session",
    "-w /var/log/btmp -p wa -k session",
    "-w /var/log/lastlog -p wa -k logins",
    "-w /var/run/faillock -p wa -k logins",
] + [f"-a always,exit -F arch={a} -S unlink,unlinkat,rename,renameat -F auid>=1000 "
     f"-F auid!=unset -k delete" for a in ("b64", "b32")] + [
    "-w /etc/selinux -p wa -k MAC-policy",
    "-w /usr/share/selinux -p wa -k MAC-policy",
] + [f"-a always,exit -F path={p} -F perm=x -F auid>=1000 -F auid!=unset -k perm_chng"
     for p in ("/usr/bin/chcon", "/usr/bin/setfacl", "/usr/bin/chacl", "/usr/sbin/usermod",
               "/usr/bin/kmod")] + [
    f"-a always,exit -F arch={a} -S init_module,finit_module,delete_module,create_module,"
    f"query_module -F auid>=1000 -F auid!=unset -k kernel_modules" for a in ("b64", "b32")]
) + "\n"

GRUB_GOOD = (f"menuentry 'Amazon Linux 2' {{\n  linux16 /boot/vmlinuz-{KVER} root=UUID=abcd ro "
             f"console=ttyS0 audit=1 audit_backlog_limit=8192\n  initrd16 /boot/initramfs\n}}\n")

AIDE_TOOLS = "".join(f"/sbin/{t} p+i+n+u+g+s+b+acl+xattrs+sha512\n" for t in (
    "auditctl", "auditd", "ausearch", "aureport", "autrace", "augenrules"))

FSTAB_GOOD = """\
UUID=11111111-1111-4111-8111-111111111111 / xfs defaults,noatime 1 1
UUID=22222222-2222-4222-8222-222222222222 /tmp xfs defaults,nodev,nosuid,noexec 0 0
tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0
UUID=33333333-3333-4333-8333-333333333333 /home xfs defaults,nodev,nosuid 0 0
UUID=44444444-4444-4444-8444-444444444444 /var xfs defaults,nodev,nosuid 0 0
UUID=55555555-5555-4555-8555-555555555555 /var/tmp xfs defaults,nodev,nosuid,noexec 0 0
UUID=66666666-6666-4666-8666-666666666666 /var/log xfs defaults,nodev,nosuid,noexec 0 0
UUID=77777777-7777-4777-8777-777777777777 /var/log/audit xfs nodev,nosuid,noexec 0 0
"""

BANNER = "Authorized uses only. All activity may be monitored and reported.\n"


def good() -> Dict[str, tuple]:
    e: Dict[str, tuple] = {
        "/etc/os-release": F(OS_RELEASE),
        # ── ssh ──
        "/etc/ssh/sshd_config": F(GOOD_SSHD, 0o600),
        "/etc/ssh/sshd_config.d/50-x11.conf": F("X11Forwarding no\n", 0o600),
        "/etc/ssh/ssh_host_ed25519_key": F("placeholder host key\n", 0o640, 0, 994),
        "/etc/ssh/ssh_host_ed25519_key.pub": F("ssh-ed25519 AAAAplaceholder\n", 0o644),
        "/usr/sbin/sshd": F(b"\x7fELF", 0o755),
        # ── kernel ──
        "/etc/sysctl.d/60-cis.conf": F(GOOD_SYSCTL),
        "/usr/lib/sysctl.d/50-default.conf": F("net.ipv4.conf.all.rp_filter = 2\n"
                                               "net.ipv4.conf.default.rp_filter = 2\n"),
        "/etc/modprobe.d/cis.conf": F("".join(f"install {m} /bin/false\nblacklist {m}\n"
                                              for m in MODULES)),
        f"/lib/modules/{KVER}/modules.dep": F(MODULES_DEP),
        f"/lib/modules/{KVER}/modules.builtin": F("kernel/fs/ext4/ext4.ko\n"),
        # ── mounts ──
        "/etc/fstab": F(FSTAB_GOOD),
        "/tmp": D(0o1777),
        "/var/tmp": D(0o1777),
        # ── authentication ──
        "/etc/pam.d/system-auth": F(PAM_GOOD),
        "/etc/pam.d/password-auth": F(PAM_GOOD),
        "/etc/pam.d/su": F("auth sufficient pam_rootok.so\n"
                           "auth required pam_wheel.so use_uid group=sugroup\n"
                           "auth substack system-auth\n"),
        "/etc/pam.d/postlogin": F("session optional pam_umask.so umask=0027\n"),
        "/etc/security/pwquality.conf": F("difok = 2\nminlen = 14\nmaxrepeat = 3\n"
                                          "dictcheck = 1\nminclass = 4\n"),
        "/etc/login.defs": F("PASS_MAX_DAYS 365\nPASS_MIN_DAYS 1\nPASS_WARN_AGE 7\n"
                             "UID_MIN 1000\nENCRYPT_METHOD SHA512\nUMASK 027\n"),
        "/etc/default/useradd": F("GROUP=100\nHOME=/home\nINACTIVE=30\nSHELL=/bin/bash\n"),
        "/etc/sudoers": F("Defaults use_pty\nDefaults logfile=\"/var/log/sudo.log\"\n"
                          "Defaults timestamp_timeout=15\nroot ALL=(ALL) ALL\n"
                          "%wheel ALL=(ALL) ALL\n#includedir /etc/sudoers.d\n", 0o440),
        "/etc/sudoers.d/90-cloud-init-users": F("ec2-user ALL=(ALL) ALL\n", 0o440),
        "/etc/sudoers.d/README.disabled": F("ignored: sudo skips a name with a dot\n"
                                            "ec2-user ALL=(ALL) NOPASSWD:ALL\n", 0o440),
        "/etc/profile": F("pathmunge () { :; }\numask 027\n"),
        "/etc/bashrc": F("# shell defaults\numask 027\n"),
        "/etc/profile.d/cis-tmout.sh": F("TMOUT=900\nreadonly TMOUT\nexport TMOUT\n"),
        "/root/.bashrc": F("alias rm='rm -i'\numask 0027\n", 0o600),
        "/root": D(0o550),
        # ── accounts ──
        "/etc/passwd": F(PASSWD_GOOD, 0o644),
        "/etc/passwd-": F(PASSWD_GOOD, 0o644),
        "/etc/shadow": F(SHADOW_GOOD, 0o000),
        "/etc/shadow-": F(SHADOW_GOOD, 0o000),
        "/etc/gshadow": F("root:::\n", 0o000),
        "/etc/gshadow-": F("root:::\n", 0o000),
        "/etc/group": F(GROUP_GOOD, 0o644),
        "/etc/group-": F(GROUP_GOOD, 0o644),
        "/etc/shells": F(SHELLS, 0o644),
        "/etc/security/opasswd": F("", 0o600),
        "/home/ec2-user": D(0o700, 1000, 1000),
        "/home/ec2-user/.bashrc": F("# user\n", 0o644, 1000, 1000),
        "/home/ec2-user/.bash_history": F("ls\n", 0o600, 1000, 1000),
        # ── audit ──
        "/boot/grub2/grub.cfg": F(GRUB_GOOD, 0o600),
        "/etc/audit/auditd.conf": F("log_file = /var/log/audit/audit.log\nlog_group = root\n"
                                    "max_log_file = 8\nmax_log_file_action = keep_logs\n"
                                    "space_left_action = email\n"
                                    "admin_space_left_action = single\n"
                                    "disk_full_action = halt\ndisk_error_action = halt\n",
                                    0o640),
        "/etc/audit/rules.d/01-initialize.rules": F("-D\n-b 8192\n-c\n", 0o640),
        "/etc/audit/rules.d/50-cis.rules": F(GOOD_RULES, 0o640),
        "/etc/audit/rules.d/99-finalize.rules": F("-e 2\n", 0o640),
        "/var/log/audit": D(0o700),
        "/var/log/audit/audit.log": F("type=DAEMON_START\n", 0o600),
        "/etc/aide.conf": F("@@define DBDIR /var/lib/aide\n" + AIDE_TOOLS, 0o600),
        # ── logging ──
        "/etc/systemd/journald.conf": F("[Journal]\nCompress=yes\nStorage=persistent\n"
                                        "ForwardToSyslog=yes\n"),
        "/var/log/journal": D(0o2755),
        "/etc/rsyslog.conf": F("$FileCreateMode 0640\n$IncludeConfig /etc/rsyslog.d/*.conf\n"
                               "*.info;mail.none /var/log/messages\n"),
        "/etc/rsyslog.d/60-forward.conf": F('*.* action(type="omfwd" target="loghost.internal"'
                                            ' port="514" protocol="tcp")\n'),
        # ── cron, at ──
        "/etc/crontab": F("SHELL=/bin/bash\n", 0o600),
        "/etc/cron.hourly": D(0o700), "/etc/cron.daily": D(0o700),
        "/etc/cron.weekly": D(0o700), "/etc/cron.monthly": D(0o700), "/etc/cron.d": D(0o700),
        "/etc/cron.allow": F("root\n", 0o640),
        "/usr/sbin/crond": F(b"\x7fELF", 0o755),
        "/etc/at.allow": F("root\n", 0o640),
        # ── banners ──
        "/etc/motd": F(BANNER), "/etc/issue": F(BANNER), "/etc/issue.net": F(BANNER),
        # ── platform ──
        "/etc/yum.conf": F("[main]\ncachedir=/var/cache/yum\ngpgcheck=1\nrepo_gpgcheck=1\n"),
        "/etc/yum.repos.d/amzn2-core.repo": F("[amzn2-core]\nname=core\ngpgcheck=1\n"),
        "/usr/lib/systemd/system/rescue.service": F(
            "[Unit]\nDescription=Rescue Shell\n[Service]\nExecStart=-/bin/sh -c "
            "\"/usr/sbin/sulogin; /usr/bin/systemctl --fail --no-block default\"\n"),
        "/usr/lib/systemd/system/emergency.service": F(
            "[Service]\nExecStart=-/bin/sh -c \"/usr/sbin/sulogin; /usr/bin/systemctl "
            "--fail --no-block default\"\n"),
        "/etc/selinux/config": F("SELINUX=enforcing\nSELINUXTYPE=targeted\n"),
        "/etc/security/limits.d/60-core.conf": F("* hard core 0\n"),
        "/etc/systemd/coredump.conf": F("[Coredump]\nStorage=none\nProcessSizeMax=0\n"),
        "/etc/chrony.conf": F("server 169.254.169.123 prefer iburst minpoll 4 maxpoll 4\n"),
        "/etc/sysconfig/chronyd": F('OPTIONS="-F 2"\n'),
        "/etc/postfix/main.cf": F("myhostname = host\ninet_interfaces = localhost\n"),
    }
    # audit tools, setuid programs and the programs whose execution is audited
    for t in ("auditctl", "aureport", "ausearch", "autrace", "auditd", "augenrules"):
        e[f"/sbin/{t}"] = F(b"\x7fELF", 0o750 if t == "auditd" else 0o755)
    for p in SUID:
        e[p] = F(b"\x7fELF", 0o4755)
    for p in ("/usr/bin/chcon", "/usr/bin/setfacl", "/usr/bin/chacl", "/usr/sbin/usermod",
              "/usr/bin/kmod"):
        e[p] = F(b"\x7fELF", 0o755)
    return e


# ══════════════════════════════════════════════════════════════════════════════
# the non-compliant hosts
# ══════════════════════════════════════════════════════════════════════════════
BAD_SSHD = """\
PermitRootLogin yes
PermitEmptyPasswords yes
Ciphers aes128-cbc,aes256-ctr
KexAlgorithms diffie-hellman-group1-sha1,curve25519-sha256
MACs hmac-md5,hmac-sha2-256
LoginGraceTime 2m
LogLevel QUIET
MaxAuthTries 10
MaxSessions 20
MaxStartups 100
GSSAPIAuthentication yes
HostbasedAuthentication yes
IgnoreRhosts no
DisableForwarding no
PermitUserEnvironment yes
UsePAM no
Banner none
ClientAliveInterval 0
"""

PAM_BAD = """\
auth        required      pam_env.so
auth        sufficient    pam_unix.so nullok try_first_pass
auth        required      pam_deny.so
account     required      pam_unix.so
password    sufficient    pam_unix.so md5 shadow nullok remember=5 try_first_pass
password    required      pam_deny.so
"""

PASSWD_BAD = """\
root:x:0:0:root:/root:/bin/bash
toor:x:0:0:second root:/root:/bin/bash
games:x:12:0:games:/usr/games:/sbin/nologin
ftp:x:14:50:FTP User:/var/ftp:/bin/bash
bin:x:1:1:bin:/bin:/sbin/nologin
legacy:secretish:1003:1003::/home/legacy:/sbin/nologin
alice:x:1001:1001::/home/alice:/bin/bash
bob:x:1001:5000::/home/bob:/bin/bash
dup:x:1004:1004::/home/dup:/sbin/nologin
dup:x:1005:1004::/home/dup2:/sbin/nologin
"""
SHADOW_BAD = (f"root::19000:0:99999:7:::\ntoor:{FAKE_HASH}:19000:0:99999:3:::\n"
              f"games:*:19000::::::\nftp:*:19000::::::\nbin:{FAKE_HASH}:19000::::::\n"
              f"legacy:{FAKE_HASH}:19000::::::\nalice:{FAKE_HASH}:99999:0:99999:7:::\n"
              f"bob::19000:0:99999:7:::\ndup:!!:19000::::::\n")
GROUP_BAD = ("root:x:0:\nwheel2:x:0:\nbin:x:1:\nftp:x:50:\nalice:x:1001:\nlegacy:x:1003:\n"
             "dup:x:1004:\ndup:x:1006:\nother:x:1004:\nsugroup:x:1007:alice\n")


def bad() -> Dict[str, tuple]:
    e: Dict[str, tuple] = {
        "/etc/os-release": F(OS_RELEASE),
        "/etc/ssh/sshd_config": F(BAD_SSHD, 0o644, 0, 0),
        "/etc/ssh/ssh_host_rsa_key": F("placeholder host key\n", 0o644),
        "/etc/ssh/ssh_host_rsa_key.pub": F("ssh-rsa AAAAplaceholder\n", 0o666),
        "/usr/sbin/sshd": F(b"\x7fELF", 0o755),
        "/etc/sysctl.d/60-bad.conf": F(
            "fs.protected_hardlinks = 0\nfs.protected_symlinks = 0\nfs.suid_dumpable = 2\n"
            "kernel.dmesg_restrict = 0\nkernel.kptr_restrict = 0\n"
            "kernel.yama.ptrace_scope = 0\nkernel.randomize_va_space = 0\n"
            + "".join(f"{k} = {v}\n" for k, v in (
                ("net.ipv4.ip_forward", 1), ("net.ipv4.conf.all.forwarding", 1),
                ("net.ipv4.conf.default.forwarding", 1),
                ("net.ipv4.conf.all.send_redirects", 1),
                ("net.ipv4.conf.default.send_redirects", 1),
                ("net.ipv4.icmp_ignore_bogus_error_responses", 0),
                ("net.ipv4.icmp_echo_ignore_broadcasts", 0),
                ("net.ipv4.conf.all.accept_redirects", 1),
                ("net.ipv4.conf.default.accept_redirects", 1),
                ("net.ipv4.conf.all.secure_redirects", 1),
                ("net.ipv4.conf.default.secure_redirects", 1),
                ("net.ipv4.conf.all.rp_filter", 0), ("net.ipv4.conf.default.rp_filter", 2),
                ("net.ipv4.conf.all.accept_source_route", 1),
                ("net.ipv4.conf.default.accept_source_route", 1),
                ("net.ipv4.conf.all.log_martians", 0),
                ("net.ipv4.conf.default.log_martians", 0), ("net.ipv4.tcp_syncookies", 0),
                ("net.ipv6.conf.all.forwarding", 1), ("net.ipv6.conf.default.forwarding", 1),
                ("net.ipv6.conf.all.accept_redirects", 1),
                ("net.ipv6.conf.default.accept_redirects", 1),
                ("net.ipv6.conf.all.accept_source_route", 1),
                ("net.ipv6.conf.default.accept_source_route", 1),
                ("net.ipv6.conf.all.accept_ra", 1), ("net.ipv6.conf.default.accept_ra", 1)))),
        f"/lib/modules/{KVER}/modules.dep": F(MODULES_DEP),
        "/etc/modprobe.d/half.conf": F("blacklist cramfs\ninstall hfs /sbin/modprobe "
                                       "--ignore-install hfs\n"),
        "/etc/fstab": F("UUID=1 / xfs defaults 0 0\nUUID=2 /tmp xfs defaults 0 0\n"
                        "/dev/sdb1 /dev/shm ext4 defaults 0 0\n"
                        "UUID=3 /home xfs defaults,nodev,dev 0 0\nUUID=4 /var xfs defaults 0 0\n"
                        "UUID=5 /var/tmp xfs defaults 0 0\nUUID=6 /var/log xfs exec 0 0\n"
                        "UUID=7 /var/log/audit xfs defaults 0 0\n"),
        "/etc/pam.d/system-auth": F(PAM_BAD),
        "/etc/pam.d/password-auth": F(PAM_BAD),
        "/etc/pam.d/su": F("auth sufficient pam_rootok.so\nauth substack system-auth\n"),
        "/etc/login.defs": F("PASS_MAX_DAYS 99999\nPASS_MIN_DAYS 0\nPASS_WARN_AGE 3\n"
                             "ENCRYPT_METHOD MD5\nUMASK 022\n"),
        "/etc/default/useradd": F("INACTIVE=-1\n"),
        "/etc/sudoers": F("Defaults !use_pty\nDefaults timestamp_timeout=-1\n"
                          "root ALL=(ALL) ALL\n%wheel ALL=(ALL) NOPASSWD: ALL\n"
                          "Defaults !authenticate\n#includedir /etc/sudoers.d\n", 0o440),
        "/etc/profile": F("TMOUT=0\n"),
        "/etc/bashrc": F("if [ $UID -gt 199 ]; then\n    umask 002\nelse\n    umask 022\nfi\n"),
        "/root/.bashrc": F("umask 022\n", 0o644),
        "/etc/passwd": F(PASSWD_BAD, 0o666, 1000, 0),
        "/etc/passwd-": F(PASSWD_BAD, 0o666),
        "/etc/shadow": F(SHADOW_BAD, 0o640),
        "/etc/shadow-": F(SHADOW_BAD, 0o644),
        "/etc/gshadow": F("root:::\n", 0o640),
        "/etc/gshadow-": F("root:::\n", 0o644),
        "/etc/group": F(GROUP_BAD, 0o664),
        "/etc/group-": F(GROUP_BAD, 0o666, 0, 1000),
        "/etc/shells": F(SHELLS + "/sbin/nologin\n", 0o666),
        "/etc/security/opasswd": F("", 0o644),
        "/home/alice": D(0o777, 1001, 1001),
        "/home/alice/.rhosts": F("+ +\n", 0o644, 1001, 1001),
        "/home/alice/.netrc": F("machine x login y\n", 0o644, 1001, 1001),
        "/home/bob": D(0o755, 1001, 5000),
        "/boot/grub2/grub.cfg": F(f"linux16 /boot/vmlinuz-{KVER} root=UUID=1 ro selinux=0 "
                                  f"audit_backlog_limit=64\n"),
        "/etc/audit/auditd.conf": F("log_file = /var/log/audit/audit.log\nlog_group = wheel2\n"
                                    "max_log_file_action = ROTATE\n"
                                    "space_left_action = SYSLOG\n"
                                    "admin_space_left_action = SUSPEND\n"
                                    "disk_full_action = SUSPEND\ndisk_error_action = SUSPEND\n",
                                    0o644, 1000, 1000),
        "/etc/audit/rules.d/audit.rules": F("-D\n-b 64\n-w /etc/passwd -p r -k weak\n"
                                            "-e 1\n", 0o644),
        "/var/log/audit": D(0o755),
        "/var/log/audit/audit.log": F("x\n", 0o644, 1000, 1000),
        "/etc/aide.conf": F("/etc p+i\n"),
        "/etc/systemd/journald.conf": F("[Journal]\nCompress=no\nStorage=volatile\n"
                                        "ForwardToSyslog=no\n"),
        "/etc/systemd/system/sockets.target.wants/systemd-journal-remote.socket":
            L("/usr/lib/systemd/system/systemd-journal-remote.socket"),
        "/usr/lib/systemd/system/systemd-journal-remote.socket": F("[Socket]\n"),
        "/etc/rsyslog.conf": F("$FileCreateMode 0644\n$ModLoad imtcp\n$InputTCPServerRun 514\n"
                               "*.info /var/log/messages\n"),
        "/etc/crontab": F("SHELL=/bin/bash\n", 0o644),
        "/etc/cron.hourly": D(0o755), "/etc/cron.daily": D(0o755),
        "/etc/cron.weekly": D(0o755), "/etc/cron.monthly": D(0o755), "/etc/cron.d": D(0o777),
        "/etc/cron.deny": F("", 0o644),
        "/usr/bin/at": F(b"\x7fELF", 0o4755),
        "/etc/at.deny": F("", 0o644),
        "/etc/motd": F("Welcome to \\v\n", 0o666),
        "/etc/issue": F("\\S\nKernel \\r on an \\m\n", 0o666),
        "/etc/issue.net": F("Amzn host\n", 0o666),
        "/etc/yum.conf": F("[main]\ngpgcheck=0\n"),
        "/etc/yum.repos.d/third.repo": F("[third]\ngpgcheck=0\nrepo_gpgcheck=0\n"),
        "/usr/lib/systemd/system/rescue.service": F("[Service]\nExecStart=-/bin/sh\n"),
        "/usr/lib/systemd/system/emergency.service": F("[Service]\nExecStart=-/bin/sh\n"),
        "/etc/selinux/config": F("SELINUX=disabled\nSELINUXTYPE=minimum\n"),
        "/etc/security/limits.conf": F("* soft core unlimited\n* hard core unlimited\n"),
        "/etc/chrony.conf": F("driftfile /var/lib/chrony/drift\n"),
        "/etc/sysconfig/chronyd": F('OPTIONS="-u root"\n'),
        "/etc/postfix/main.cf": F("inet_interfaces = all\n"),
        "/usr/local/bin/tool": F(b"#!/bin/sh\n", 0o777),
        "/opt/orphan.dat": F(b"x", 0o640, 4242, 4242),
        "/sbin/auditctl": F(b"\x7fELF", 0o777, 1000, 1000),
    }
    return e


def bad_bare() -> Dict[str, tuple]:
    """BAD with no separate mounts at all: each separate-mount row fails."""
    e = bad()
    e["/etc/fstab"] = F("UUID=1 / xfs defaults 0 0\n")
    return e
