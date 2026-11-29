"""Every ``aws ...`` command a remediation tells the customer to run is a real AWS CLI
command with real arguments.

Remediation text is copied into a terminal. A command or a flag the CLI does not have
fails there, after the customer trusted it (CFN-03 said ``update-distribution
--web-acl-id``, which does not exist; CGP-01 named the service ``codeguru-profiler``, the
IAM prefix, where the CLI says ``codeguruprofiler``). botocore alone cannot check this:
the CLI renames and adds arguments (``--cidr`` on ``ec2 revoke-security-group-ingress``),
so this reads the AWS CLI's own command tables. ``awscli`` is a test-only dependency,
pinned to the release that requires the exact botocore this repository pins
(requirements-dev.txt); the test is skipped, and says why, when either is missing or
they disagree.

Read: ``REMEDIATION_MAP`` and every ``FINDING_DETAIL`` step. A command runs from ``aws
<service> <operation>`` to the next ``;``, ``|``, ``&``, parenthesis, " then " or sentence
end; a single-quoted string is an argument's VALUE (``--parameters 'commands=[...]'``)
and is not read for flags.
"""
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

awscli = pytest.importorskip("awscli", reason="awscli is a test-only dependency "
                                               "(requirements-dev.txt)")

#: Commands the AWS CLI version 2 documents and version 1 (whose tables are read here) does
#: not have.
CLI_V2_ONLY = {("logs", "tail")}

_SEG = re.compile(r"(?=\baws [a-z0-9-]+ [a-z0-9-]+)")
_CMD = re.compile(r"aws ([a-z0-9-]+) ([a-z0-9-]+)(.*)", re.S)
_END = re.compile(r"[;|&()]| then | and then |\. ")
_FLAG = re.compile(r"(?<![\w-])(--[a-z0-9-]+)")


def _tables():
    import botocore
    from awscli.clidriver import create_clidriver
    want = re.search(r"botocore \(?==\s*([0-9.]+)", _awscli_requires() or "")
    if want and want.group(1) != botocore.__version__:
        pytest.skip(f"awscli {awscli.__version__} requires botocore {want.group(1)}, but "
                    f"{botocore.__version__} is installed: the tables would not match")
    drv = create_clidriver()
    return drv, drv._get_command_table(), {"--" + a for a in drv._get_argument_table()}


def _awscli_requires():
    from importlib import metadata
    try:
        return "\n".join(metadata.requires("awscli") or [])
    except metadata.PackageNotFoundError:
        return None


def check_text(text, top, global_args, cache):
    """Every problem in one text: unknown service, unknown command, unknown flag."""
    bad = []
    text = re.sub(r"'[^']*'", "''", text)
    for seg in _SEG.split(text):
        m = _CMD.match(seg)
        if not m:
            continue
        svc, op, rest = m.groups()
        rest = _END.split(rest)[0]
        if (svc, op) in CLI_V2_ONLY:
            continue
        key = (svc, op)
        if key not in cache:
            sc = top.get(svc)
            if sc is None:
                cache[key] = "service"
            else:
                sub = (sc._get_command_table() if hasattr(sc, "_get_command_table")
                       else getattr(sc, "subcommand_table", None) or {})
                if op not in sub:
                    cache[key] = "command"
                else:
                    at = sub[op].arg_table or {}
                    cache[key] = {"--" + n for n in at} | {"--no-" + n for n in at}
        got = cache[key]
        if got == "service":
            bad.append(f"aws {svc}: no such service")
        elif got == "command":
            bad.append(f"aws {svc} {op}: no such command")
        else:
            bad += [f"aws {svc} {op} {f}: no such argument"
                    for f in _FLAG.findall(rest) if f not in got and f not in global_args]
    return bad


def test_every_remediation_command_is_a_real_cli_command():
    from engine import aws_finding_detail as FD
    from engine import aws_live_scanner as A
    _drv, top, glob_args = _tables()
    cache, bad = {}, []
    for cid, text in A.REMEDIATION_MAP.items():
        bad += [f"{cid} remediation: {b}" for b in check_text(text, top, glob_args, cache)]
    for cid, d in FD.FINDING_DETAIL.items():
        for i, st in enumerate(d.get("steps") or ()):
            bad += [f"{cid} step {i + 1}: {b}" for b in check_text(st, top, glob_args, cache)]
    assert bad == [], "commands the AWS CLI does not have:\n" + "\n".join(bad)


def test_the_guard_catches_the_defects_it_was_written_for():
    _drv, top, glob_args = _tables()
    cache = {}
    old_cfn = "Associate WAF: aws cloudfront update-distribution --id <D> --web-acl-id <ACL>"
    assert check_text(old_cfn, top, glob_args, cache) == [
        "aws cloudfront update-distribution --web-acl-id: no such argument"]
    assert check_text("aws codeguru-profiler get-policy --profiling-group-name X",
                      top, glob_args, cache) == ["aws codeguru-profiler: no such service"]
    # a flag inside a quoted value, or after the command ends, is not the command's
    quoted = ("aws ssm send-command --document-name AWS-RunShellScript --parameters "
              "'commands=[\"systemctl enable --now x\"]'")
    assert check_text(quoted, top, glob_args, cache) == []
    assert check_text("(via aws eks describe-cluster --name C): kubectl label ns x --overwrite",
                      top, glob_args, cache) == []
