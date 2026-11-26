"""scripts/validate_live.py for Azure and Oracle Cloud, offline.

Live runs need the owner's sandboxes (deploy/sandboxes/). What is held here, with no
credential and no network:

* a saved snapshot replays through the checks and prints the report: what each read
  returned, what was refused (with the grant), what was empty, the verdicts;
* a refused read is reported as NOT EVALUATED with the grant that closes it, never clean;
* a live run without its explicit credential arguments, or with a malformed key, is refused
  with exit code 2 before anything is sent.
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))

import _fake_oracle as FO                                                 # noqa: E402
import test_azure_dns as AZ                                               # noqa: E402
import validate_live as V                                                 # noqa: E402
from _egress_replay import egress_replay                                  # noqa: E402
from engine import oracle_inventory as OI                                 # noqa: E402


def _oracle_snapshot(tmp_path, **fake):
    snap = OI.collect(FO.FakeIdentity(**fake), FO.SCOPE, clock=lambda: FO.COLLECTED_AT)
    path = tmp_path / "oci.json"
    path.write_text(json.dumps(snap.to_dict()), encoding="utf-8")
    return str(path)


def test_an_oracle_snapshot_replays_offline(tmp_path, capsys):
    path = _oracle_snapshot(tmp_path)
    with egress_replay() as seen:
        assert V.main(["--provider", "oracle", "--oci-replay", path]) == 0
    out = capsys.readouterr().out
    assert seen == [] and "VALIDATION PASSED" in out and "verdicts:" in out
    assert f"{len(OI.READS)} of {len(OI.READS)} reads collected" in out


def test_a_refused_oracle_read_names_its_grant(tmp_path, capsys):
    path = _oracle_snapshot(tmp_path, deny=["users"])
    assert V.main(["--provider", "oracle", "--oci-replay", path]) == 0
    out = capsys.readouterr().out
    assert "NOT EVALUATED" in out and "(grant inspect users)" in out


def test_a_live_oracle_run_needs_its_explicit_credential(tmp_path, capsys):
    with egress_replay() as seen:
        assert V.main(["--provider", "oracle"]) == 2
        key = tmp_path / "k.pem"
        key.write_text("-----BEGIN ENCRYPTED PRIVATE KEY-----\nx\n", encoding="utf-8")
        assert V.main(["--provider", "oracle", "--oci-tenancy", FO.TENANCY,
                       "--oci-user", "ocid1.user.oc1..aaaa", "--oci-fingerprint",
                       ":".join(["ab"] * 16), "--oci-region", "us-ashburn-1",
                       "--oci-key-file", str(key)]) == 2
    out = capsys.readouterr().out
    assert seen == [] and "--oci-key-file" in out and "passphrase" in out


def test_an_azure_snapshot_replays_offline(tmp_path, capsys):
    path = tmp_path / "az.json"
    path.write_text(json.dumps(AZ._snap().to_dict()), encoding="utf-8")
    with egress_replay() as seen:
        assert V.main(["--provider", "azure", "--azure-replay", str(path)]) == 0
        assert V.main(["--provider", "azure"]) == 2
    out = capsys.readouterr().out
    assert seen == [] and "VALIDATION PASSED" in out and "Entra checks do not run" in out
