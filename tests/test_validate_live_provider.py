"""F15 of docs/MULTICLOUD_ROADMAP.md — ``scripts/validate_live.py --provider``.

Only the refusal path is offline: a provider with no registered plugin must stop with
exit code 2 before any credential or network is touched, never fall through to the AWS
engine, which would report an empty, clean account. The AWS path needs a live account and
is exercised by running the script itself.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "scripts"))

import validate_live as V                                                # noqa: E402
from _egress_replay import egress_replay                                 # noqa: E402
from engine import cnapp_ref                                             # noqa: E402


@pytest.mark.parametrize("provider", [p for p in cnapp_ref.PROVIDERS if p != "aws"])
def test_a_provider_with_no_plugin_is_refused_offline(provider, capsys):
    with egress_replay() as seen:
        assert V.main(["--provider", provider]) == 2
    out = capsys.readouterr().out
    assert f"no {provider} provider plugin is registered" in out and seen == []


def test_an_unknown_provider_is_an_argument_error():
    with pytest.raises(SystemExit) as exc:
        V.main(["--provider", "nimbus"])
    assert exc.value.code == 2
