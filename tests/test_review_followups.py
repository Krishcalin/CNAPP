"""Follow-ups the agents of the 2026-11-09 adversarial review noticed but did not fix
(docs/ACCUKNOX_PARITY_PLAN.md, slice P0.10). One section per item, each pinned by a
test that fails on the code before its fix.

* Validation cadence: the UNAUTHORIZED re-validation backoff documented a 24 h cap it
  could never reach. It plateaued at 16 h, the defect R-81 fixed in the scan backoff.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hub import cnapp_validate                                           # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_validate import (CheckResult, ConnectionHealth,           # noqa: E402
                                ValidationResult, cadence)

ACCT = "111111111111"


# ═══════════════════════════════════════════════════════════════════════════════
# The validation cadence reaches the cap it documents
# ═══════════════════════════════════════════════════════════════════════════════
def _unauthorized():
    return ValidationResult(
        expected_account_id=ACCT, role_arn="r", region="us-east-1", org_mode=False,
        observed_account_id=ACCT, health=ConnectionHealth.UNAUTHORIZED, summary="denied",
        checks=[CheckResult("assume_role", "fail", "x", error_code="AccessDenied")])


def test_unauthorized_cadence_reaches_the_documented_24h_cap():
    seq = [cadence(ConnectionHealth.UNAUTHORIZED, n) for n in range(0, 16)]
    assert seq[0] == 15 * 60
    assert all(a <= b for a, b in zip(seq, seq[1:])), seq
    assert max(seq) == cnapp_validate._CADENCE_MAX == 24 * 3600
    # 900 * 2**6 = 16 h is the last step below the cap; the next one is the cap
    assert seq[6] == 16 * 3600 and seq[7] == 24 * 3600 and seq[-1] == 24 * 3600


def test_a_connection_refused_on_every_revalidation_backs_off_to_the_cap():
    """Walk the registry's own backoff: each UNAUTHORIZED verdict raises the
    consecutive-failure count, and the next re-validation lands one doubling later
    until the documented cap holds it."""
    reg = AccountRegistry.open(":memory:")
    reg.upsert_account(ACCT, now_epoch=1)
    t, gaps = 1000, []
    for _ in range(12):
        rec = reg.record_health(ACCT, "r", _unauthorized(), t)
        gaps.append(rec["next_due_epoch"] - t)
        t = rec["next_due_epoch"]
    assert gaps[0] == 30 * 60, "the first refusal is consecutive failure 1"
    assert all(a <= b for a, b in zip(gaps, gaps[1:])), gaps
    assert gaps[-1] == 24 * 3600 and max(gaps) == 24 * 3600, gaps
    assert gaps.index(24 * 3600) == 6, "the cap binds from the 7th consecutive refusal"
