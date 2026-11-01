#!/usr/bin/env python3
"""cnapp_access.py — the provider-neutral effective-permission decision (F9 of
docs/MULTICLOUD_ROADMAP.md, §4.5).

Every cloud decides "does this principal really have this capability?" as a CHAIN of
policy layers, and the chains differ: AWS is identity ∩ permission boundary ∩ each SCP
level; Azure is inherited RBAC minus deny assignments; GCP is inherited allow bindings
minus deny policies ∩ the principal access boundary; Alibaba is RAM ∩ Resource Directory
control policies. What must NOT differ is how a chain is turned into a verdict, because
that is where false cleans and phantom paths come from. So each cloud's evaluator maps
its native policies onto ``Layer`` outcomes, and ``decide`` — one function, shared — turns
the layers into ``KEEP`` / ``CONDITIONED`` / ``DROP``.

THE INVARIANTS (``decide`` enforces them; nothing upstream can opt out)
-----------------------------------------------------------------------
1. **Only a provable unconditional denial drops.** An explicit ``DENIES`` in any layer, or
   a GRANT/CEILING layer that provably grants nothing (``NO_GRANT``), drops.
2. **An unreadable layer never drops.** It is recorded in ``layers_unreadable`` and the
   chain is decided without it (fail open), exactly as AWS treats an unreadable SCP.
3. **A condition we cannot evaluate offline downgrades, never drops** (``ALLOWS_COND`` on a
   grant/ceiling, ``DENIES_COND`` on a subtractive layer -> ``CONDITIONED``).
4. **Explicit deny wins** over any allow, in any layer.

LAYER ROLES
-----------
* ``GRANT``       — access exists only if this layer allows (Azure RBAC, GCP allow policy).
* ``CEILING``     — bounds what grants may give; must allow too (AWS boundary / SCP level,
                    GCP principal access boundary, Alibaba control policy).
* ``SUBTRACTIVE`` — can only take away (an AWS identity Deny, Azure deny assignments, GCP
                    deny policies). Its "allow" means nothing, so only denies count.

A GRANT/CEILING outcome describes the layer's NET effect: a layer holding only a
conditioned deny and no allow grants nothing, and its evaluator reports ``NO_GRANT``
(``decide`` refuses ``DENIES_COND`` there, so the ambiguity cannot arise).

Pure: stdlib only, no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Optional, Tuple

# ── verdicts — the same strings aws_effperm has always returned ───────────────
KEEP = "keep"
CONDITIONED = "conditioned"
DROP = "drop"

# ── layer roles ───────────────────────────────────────────────────────────────
GRANT = "grant"
CEILING = "ceiling"
SUBTRACTIVE = "subtractive"
ROLES = (GRANT, CEILING, SUBTRACTIVE)

# ── layer outcomes ────────────────────────────────────────────────────────────
ALLOWS = "allows"                 # an unconditional allow
ALLOWS_COND = "allows_cond"       # only a conditioned allow
NO_GRANT = "no_grant"             # nothing allows it (implicit deny)
DENIES = "denies"                 # an unconditional explicit deny
DENIES_COND = "denies_cond"       # only a conditioned deny (subtractive layers only)
NOT_APPLICABLE = "not_applicable" # this layer does not govern the action / is absent
UNREADABLE = "unreadable"         # the layer exists but could not be read — never drops

_ALLOWED_OUTCOMES = {
    GRANT: {ALLOWS, ALLOWS_COND, NO_GRANT, DENIES, NOT_APPLICABLE, UNREADABLE},
    CEILING: {ALLOWS, ALLOWS_COND, NO_GRANT, DENIES, NOT_APPLICABLE, UNREADABLE},
    SUBTRACTIVE: {DENIES, DENIES_COND, NOT_APPLICABLE, UNREADABLE},
}


@dataclass(frozen=True)
class Layer:
    """One policy layer's outcome for one action. ``reason`` is the code reported when
    THIS layer is the one that drops the permission (audit / drift evidence)."""
    name: str
    role: str
    outcome: str
    reason: str = ""

    def __post_init__(self):
        if self.role not in ROLES:
            raise ValueError(f"layer {self.name}: role {self.role!r} not in {ROLES}")
        if self.outcome not in _ALLOWED_OUTCOMES[self.role]:
            raise ValueError(
                f"layer {self.name}: a {self.role} layer cannot report {self.outcome!r} "
                f"(allowed: {sorted(_ALLOWED_OUTCOMES[self.role])})")


@dataclass(frozen=True)
class AccessVerdict:
    verdict: str                          # KEEP | CONDITIONED | DROP
    reason: Optional[str]                 # the dropping layer's reason; None unless DROP
    layers_evaluated: Tuple[str, ...]     # layers that took part in the decision
    layers_unreadable: Tuple[str, ...]    # layers that could not be read (never dropped)
    conditioned_by: Tuple[str, ...]       # layers that downgraded the verdict


def decide(layers: Iterable[Layer]) -> AccessVerdict:
    """Turn a chain of layers into a verdict, in chain order: the first layer that
    provably denies the action is the one reported."""
    evaluated, unreadable, conditioned = [], [], []
    for layer in layers:
        if layer.outcome == UNREADABLE:
            unreadable.append(layer.name)
            continue
        if layer.outcome == NOT_APPLICABLE:
            continue
        evaluated.append(layer.name)
        drops = layer.outcome == DENIES or (
            layer.role != SUBTRACTIVE and layer.outcome == NO_GRANT)
        if drops:
            return AccessVerdict(DROP, layer.reason or f"{layer.name}_{layer.outcome}",
                                 tuple(evaluated), tuple(unreadable), tuple(conditioned))
        if layer.outcome in (ALLOWS_COND, DENIES_COND):
            conditioned.append(layer.name)
    return AccessVerdict(CONDITIONED if conditioned else KEEP, None, tuple(evaluated),
                         tuple(unreadable), tuple(conditioned))


#: The conformance kit at the layer level: (name, layers, expected verdict). Every
#: provider's evaluator feeds ``decide``, so these hold for all of them by construction;
#: tests/test_cnapp_access.py runs them, and each provider adds a kit for its MAPPING
#: (native policy -> layer outcome), which is where a cloud-specific bug would live.
INVARIANT_CASES: Tuple[Tuple[str, Tuple[Layer, ...], str], ...] = (
    ("nothing but allows keeps",
     (Layer("grant", GRANT, ALLOWS), Layer("ceiling", CEILING, ALLOWS)), KEEP),
    ("an explicit deny in any layer drops",
     (Layer("grant", GRANT, ALLOWS), Layer("deny", SUBTRACTIVE, DENIES)), DROP),
    ("explicit deny wins even after an unreadable layer",
     (Layer("ceiling", CEILING, UNREADABLE), Layer("deny", SUBTRACTIVE, DENIES)), DROP),
    ("a ceiling that grants nothing drops",
     (Layer("grant", GRANT, ALLOWS), Layer("ceiling", CEILING, NO_GRANT)), DROP),
    ("a grant layer that grants nothing drops",
     (Layer("grant", GRANT, NO_GRANT),), DROP),
    ("an unreadable layer never drops",
     (Layer("grant", GRANT, ALLOWS), Layer("ceiling", CEILING, UNREADABLE)), KEEP),
    ("every layer unreadable fails open",
     (Layer("a", CEILING, UNREADABLE), Layer("b", SUBTRACTIVE, UNREADABLE)), KEEP),
    ("a conditioned allow downgrades, never drops",
     (Layer("grant", GRANT, ALLOWS_COND),), CONDITIONED),
    ("a conditioned deny downgrades, never drops",
     (Layer("grant", GRANT, ALLOWS), Layer("deny", SUBTRACTIVE, DENIES_COND)), CONDITIONED),
    ("a subtractive layer's silence is not a denial",
     (Layer("grant", GRANT, ALLOWS), Layer("deny", SUBTRACTIVE, NOT_APPLICABLE)), KEEP),
    ("a conditioned layer does not mask a later provable deny",
     (Layer("grant", GRANT, ALLOWS_COND), Layer("ceiling", CEILING, DENIES)), DROP),
    ("an empty chain keeps (nothing provable removes it)", (), KEEP),
)
