# Phase II governance: scores, KRAs, scorecards, the guardrail gate

Moved out of `CLAUDE.md` word for word. `CLAUDE.md` holds the rules every task needs.

### Phase II governance layer (v2.38.0) — SRS review + the six defects

`OW2-SRS-001 v0.1` (the MonitorCloud Phase II SRS) was reviewed against this codebase.
Two things came out of it.

**The specification misjudges its own difficulty.** Of nine functional modules, two
were already substantially shipped in Phase I — FR-7 Digital Twin (scheduled *last*,
in II-C) and FR-9 Identity/CIEM — while FR-2 Scorecards, scheduled earlier, started
from nothing. And AD-02, filed as an *assumption*, is the load-bearing floor under
FR-2, FR-6, `OW2-CC-012` filtering and every by-owner KRA: findings carry an account,
and an account is not an owner. That is why `aws_ownership.py` was the first slice.

**Six defects in the specification are fixed here**, each with ratifiable replacement
text under `docs/`. They share one failure mode in six costumes — *a number that
quietly narrows what it was computed over, and reads as good news for doing so*:

| | Defect | Fix | Document |
|---|---|---|---|
| D1 | Appendix B weights summed to 95, and a maximally bad estate earned an **A** | normalise in the engine; risk ascends, posture descends, the grade bands the posture | `docs/RISK_MODEL.md` |
| D2 | compensating controls credited into the **exposure** component | credit `findings` only, gated on live exposure; effective ceiling ~4.7 pts, published | `docs/RISK_MODEL.md` |
| D3 | nothing distinguished *clean* from *never looked at* | interval + three verdicts; `NOT_ESTABLISHED` in its own column | `docs/KRA_METRICS.md` |
| D4 | one approval moved the headline KRA from **0% to 100%** | adjusted and unadjusted rates render together; two counter-KRAs targeting zero | `docs/KRA_METRICS.md` |
| D5 | FR-5 never said what a blocking gate does when it is **down** | strictest configured mode decides; every permissive path is exit 2, never a pass | `docs/GUARDRAIL_FAILURE_MODE.md` |
| D6 | FR-4 scheduled to begin the month its data does | refuse rather than label; sufficiency counts *usable* periods | `docs/FORECAST_SEQUENCING.md` |

Proposed requirements for ratification: `OW2-KM-007`, `OW2-KM-001(f)/(g)`,
`OW2-GR-008/009/010`, the FR-4a/FR-4b split, and amendments to Appendix B,
`OW2-KM-004`, `OW2-GR-005` and the II-C gate.

**Known un-wired — the list is EMPTY, and that is the state to defend.** It held four
modules: tested, documented, safe code that nothing outside its own tests imported.
A bullet in this file is how an un-wired module comes to be counted as working
software, so all four were wired rather than described:

| Module | Now reached by | What the recorded blocker turned out to be |
|---|---|---|
| `aws_trend.py` | `cnapp_service.get_forecast` → `GET /accounts/{id}/forecast` | **Stale.** "Needs trend materialisation" — `StateStore.trend` already had the series and `scan_coverage` already had the coverage denominator. The gap was an adapter from scans to the calendar months AD-04 counts in, plus the judgement of what coverage is measured against. |
| `aws_guardrail.py` | the IaC gate in `aws_offline_scanner.main` | **Half stale.** `ExposureGate` gained a producer in `aws_factors.exposure_gate`; the real gap was a CI entry point, and `aws_offline_scanner` already was one. It also *had D5's defect in it*: `except PolicyError: continue  # inert policy` dropped an unparseable policy and exited 0. |
| `cnapp_marketplace_metering.py` | `cnapp_worker.meter_marketplace_usage` | Its own docstring said "the caller schedules it hourly" and nothing did. The worker is the only hourly process. Three gates (product code, client factory, metering store), all off by default. |
| `aws_ingest_credexp.py` | `CREDEXP-00..03` in the IAM section | Needed an ingest surface **and** `iam:ListAccessKeys` — one decision, not two, exactly as `docs/PRODUCTION.md` said: without a live key inventory the highest-value join in the corpus cannot happen. |

`tests/test_unreached_modules.py` is the ratchet: a NEW module that nothing imports
fails the build, an entry that gains a caller also fails, and — since `aws_nhi` —
merely *importing* a module does not count as reaching it, because registration is
not execution. To shrink the list, wire the module or delete it with its tests;
adding an entry is not progress. Four modules left it this way and two earlier:
`aws_sidescan_lambda` when its producer was written (`LMB-07` was ticked complete in
the vuln roadmap while registered in none of the four metadata maps and emitted by no
code path, so the check could not fire), and `cnapp_worker` when it gained
`python -m hub.cnapp_worker` and a caller in `build_service` — which also had to stop
an unwired `session_factory` marking a customer's account `denied`.

**Three decisions are open and are not engineering's to make** — see `docs/DECISIONS.md`
D11–D13: auto-fix ending the read-only guarantee, widening the zero-telemetry
allowlist for SIEM forwarding, and building the inbound connectors vendor-neutral.


### Slice 2 (v2.39.0) — FR-2 end to end

`registry → attribution → SLA → KRA → risk model → scorecard → API → console`.

| Piece | Module | What it refuses to do |
|---|---|---|
| Registry | `cnapp_application.py` | store a selector that could never match, without saying so |
| Attribution | `aws_ownership.py` | guess an owner when two applications contest a resource |
| Clocks | `aws_sla.py` | report a closure rate without the approvals that produced it |
| Metrics | `aws_kra.py` | assert a target the data cannot establish |
| Factors | `aws_factors.py` | score an unmeasured factor as zero |
| Scorecard | `aws_scorecard.py` | rank without a denominator, or grade without the model |
| Console | `routes/Scorecards.tsx` | render a withheld figure as an em-dash |

That last one matters more than it looks: a dash reads as "zero" or "nothing to
see". Every withheld figure shows its **reason** in place of the number.

**All three of this slice's library-only modules are now wired** — `aws_trend` to
`GET /accounts/{id}/forecast`, `aws_guardrail` to the IaC gate, `aws_ingest_credexp`
to `CREDEXP-00..03` with `iam:ListAccessKeys` collected. Each still withholds rather
than assumes: the forecast produces no number below three usable months, the gate
never reports an incomplete evaluation as a pass, and a corpus hit is recorded as an
observation of a corpus rather than as a compromise.
