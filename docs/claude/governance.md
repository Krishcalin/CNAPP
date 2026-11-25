# Phase II governance: scores, KRAs, scorecards, the guardrail gate

Moved out of `CLAUDE.md`. `CLAUDE.md` holds the rules every task needs.

### Phase II governance layer (v2.38.0) — SRS review + the six defects

`OW2-SRS-001 v0.1` (the MonitorCloud Phase II SRS) was reviewed against this codebase.
Two things came out of it.

**The specification misjudges its own difficulty.** It has nine functional modules. Two
of them were already substantially shipped in Phase I: FR-7 Digital Twin (scheduled
*last*, in II-C) and FR-9 Identity/CIEM. FR-2 Scorecards was scheduled earlier and
started from nothing. AD-02 was filed as an *assumption*, but FR-2, FR-6, `OW2-CC-012`
filtering and every by-owner KRA depend on it. Findings carry an account, and an
account is not an owner. That is why `aws_ownership.py` was the first slice.

**Six defects in the specification are fixed here.** Each has replacement text under
`docs/` that can be ratified. All six fail in the same way: *a number is computed over
less than it appears to cover, gives no warning of that, and looks like good news
because of it*:

| | Defect | Fix | Document |
|---|---|---|---|
| D1 | Appendix B weights summed to 95, and the worst possible estate earned an **A** | normalise in the engine; risk goes up, posture goes down, the grade is a band of the posture | `docs/RISK_MODEL.md` |
| D2 | compensating controls credited into the **exposure** component | credit `findings` only, gated on live exposure; effective ceiling ~4.7 pts, published | `docs/RISK_MODEL.md` |
| D3 | nothing distinguished *clean* from *never looked at* | interval + three verdicts; `NOT_ESTABLISHED` in its own column | `docs/KRA_METRICS.md` |
| D4 | one approval moved the headline KRA from **0% to 100%** | adjusted and unadjusted rates are shown together; two counter-KRAs with a target of zero | `docs/KRA_METRICS.md` |
| D5 | FR-5 never said what a blocking gate does when it is **down** | strictest configured mode decides; every permissive path is exit 2, never a pass | `docs/GUARDRAIL_FAILURE_MODE.md` |
| D6 | FR-4 scheduled to begin in the same month its data begins | refuse instead of adding a label; sufficiency counts *usable* periods | `docs/FORECAST_SEQUENCING.md` |

Proposed requirements for ratification: `OW2-KM-007`, `OW2-KM-001(f)/(g)`,
`OW2-GR-008/009/010`, the FR-4a/FR-4b split, and amendments to Appendix B,
`OW2-KM-004`, `OW2-GR-005` and the II-C gate.

**Known un-wired: the list is EMPTY, and it must stay empty.** It held four modules.
Each was tested, documented, safe code that nothing outside its own tests imported.
When this file describes an un-wired module in a bullet, people start to count that
module as working software. So all four were wired, not described:

| Module | Now reached by | What the recorded blocker turned out to be |
|---|---|---|
| `aws_trend.py` | `cnapp_service.get_forecast` → `GET /accounts/{id}/forecast` | **Stale.** The blocker said "Needs trend materialisation". But `StateStore.trend` already had the series and `scan_coverage` already had the coverage denominator. The gap was an adapter from scans to the calendar months AD-04 counts in, plus the judgement of what coverage is measured against. |
| `aws_guardrail.py` | the IaC gate in `aws_offline_scanner.main` | **Half stale.** `ExposureGate` gained a producer in `aws_factors.exposure_gate`. The real gap was a CI entry point, and `aws_offline_scanner` already was one. It also *had D5's defect in it*: `except PolicyError: continue  # inert policy` dropped an unparseable policy and exited 0. |
| `cnapp_marketplace_metering.py` | `cnapp_worker.meter_marketplace_usage` | Its own docstring said "the caller schedules it hourly" and nothing did. The worker is the only hourly process. Three gates (product code, client factory, metering store), all off by default. |
| `aws_ingest_credexp.py` | `CREDEXP-00..03` in the IAM section | Needed an ingest surface **and** `iam:ListAccessKeys`. That is one decision, not two, exactly as `docs/PRODUCTION.md` said: without a live key inventory the highest-value join in the corpus cannot happen. |

`tests/test_unreached_modules.py` is the ratchet. It enforces three things:

- A NEW module that nothing imports fails the build.
- An entry that gains a caller also fails.
- Since `aws_nhi`, only *importing* a module does not count as reaching it, because
  registration is not execution.

To shrink the list, wire the module or delete it with its tests. Adding an entry is
not progress. Four modules left the list this way, and two left it earlier:

- `aws_sidescan_lambda` left when its producer was written. `LMB-07` was ticked
  complete in the vuln roadmap while it was registered in none of the four metadata
  maps and emitted by no code path, so the check could not fire.
- `cnapp_worker` left when it gained `python -m hub.cnapp_worker` and a caller in
  `build_service`. That change also had to stop an unwired `session_factory` marking
  a customer's account `denied`.

**Three decisions are open and are not engineering's to make.** See `docs/DECISIONS.md`
D11–D13. They are: auto-fix ending the read-only guarantee, widening the zero-telemetry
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

The last row is more important than it appears. A reader takes a dash to mean "zero"
or "nothing to see". Every withheld figure shows its **reason** in place of the number.

**All three of this slice's library-only modules are now wired.** `aws_trend` is wired
to `GET /accounts/{id}/forecast`. `aws_guardrail` is wired to the IaC gate.
`aws_ingest_credexp` is wired to `CREDEXP-00..03` with `iam:ListAccessKeys` collected.
Each one still withholds a result instead of assuming one:

- The forecast produces no number below three usable months.
- The gate never reports an incomplete evaluation as a pass.
- A corpus hit is recorded as an observation of a corpus, not as a compromise.
