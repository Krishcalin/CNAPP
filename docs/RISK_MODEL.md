# Cloud Risk Score — Model v1 (corrected)

This is replacement text for **Appendix B of OW2-SRS-001 v0.1**. It is for the
security steering committee to ratify (Appendix D, open item 2).

Implemented by [`aws_riskscore.py`](../aws_riskscore.py). `OW2-CC-003` requires a
published methodology. `RiskModel.methodology()` emits it as data, not as prose. So
the UI, the PDF export and the API all show the same model and cannot become
different from each other.

---

## 1. What was wrong with Appendix B as drafted

Three defects, all in the same short table.

### 1.1 The weights do not sum

| Factor | Weight |
|---|---:|
| Severity-weighted open findings | 30% |
| Exploitability | 20% |
| Exposure | 20% |
| Asset criticality | 15% |
| Hygiene trend | 10% |
| **Total** | **95%** |
| Compensating controls | −15% (credit) |

The five positive factors sum to **95**, not 100. A −15% credit is then subtracted
from a base that is not stated. The positive weights of this composite reach at
most 95. Such a composite cannot be read against a 0–100 scale without a
normalisation step, and the document never specifies one. So the top grade
(A ≥ 90) either cannot be reached, or can be reached only by a rescaling that
nobody wrote down.

### 1.2 The score runs the wrong way against its own banding

For every factor in the table, **more means worse**: severity-weighted findings,
exploitability, exposure, asset criticality. The banding under the table reads
`A ≥ 90 · B 80–89 · C 70–79 · D 60–69 · E < 60`.

As written, **an estate with maximum severity, maximum exploitability and maximum
exposure scores 95 and is awarded an A.**

The document uses one name for two different quantities. FR-1 calls it a "Cloud
Risk Score". `OW2-SC-002` calls it a "security posture score and letter grade".
The two run in opposite directions and are not the same number.

### 1.3 Compensating controls are the wrong instrument

`OW2-CC-002(e)` credits EDR presence, PAM vaulting and a WAF in path as a sixth
weighted factor. An EDR sensor does not make an internet-reachable unpatched host
less reachable or less unpatched. It makes the consequence more likely to be
*noticed*. When the control is credited as a weight, an estate improves its
published risk score by buying tooling, without changing a single exposure.
`OW2-KM-001(b)` targets **zero** internet-exposed critical workloads. It then
disagrees with the composite about the same estate.

---

## 2. The corrected model

### 2.1 Two numbers, one relationship

```
contributionᵢ = normalised weightᵢ × factorᵢ × 100
risk          = Σ contributionᵢ, creditable ones × (1 − control credit)   [§2.3]
posture       = 100 − risk
grade         = band(posture)
```

* **Risk** — 0–100, **higher is worse**. This is the FR-1 "Cloud Risk Score".
* **Posture** — 0–100, **higher is better**. This is the FR-2 score the letter
  grade bands.

Appendix B's banding thresholds are kept **exactly** and applied to the posture.
`aws_live_scanner.compute_risk_score` already uses this convention. So FR-1 and
FR-2 no longer disagree, and neither has to change.

### 2.2 Weights are relative, not percentages

The engine normalises any weights it is given so that they sum to 1.0. The declared
column below holds Appendix B's own numbers, unchanged.

| Factor | Declared | Normalised | Inputs |
|---|---:|---:|---|
| Severity-weighted open findings | 30 | 31.58% | Counts by severity, normalised per 100 assets |
| Exploitability | 20 | 21.05% | CVSS, EPSS, KEV presence on open vulnerabilities |
| Exposure | 20 | 21.05% | Internet-reachable resources; exposure paths from the twin |
| Asset criticality | 15 | 15.79% | Crown-jewel / criticality tags on affected assets |
| Hygiene trend | 10 | 10.53% | 90-day direction of finding volume and SLA compliance |
| **Total** | **95** | **100.00%** | |

**Why normalise and not renumber the table.** Renumbering fixes this one case.
Normalising fixes every case of this kind. Any weight set written by hand goes wrong
as soon as somebody adds a sixth factor or an administrator retunes one under
`OW2-CC-004`. The same defect then returns without any warning. With normalising,
weights state *relative importance*, which is the only thing anyone means by them.
The arithmetic can no longer be wrong, because nobody does the arithmetic by hand.

One consequence should be stated: **ratifying a tidier table that sums to 100 will
not change anybody's published score.** `30/20/20/15/10` and `6/4/4/3/2` are the
same model.

### 2.3 Compensating controls: a bounded multiplier on the creditable factors only

```
risk   = Σ contributions, creditable ones × (1 − credit)
credit = 0                              if the exposure gate is tripped
       = 0                              if no gate verdict was supplied
       = min(control_coverage, 0.15)    otherwise
```

**Only `findings` is creditable.** Detection and containment really reduce the risk
of a set of open issues, because the issues are found sooner and contained faster.
They do not change the other four:

| Factor | Creditable | Why not |
|---|---|---|
| Severity-weighted open findings | **yes** | detection and containment shorten the time an open issue stays exposed |
| Exposure | no | a control does not make an asset less reachable. This is the whole objection |
| Exploitability | no | a KEV entry is a property of the vulnerability, not of the response to it |
| Asset criticality | no | a property of the asset |
| Hygiene trend | no | a measurement of the process, not a credit against it |

**This does not keep Appendix B's 15-point size, and that is deliberate.** With
the Appendix B weights, the maximum *effective* credit is 0.15 × 31.58% ≈ **4.7
points**, not 15. The 15 was attached to the wrong instrument. Keeping its size
while fixing the instrument would have been inconsistent. The effective ceiling is
published in `methodology()`, so nobody has to find it by subtraction.

**Two guards, not one.** Limiting the credit to creditable factors is the fix that
follows from the principle. The exposure gate is a second, stricter guard:

* **Gate condition.** Credit is withheld entirely whenever the scope contains at
  least one internet-reachable asset carrying a KEV-listed or CRITICAL finding on an
  unconditioned path. In that case even the findings credit is wrong, because the
  control acts only after a compromise that has already succeeded.
* **A tripped gate must carry a reason.** The engine refuses to construct a tripped
  gate without a reason. A withheld credit must be explainable to anyone who asks
  why their score did not change.
* **A missing verdict withholds the credit. It does not grant it.** "Nobody
  evaluated exposure" must never be read as "exposure is fine". A caller that
  requests credit and supplies no gate verdict gets zero credit and a stated reason.

> **Wiring status.** `ExposureGate` is a verdict that the caller supplies, and
> **nothing computes it yet**. The score engine is not yet wired to live factor
> inputs. Until it is, every real call path supplies no verdict, and that withholds
> credit. This is the safe result for an engine that is not wired. But it is still
> not wired. The code that produces the verdict is part of the "wire the score
> engine to live factor inputs" item in the Phase II plan.

### 2.4 Banding (unchanged from Appendix B)

| Grade | Posture |
|---|---|
| A | ≥ 90 |
| B | 80–89 |
| C | 70–79 |
| D | 60–69 |
| E | < 60 |

> **Reconciliation item.** `aws_live_scanner.score_to_grade` currently returns `F`
> for the lowest band where the SRS specifies `E`. One of the two should change;
> the SRS letter is used here.

---

## 3. An unmeasured factor is not a factor worth zero

If EPSS and KEV data are unavailable, exploitability is not `0.0`. It is unknown.
Scoring it `0.0` **lowers the risk of an estate nobody measured**. That is a false
pass in the form of a percentage. It is also the most likely way for this engine to
publish a reassuring number about an estate it could not read.

So:

* An unavailable factor is **excluded**, and its weight is **redistributed** across
  the factors that do have data.
* The exclusion and the resulting weight coverage are reported on every score and
  rendered by `RiskScore.caveat()`.
* Below **50%** weight coverage the score is **refused**: `risk`, `posture` and
  `grade` are all `None`. A composite that rests on a minority of its factors is not
  a composite.

Worked example, all factors at maximum:

| | Exploitability handled as | Reported risk |
|---|---|---:|
| Honest | excluded, weight redistributed | **100** |
| Naive | scored `0.0` | **79** |

The naive column gives a 21-point reduction for a missing data feed.

This is the same rule that the Phase II review proposes as new requirement
`OW2-KM-007`. Here it is applied to the score and not to a KRA.

---

## 4. Model versioning (`OW2-CC-004`)

Every score carries a `model_version`. It is a digest of the weight set, the credit
ceiling, the bands and the coverage floor. It is derived from the model's own
content, not from an integer that somebody maintains by hand. So an administrator
cannot retune a weight and leave the version unchanged: **every published score
carries proof of which model produced it**. This meets the requirement that
historical scores are never recomputed without any warning.

Current model version: `mf8d9d9a02860`.

Rescaling the weights produces the same score but a different version. This flags a
recalculation that changed nothing. If the engine has to be wrong in one direction,
this is the safe one.

---

## 5. What the steering committee is being asked to ratify

1. **The direction convention** — risk ascending, posture descending, grade bands
   the posture. (§2.1)
2. **The declared weights** — Appendix B's own `30/20/20/15/10`, carried forward
   unchanged, now with a defined normalisation. Retuning them is an
   `OW2-CC-004` configuration change, not a code change. (§2.2)
3. **Compensating controls creditable against `findings` only**, the ~4.7-point
   effective ceiling that follows, and the gate condition. (§2.3)
4. **The 50% weight-coverage floor** below which a score is refused. (§3)
5. **`E` vs `F`** for the lowest band. (§2.4)

---

## 6. The estate scope: the CloudRisk Score

`GET /org/cloudrisk` (`PlatformService.cloud_risk`) gives this model the inputs of a
workspace's whole AWS estate, and of each account in it, and serves the result with the
methodology above. The console's Overview draws it as the **CloudRisk Score**. It adds no
arithmetic: the factors come from `aws_factors`, the composite from `aws_riskscore.score`.

| Factor | Estate input |
|---|---|
| Severity-weighted open findings | the open findings of every scanned account, from the lifecycle store |
| Exploitability | the ingested vulnerabilities of every account that has any |
| Exposure | the stored attack paths of every account whose scan built a graph |
| Asset criticality | **excluded**: it is declared per application, and an estate or an account has none |
| Hygiene trend | the posture history of the account that fell furthest (`aws_factors.worst_trend`) |

What it does not cover is served beside it and never added into the number: accounts with no
completed scan, scanned accounts whose findings are not in the lifecycle store, and the
workspace's Azure, Google Cloud and Kubernetes scopes, whose findings this score does not
weigh. No history of the score is kept, so there is no trend of it.

The estate's band follows the posture grade's rule (`POSTURE_COVERAGE_FLOOR`, 90%): when
fewer than that share of the active accounts are scored, the band is withheld and the
number is served with the reason (`band_withheld`). The band is the figure that is quoted
alone, and one clean account among ten unscanned read "Band A". An account whose posture
grade was withheld is not scored, and is not in the estate's inputs.

The finding-load factor is not normalised per asset, so ten open critical findings reach its
saturation point (section 2.2 lists that normalisation as an input; `aws_factors` does not
perform it). The per-account scores are what show the difference between accounts.
