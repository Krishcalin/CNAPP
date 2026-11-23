# MonitorCloud AI-runtime-detection verdict lane (opt-in)

MonitorCloud does **not** inspect prompts. An inline LLM gateway that terminates and can
mutate live model traffic is a deliberately **declined** non-goal here (`docs/DECISIONS.md`
D2; the skip list in `docs/AI_CNAPP_ROADMAP.md`) — it is a sibling product's job, and
prompt text never enters MonitorCloud (`tests/test_zero_telemetry.py` Section F fences it).

What MonitorCloud provides is the **control plane that consumes** a runtime AI detector's
verdicts: a vendor-neutral, **content-blind** push of BLOCKED / FLAGGED / ALLOWED decisions
it records and rolls up, so a team sees — in the CNAPP, next to everything else — whether
their runtime AI control is holding and what it is seeing, **without a single prompt leaving
their boundary**. This directory is the integration contract; there is no inline component
to deploy from here.

## Charter: why this is still zero-telemetry and content-blind

- **Content-blind by construction.** The hub reads only the verdict schema's
  `DETECTION_FIELDS` (`engine/aws_ingest_aidr.py`): id / detector / rule / verdict /
  severity / category / target / principal / count / first_seen / last_seen. Any content
  field an emitter sends (`prompt`, `completion`, `matched_text`, `snippet`, `messages`, …)
  is **counted and left unread** — the ingest response reports `skipped_content_fields` so
  the operator can see content was present and deliberately dropped.
- **Zero-telemetry holds.** The verdict is pushed **inbound** to **your own** hub; the hub
  only receives and makes no outbound call. Your detections never leave your boundary.
- **Vendor-neutral.** MonitorCloud names no detector and depends on none. Any AI-runtime
  detector that can emit the documented schema — the sibling firewall included, on the same
  footing as anything else — is an optional source behind this contract.

## Turning it on (opt-in, off by default)

A workspace admin enables the lane, once, per workspace:

```
PUT /api/workspaces/<workspace>/entitlements/ai-detections   {"enabled": true}
```

Until then every push returns **403** — the gate is fail-closed.

## Push contract

The emitter authenticates as a workspace member at the machine `ingest` tier (the same tier
the CI image-scan Action, the runtime sensor, and the admission forwarder use):

`POST /api/accounts/<account>/ai-detections/ingest`

```json
{
  "schema": "overwatch.ai-detection/v1",
  "detections": [
    {"id": "pf-1", "detector": "<your detector>", "verdict": "BLOCKED",
     "category": "prompt_injection", "severity": "HIGH",
     "target": "arn:aws:bedrock:us-east-1:111122223333:model/claude"},
    {"id": "pf-2", "detector": "<your detector>", "verdict": "FLAGGED",
     "category": "jailbreak", "severity": "HIGH", "target": "..."}
  ]
}
```

- `verdict` (required): `BLOCKED` (the control stopped it — assurance it worked) |
  `FLAGGED` / `ALLOWED` (the request **reached the model** anyway — the finding to act on).
- `category`: free text; `prompt_injection` / `jailbreak` / `data_exfiltration` are the
  conventional values the console groups by.
- `id`: the emitter's own id. A re-push of a rolling window with the same `id` updates the
  verdict in place rather than duplicating it; omit it and the hub derives a stable id from
  the content-blind identity.
- **Never send the prompt.** If you do, it is counted and discarded — but the smaller the
  document, the clearer the contract.

The recorded verdicts surface on the **Detect → AI Detections** console (per-account verdict
stream + roll-up: block-rate, reached-model count, categories) and the org roll-up at
`GET /api/org/ai-detections`.

## The inline firewall itself

The runtime detector that produces these verdicts — inline prompt-injection / jailbreak /
data-egress inspection with real allow/block/flag enforcement on live text — is a **separate
product**, not MonitorCloud. Point its verdict sink at the endpoint above; MonitorCloud consumes.
