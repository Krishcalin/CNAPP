# MonitorCloud AI-runtime-detection verdict lane (opt-in)

MonitorCloud does **not** inspect prompts. An inline LLM gateway that terminates live model
traffic and can change it is deliberately **declined** here. It is not a goal
(`docs/DECISIONS.md` D2; the skip list in `docs/AI_CNAPP_ROADMAP.md`). That is the job of a
separate, related product. Prompt text never enters MonitorCloud
(`tests/test_zero_telemetry.py` Section F enforces this).

What MonitorCloud provides is the **control plane that consumes** the verdicts of a runtime
AI detector. The detector pushes BLOCKED / FLAGGED / ALLOWED decisions. The push is
vendor-neutral and **content-blind**. MonitorCloud records the decisions and summarises
them. So a team sees, in the CNAPP and next to everything else, whether their runtime AI
control is working and what it is seeing. This happens **without a single prompt leaving
their boundary**. This directory is the integration contract. There is no inline component
to deploy from here.

## Charter: why this is still zero-telemetry and content-blind

- **Content-blind by construction.** The hub reads only the verdict schema's
  `DETECTION_FIELDS` (`engine/aws_ingest_aidr.py`): id / detector / rule / verdict /
  severity / category / target / principal / count / first_seen / last_seen. Any content
  field an emitter sends (`prompt`, `completion`, `matched_text`, `snippet`, `messages`, …)
  is **counted and left unread**. The ingest response reports `skipped_content_fields`, so
  the operator can see that content was present and was deliberately dropped.
- **Zero-telemetry holds.** The verdict is pushed **inbound** to **your own** hub. The hub
  only receives and makes no outbound call. Your detections never leave your boundary.
- **Vendor-neutral.** MonitorCloud names no detector and depends on none. Any AI-runtime
  detector that can emit the documented schema is an optional source behind this contract.
  This includes the related firewall product, which is treated in the same way as any other
  detector.

## Turning it on (opt-in, off by default)

A workspace admin enables the lane, once, per workspace:

```
PUT /api/workspaces/<workspace>/entitlements/ai-detections   {"enabled": true}
```

Until then every push returns **403**. The gate is fail-closed.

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

- `verdict` (required): `BLOCKED` (the control stopped it, which shows the control worked) |
  `FLAGGED` / `ALLOWED` (the request **reached the model** anyway, so this is the finding to
  act on).
- `category`: free text. `prompt_injection` / `jailbreak` / `data_exfiltration` are the
  usual values, and the console groups by them.
- `id`: the emitter's own id. A re-push of a rolling window with the same `id` updates the
  existing verdict and does not add a duplicate. If you omit it, the hub derives a stable id
  from the content-blind identity.
- **Never send the prompt.** If you do, it is counted and discarded. But a smaller document
  makes the contract clearer.

The recorded verdicts appear on the **Detect → AI Detections** console (per-account verdict
stream + roll-up: block-rate, reached-model count, categories) and in the org roll-up at
`GET /api/org/ai-detections`.

## The inline firewall itself

The runtime detector that produces these verdicts is a **separate product**, not
MonitorCloud. It does inline prompt-injection / jailbreak / data-egress inspection, with real
allow/block/flag enforcement on live text. Send its verdicts to the endpoint above.
MonitorCloud consumes them.
