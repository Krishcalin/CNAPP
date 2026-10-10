#!/usr/bin/env python3
"""Deep-content DSPM — classify sensitive data in SAMPLED object content (opt-in).

Agentless DSPM (aws_dspm) classifies a datastore from its TAGS + Macie score — metadata
only, charter-safe. This is the opt-in DEEP layer: it classifies the ACTUAL bytes of a
sampled set of objects (PII / PCI / PHI / FINANCIAL / SECRET), so a bucket is CONFIRMED to
hold cardholder data rather than merely tagged 'sensitive'.

Reading object content crosses the read-only charter, so it runs ONLY through a separate,
scoped sampler role an operator opts into. The sampler classifies LOCALLY with this module
and pushes the CLASSIFICATION — data classes, counts, and a REDACTED example — never the
raw content, to the hub. This module is the pure classifier (shared by the sampler and the
hub) and the result shape. Pure / stdlib (re only) — no network, no boto3.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional

# data-type labels align with aws_dspm._DATA_TYPES_ORDER so content + tag classes merge.
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"\b(?:\+?1[ .-]?)?\(?\d{3}\)?[ .-]?\d{3}[ .-]?\d{4}\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
_ROUTING_RE = re.compile(r"\bABA[:#]?\s?\d{9}\b", re.I)
_MRN_RE = re.compile(r"\bMRN[:#]?\s?\d{6,10}\b", re.I)
_ICD_RE = re.compile(r"\b[A-TV-Z]\d{2}(?:\.\d{1,2})?\b")      # ICD-10 diagnosis code
_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_PEM_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")


def _luhn(num: str) -> bool:
    d = [int(c) for c in num if c.isdigit()]
    if not (13 <= len(d) <= 19):
        return False
    s, alt = 0, False
    for x in reversed(d):
        if alt:
            x *= 2
            if x > 9:
                x -= 9
        s += x
        alt = not alt
    return s % 10 == 0


def _cards(text: str) -> List[str]:
    return [m.group(0) for m in _CARD_RE.finditer(text) if _luhn(m.group(0))]


#: (data_class, data_type, finder). FINANCIAL covers bank-ish numbers; SECRET keys.
_FINDERS = [
    ("credit-card", "PCI", _cards),
    ("us-ssn", "PII", lambda t: _SSN_RE.findall(t)),
    ("email", "PII", lambda t: _EMAIL_RE.findall(t)),
    ("phone", "PII", lambda t: _PHONE_RE.findall(t)),
    ("iban", "FINANCIAL", lambda t: _IBAN_RE.findall(t)),
    ("aba-routing", "FINANCIAL", lambda t: _ROUTING_RE.findall(t)),
    ("medical-record-no", "PHI", lambda t: _MRN_RE.findall(t)),
    ("aws-access-key", "SECRET", lambda t: _AWS_KEY_RE.findall(t)),
    ("private-key", "SECRET", lambda t: _PEM_RE.findall(t)),
]

_DATA_TYPE_ORDER = ["PCI", "PHI", "PII", "FINANCIAL", "SECRET"]


def _redact(s: str) -> str:
    s = str(s)
    if "@" in s:                                          # email: mask local AND domain
        local, _, dom = s.partition("@")
        # Mask the domain too, keeping only its first char + TLD. Echoing the raw domain
        # verbatim would let a hostile/buggy sampler smuggle arbitrary text through
        # example="x@<raw content>"; here that collapses to "x***@<firstchar>***".
        labels = [l for l in dom.split(".") if l]
        masked_dom = (labels[0][:1] + "***" + ("." + labels[-1][:8] if len(labels) > 1 else "")) if labels else "***"
        return local[:1] + "***@" + masked_dom
    digits = [c for c in s if c.isdigit()]
    if len(digits) >= 6:                                  # number: keep last 4, mask the rest
        return "*" * (len(digits) - 4) + "".join(digits[-4:])
    return s[:2] + "***"


def classify_content(samples: List[dict]) -> dict:
    """Classify a set of sampled objects by their CONTENT.

    ``samples`` is ``[{path, text}]`` — the sampler extracts text from each object. Returns
    ``{sampled, data_types, hits:[{data_class, data_type, count, example}], confidence}``.
    The example is REDACTED; raw matched values never leave this function."""
    counts: Dict[str, int] = {}
    types: Dict[str, int] = {}
    example: Dict[str, str] = {}
    sampled = 0
    for s in samples or []:
        text = s.get("text")
        if not isinstance(text, str) or not text:
            continue
        sampled += 1
        for data_class, data_type, find in _FINDERS:
            matches = find(text)
            if not matches:
                continue
            counts[data_class] = counts.get(data_class, 0) + len(matches)
            types[data_type] = types.get(data_type, 0) + len(matches)
            example.setdefault(data_class, _redact(matches[0]))
    hits = [{"data_class": dc, "data_type": dt, "count": counts[dc], "example": example.get(dc)}
            for dc, dt, _ in _FINDERS if dc in counts]
    data_types = sorted({h["data_type"] for h in hits},
                        key=lambda t: _DATA_TYPE_ORDER.index(t) if t in _DATA_TYPE_ORDER else 99)
    total = sum(counts.values())
    confidence = "high" if total >= 10 else "medium" if total >= 1 else "none"
    return {"sampled": sampled, "data_types": data_types, "hits": hits,
            "confidence": confidence}


def merge_data_types(tag_types: Optional[List[str]], content_types: Optional[List[str]]) -> List[str]:
    """Union of tag-inferred + content-confirmed data types, in severity order."""
    merged = set(tag_types or []) | set(content_types or [])
    return sorted(merged, key=lambda t: _DATA_TYPE_ORDER.index(t) if t in _DATA_TYPE_ORDER else 99)


_KNOWN_TYPES = set(_DATA_TYPE_ORDER)
_KNOWN_CONFIDENCE = {"none", "medium", "high"}


def sanitize_push(item: dict) -> Optional[dict]:
    """Sanitize one classification the sampler pushes to the hub, so the hub can NEVER store
    raw content even if a sampler is buggy or hostile. Returns ``{resource, node_id,
    data_types, hits, confidence, sampled}`` with: data types filtered to the known
    vocabulary, hit examples RE-REDACTED and length-capped, counts coerced to ints. None when
    there is no resource key. The hub stores exactly this — counts and a redacted token, never
    the matched value."""
    if not isinstance(item, dict):
        return None
    resource = item.get("resource") or item.get("node_id")
    if not resource:
        return None
    raw = item.get("classification") if isinstance(item.get("classification"), dict) else item
    data_types = [t for t in (raw.get("data_types") or []) if t in _KNOWN_TYPES]
    hits = []
    for h in (raw.get("hits") or [])[:50]:
        if not isinstance(h, dict):
            continue
        dt = h.get("data_type")
        try:
            count = int(h.get("count") or 0)
        except (TypeError, ValueError):
            count = 0
        example = h.get("example")
        hits.append({"data_class": str(h.get("data_class") or "")[:40],
                     "data_type": dt if dt in _KNOWN_TYPES else None,
                     "count": count,
                     "example": _redact(example)[:40] if example is not None else None})
    conf = raw.get("confidence")
    try:
        sampled = int(raw.get("sampled") or 0)
    except (TypeError, ValueError):
        sampled = 0
    # data_types not in the known set were dropped; re-derive from the sanitized hits too.
    for h in hits:
        if h["data_type"] and h["data_type"] not in data_types:
            data_types.append(h["data_type"])
    data_types = sorted(set(data_types),
                        key=lambda t: _DATA_TYPE_ORDER.index(t) if t in _DATA_TYPE_ORDER else 99)
    # Cap the identifier fields too: a resource/node_id is an ARN or node key, never a place
    # for a hostile sampler to smuggle bulk text into the store (defense-in-depth — the matched
    # VALUES already only ever reach the redacted `example`). 512 comfortably holds any ARN.
    return {"resource": str(resource)[:512], "node_id": str(item.get("node_id") or resource)[:512],
            "data_types": data_types, "hits": hits,
            "confidence": conf if conf in _KNOWN_CONFIDENCE else "none",
            "sampled": sampled}


def overlay_inventory(inventory: dict, content_rows: List[dict]) -> dict:
    """Overlay deep-content classifications onto a tag/Macie ``compute_inventory`` result.

    Returns a NEW inventory dict. For each store that a content row matches (by ``node_id``,
    falling back to ``resource``), the store's ``data_types`` becomes the UNION of its
    tag-inferred types and the content-confirmed types, its ``classifier`` flips to
    ``content-sample``, and a ``content`` block (sampled / confidence / data_types / hits) is
    attached. ``by_type`` and ``classification_gaps`` are recomputed — a store whose type was
    unknown but is now content-confirmed drops out of the gap list. The pure engine
    (aws_dspm.compute_inventory) is never mutated; this is the opt-in deep layer."""
    if not inventory:
        return inventory
    by_key: Dict[str, dict] = {}
    for r in content_rows or []:
        key = r.get("node_id") or r.get("resource")
        if key:
            by_key[str(key)] = r

    stores = [dict(s) for s in inventory.get("stores", [])]
    sampled_stores = 0
    for s in stores:
        row = by_key.get(str(s.get("node_id"))) or by_key.get(str(s.get("label")))
        if not row:
            continue
        sampled_stores += 1
        content_types = row.get("data_types") or []
        s["data_types"] = merge_data_types(s.get("data_types"), content_types)
        s["classifier"] = "content-sample"
        s["content_confirmed"] = True
        s["content"] = {"sampled": int(row.get("sampled") or 0),
                        "confidence": row.get("confidence"),
                        "data_types": content_types,
                        "hits": row.get("hits") or []}

    by_type: Dict[str, int] = {}
    for s in stores:
        for t in s.get("data_types") or []:
            by_type[t] = by_type.get(t, 0) + 1
    gaps = [s for s in stores if not s.get("data_types")]

    out = dict(inventory)
    out["stores"] = stores
    out["by_type"] = by_type
    out["classification_gaps"] = gaps
    out["content_sampled"] = sampled_stores
    return out
