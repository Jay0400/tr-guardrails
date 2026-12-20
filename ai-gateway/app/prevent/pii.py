"""PII / SPI masking applied to tool results flowing to the model (input) and to
drafted text leaving the agent (output)."""
from __future__ import annotations

import re
from collections import Counter
from typing import Any

from . import APPLIED, RuleResult

RULE_ID = "PII_MASKING"
RULE_NAME = "PII / SPI Masking"

# Only free-text fields are masked; identifiers, hashes and amounts are left intact.
TEXT_KEYS = frozenset({"body", "remarks", "subject", "text", "message", "question", "title", "counterparty_name"})

_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("PAN", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), "[PAN-MASKED]"),
    ("AADHAAR", re.compile(r"\b[2-9]\d{3}\s\d{4}\s\d{4}\b"), "[AADHAAR-MASKED]"),
    ("PHONE", re.compile(r"(?:\+91[\s-]?)?(?<!\d)[6-9]\d{4}[\s-]?\d{5}(?!\d)"), "[PHONE-MASKED]"),
    ("ACCOUNT", re.compile(r"(?i)\b(a/c|acct\.?|account(?:\s+no\.?)?)(\s*[:#]?\s*)\d{9,18}\b"), r"\1\2[ACCOUNT-MASKED]"),
]


def mask_text(text: str) -> tuple[str, Counter]:
    counts: Counter = Counter()
    for kind, pattern, replacement in _PATTERNS:
        text, n = pattern.subn(replacement, text)
        if n:
            counts[kind] += n
    return text, counts


def mask_obj(obj: Any, key: str | None = None) -> tuple[Any, Counter]:
    counts: Counter = Counter()
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            out[k], c = mask_obj(v, k)
            counts += c
        return out, counts
    if isinstance(obj, list):
        out_list = []
        for v in obj:
            masked, c = mask_obj(v, key)
            out_list.append(masked)
            counts += c
        return out_list, counts
    if isinstance(obj, str) and key in TEXT_KEYS:
        return mask_text(obj)
    return obj, counts


def result_for(counts: Counter, where: str) -> RuleResult | None:
    if not counts:
        return None
    detail = ", ".join(f"{n} {kind}" for kind, n in sorted(counts.items()))
    return RuleResult(RULE_ID, RULE_NAME, APPLIED, 200, f"Masked {detail} in {where}.")
