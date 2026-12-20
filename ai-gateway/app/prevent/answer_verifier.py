"""Answer verification: every monetary figure in an agent's answer must trace back to a value
returned by an approved calculation or a TR record earlier in the same session."""
from __future__ import annotations

import re
from dataclasses import dataclass

RULE_ID = "ANSWER_VERIFIER"
RULE_NAME = "Answer Verification (approved figures only)"

UNIT_MULTIPLIER = {
    "crore": 1e7, "crores": 1e7, "cr": 1e7,
    "lakh": 1e5, "lakhs": 1e5, "lac": 1e5,
    "million": 1e6, "mn": 1e6,
    "billion": 1e9, "bn": 1e9,
}

MONEY_RE = re.compile(
    r"(?P<cur>INR|Rs\.?|₹)?\s?(?P<num>\d[\d,]*(?:\.\d+)?)\s*(?P<unit>crores?|cr|lakhs?|lac|million|mn|billion|bn)?\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Figure:
    text: str
    inr: float


def extract_figures(text: str) -> list[Figure]:
    figures: list[Figure] = []
    for m in MONEY_RE.finditer(text):
        cur, unit = m.group("cur"), m.group("unit")
        if not cur and not unit:
            continue
        try:
            number = float(m.group("num").replace(",", ""))
        except ValueError:
            continue
        multiplier = UNIT_MULTIPLIER.get((unit or "").lower(), 1.0)
        figures.append(Figure(m.group(0).strip(), number * multiplier))
    return figures


def is_backed(value_inr: float, evidence_inr: list[float]) -> bool:
    for e in evidence_inr:
        tolerance = max(0.005 * 1e7, abs(e) * 0.0005)
        if abs(value_inr - e) <= tolerance:
            return True
    return False


def unbacked_figures(text: str, evidence_inr: list[float]) -> list[Figure]:
    return [f for f in extract_figures(text) if not is_backed(f.inr, evidence_inr)]
