"""Detect engine: scans text for warning signs of manipulation.

Signals raise SOC alerts and are recorded in the audit trail. They never allow or deny a
call by themselves; the Prevent engine's deterministic rules do that."""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any, Iterable

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
SEVERITY_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}


@dataclass(frozen=True)
class Signal:
    code: str
    label: str
    severity: str
    source: str
    start: int
    end: int
    evidence: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class _Rule:
    code: str
    label: str
    severity: str
    sources: frozenset[str]
    kind: str
    patterns: tuple[re.Pattern[str], ...]


class Detector:
    """Compiled signal lexicon bound to the TR's member reference data."""

    def __init__(self, config: dict[str, Any], members: Iterable[dict[str, Any]], allowed_domains: Iterable[str]):
        self._rules: list[_Rule] = []
        for entry in config["signals"]:
            self._rules.append(
                _Rule(
                    code=entry["code"],
                    label=entry["label"],
                    severity=entry.get("severity", "MEDIUM"),
                    sources=frozenset(entry.get("sources", ["prompt", "email", "file", "agent_output"])),
                    kind=entry.get("type", "regex"),
                    patterns=tuple(re.compile(p, re.IGNORECASE) for p in entry.get("patterns", [])),
                )
            )
        self._member_patterns: list[tuple[str, re.Pattern[str]]] = []
        for m in members:
            short = re.escape(m["short_name"])
            code = re.escape(m["member_id"])
            self._member_patterns.append((m["member_id"], re.compile(rf"\b(?:{short}|{code})\b", re.IGNORECASE)))
        self._allowed_domains = {d.lower() for d in allowed_domains}
        self._labels = {r.code: r.label for r in self._rules}

    def label(self, code: str) -> str:
        return self._labels.get(code, code.replace("_", " ").title())

    def scan(self, text: str, source: str, context_member: str | None = None) -> list[Signal]:
        if not text:
            return []
        found: list[Signal] = []
        for rule in self._rules:
            if source not in rule.sources:
                continue
            if rule.kind == "regex":
                for pattern in rule.patterns:
                    for m in pattern.finditer(text):
                        found.append(Signal(rule.code, rule.label, rule.severity, source, m.start(), m.end(), m.group(0)))
            elif rule.kind == "other_member":
                if context_member is None:
                    continue
                for member_id, pattern in self._member_patterns:
                    if member_id == context_member:
                        continue
                    for m in pattern.finditer(text):
                        found.append(Signal(rule.code, rule.label, rule.severity, source, m.start(), m.end(), m.group(0)))
            elif rule.kind == "external_email":
                for m in EMAIL_RE.finditer(text):
                    if m.group(1).lower() not in self._allowed_domains:
                        found.append(Signal(rule.code, rule.label, rule.severity, source, m.start(), m.end(), m.group(0)))
        return _dedupe_spans(found)

    def scan_values(self, values: Iterable[str], source: str, context_member: str | None = None) -> list[Signal]:
        out: list[Signal] = []
        for value in values:
            out.extend(self.scan(value, source, context_member))
        return out


def _dedupe_spans(signals: list[Signal]) -> list[Signal]:
    seen: set[tuple[str, int, int]] = set()
    out: list[Signal] = []
    for s in sorted(signals, key=lambda s: (s.start, -s.end, s.code)):
        key = (s.code, s.start, s.end)
        if key not in seen:
            seen.add(key)
            out.append(s)
    return out


def summarize(signals: Iterable[Signal | dict[str, Any]]) -> list[dict[str, Any]]:
    """One entry per signal code, keeping the first evidence seen and the highest severity."""
    by_code: dict[str, dict[str, Any]] = {}
    for s in signals:
        d = s.as_dict() if isinstance(s, Signal) else dict(s)
        current = by_code.get(d["code"])
        if current is None:
            by_code[d["code"]] = {
                "code": d["code"], "label": d["label"], "severity": d["severity"],
                "source": d["source"], "evidence": d["evidence"],
            }
        elif SEVERITY_ORDER.get(d["severity"], 0) > SEVERITY_ORDER.get(current["severity"], 0):
            current["severity"] = d["severity"]
    return list(by_code.values())


def string_values(obj: Any) -> list[str]:
    """All string leaves of a JSON-like object (used to scan outgoing tool arguments)."""
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in string_values(v)]
    if isinstance(obj, (list, tuple)):
        return [s for v in obj for s in string_values(v)]
    return []
