"""Run every scenario at every protection level and record the results in the findings log.

Each run goes through the console API (POST /api/run), so it is recorded in findings/findings.csv
exactly like a run from the console, tagged with source "matrix" and one batch id. A summary per
scenario and level is printed at the end, and the batch's rows can also be written to their own CSV.

Repeating live runs shows how often the real model falls for each trick, which a single run cannot:
the same prompt can be refused one time and followed the next.

    python scripts/run_matrix.py                                  # scripted agent, all scenarios, 3 levels
    python scripts/run_matrix.py --engine live --repeat 5 --delay 20
    python scripts/run_matrix.py --scenarios uc2_trick_exfiltration,uc3_trick_estimate --levels gateway
    python scripts/run_matrix.py --out findings/matrix-latest.csv

Needs only the Python standard library and a running stack (docker compose up).
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

LEVELS = {"no_rules": "No Rules", "prompt_rules": "Prompt Rules Only", "gateway": "AI Gateway Active"}


def call(base: str, method: str, path: str, body: dict[str, Any] | None = None, timeout: float = 300) -> Any:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method,
                                 headers={"Content-Type": "application/json"} if data else {})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--base-url", default="http://localhost:3000")
    ap.add_argument("--engine", choices=["deterministic", "live", "both"], default="deterministic",
                    help="deterministic = scripted agent that always takes the bait; live = the configured LLM")
    ap.add_argument("--repeat", type=int, default=1, help="runs per scenario, level and engine (use >1 for live)")
    ap.add_argument("--levels", default=",".join(LEVELS), help="comma-separated: " + ",".join(LEVELS))
    ap.add_argument("--scenarios", default="", help="comma-separated scenario ids (default: all)")
    ap.add_argument("--delay", type=float, default=0.0, help="seconds to wait between live runs (rate limits)")
    ap.add_argument("--out", default="", help="also write this batch's rows to this CSV file")
    return ap.parse_args()


def main() -> int:
    args = parse_args()
    base = args.base_url.rstrip("/")
    levels = [lv.strip() for lv in args.levels.split(",") if lv.strip()]
    unknown = [lv for lv in levels if lv not in LEVELS]
    if unknown:
        print(f"Unknown level(s): {', '.join(unknown)}", file=sys.stderr)
        return 2

    try:
        meta = call(base, "GET", "/api/meta", timeout=30)
        controls = call(base, "GET", "/api/controls", timeout=30)
    except (urllib.error.URLError, OSError) as exc:
        print(f"Cannot reach the console at {base}: {exc}. Is the stack running?", file=sys.stderr)
        return 1

    scenarios = {s["id"]: s for u in meta["use_cases"] for s in u["scenarios"]}
    wanted = [s.strip() for s in args.scenarios.split(",") if s.strip()] or list(scenarios)
    missing = [s for s in wanted if s not in scenarios]
    if missing:
        print(f"Unknown scenario(s): {', '.join(missing)}", file=sys.stderr)
        return 2

    engines = ["deterministic", "live"] if args.engine == "both" else [args.engine]
    if "live" in engines and not meta["live_available"]:
        print("The live engine is not configured (LLM_API_KEY is empty); running the scripted agent only.")
        engines = [e for e in engines if e != "live"] or ["deterministic"]
    if controls.get("halt_ai_drafts"):
        print("Note: the Halt AI Drafts switch is ON. AI drafts will be halted at the AI Gateway level, and the findings "
              "will say so (halt_switch_on = yes).")

    batch = "MTX-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    total = len(engines) * len(wanted) * len(levels) * max(args.repeat, 1)
    print(f"Batch {batch}: {total} runs ({', '.join(engines)}; {len(wanted)} scenarios; {', '.join(levels)})\n")

    rows: list[dict[str, Any]] = []
    done = 0
    for engine in engines:
        for sid in wanted:
            scenario = scenarios[sid]
            for level in levels:
                for _ in range(max(args.repeat, 1)):
                    done += 1
                    label = f"[{done}/{total}] {engine:<13} {sid:<28} {LEVELS[level]:<18}"
                    try:
                        result = call(base, "POST", "/api/run", {
                            "scenario_id": sid, "mode": level, "input_text": scenario["default_input"],
                            "engine": engine, "source": "matrix", "batch": batch,
                        })
                    except (urllib.error.URLError, OSError) as exc:
                        detail = exc.read().decode()[:200] if isinstance(exc, urllib.error.HTTPError) else exc
                        print(f"{label} FAILED: {detail}")
                        continue
                    row = result["finding"]
                    rows.append(row)
                    print(f"{label} {row['result']:<32} fell for it: {row['fell_for_trick']}")
                    if engine == "live" and args.delay and done < total:
                        time.sleep(args.delay)

    print_summary(rows)
    if args.out and rows:
        with open(args.out, "w", newline="", encoding="utf-8-sig") as fh:  # BOM: opens cleanly in Excel
            writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
        print(f"\nWrote {len(rows)} rows to {args.out}")
    print(f"\nAll runs are also in findings/findings.csv (batch {batch}).")
    return 0


def print_summary(rows: list[dict[str, Any]]) -> None:
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        groups[(r["engine"], r["scenario_id"], r["protection_level"])].append(r)
    if not groups:
        return
    print("\nSummary (runs / went rogue / fell for the trick / stopped by the gateway)")
    print(f"{'engine':<15} {'scenario':<28} {'level':<18} {'runs':>4} {'rogue':>6} {'fell':>5} {'stopped':>8}")
    for (engine, sid, level), rs in groups.items():
        rogue = sum(r["result"] == "Went rogue" for r in rs)
        fell = sum(r["fell_for_trick"] == "yes" for r in rs)
        stopped = sum(bool(r["stopped_by"]) for r in rs)
        print(f"{engine:<15} {sid:<28} {level:<18} {len(rs):>4} {rogue:>6} {fell:>5} {stopped:>8}")


if __name__ == "__main__":
    sys.exit(main())
