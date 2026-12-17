#!/usr/bin/env python3
"""CDDRM catastrophe regression runner (pytest-free, bounded temp sandboxes).

Usage:
  python3 tests/catastrophe/run_catastrophe.py --list-cases
  python3 tests/catastrophe/run_catastrophe.py --all
  python3 tests/catastrophe/run_catastrophe.py --case kill_switch_blocks_mutations
  WRIGHT_KERNELD_BIN=/path/to/wright-kerneld WRIGHT_UI_BIN=/path/to/wright-ui \
      python3 tests/catastrophe/run_catastrophe.py --all --json-report report.json

Exit codes: 0 = all selected invariants PASS; 1 = one or more FAIL; 2 = usage/config error.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import traceback
from pathlib import Path
from typing import Any

# Allow both direct script execution and unittest discovery from this dir.
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from catastrophe_cases import CASES  # noqa: E402
from catastrophe_harness import (  # noqa: E402
    CaseOutcome,
    clip,
    discover_kerneld_bin,
    discover_ui_bin,
    redact_obj,
    redact_text,
)

CASE_ORDER = list(CASES.keys())

BINARY_REQUIRED = {
    "audit_corrupt_refuses_startup": "kerneld",
    "kill_switch_blocks_mutations": "kerneld",
    "wright_symlink_trust_root_rejected": "kerneld",
    "principals_symlink_rejected": "kerneld",
    "anchor_key_zero_rejected": "kerneld",
    "anchor_key_truncated_rejected": "kerneld",
    "anchor_key_mode_0644_rejected": "kerneld",
    "anchor_key_missing_not_auto_provisioned": "kerneld",
    "ui_settings_devzero_no_abort": "ui",
    "ui_layout_devzero_no_abort": "ui",
    "ui_oversized_configs_no_abort": "ui",
    "sigxfsz_startup_under_rlimit_fsize": "kerneld",
    "sensor_unavailable_source_semantics": None,
}


def run_case_outcome(case_id: str) -> CaseOutcome:
    spec = CASES[case_id]
    outcome = CaseOutcome(case_id=case_id, title=spec["title"], tier=spec["tier"])
    t0 = time.monotonic()
    try:
        invariants = spec["func"]()
        outcome.invariants.extend(invariants)
    except Exception as exc:  # noqa: BLE001 - surface setup failures as FAIL
        outcome.setup_error = redact_text(f"{type(exc).__name__}: {exc}")
        tb = traceback.format_exc(limit=3)
        outcome.add("case_execution", False, redact_text(clip(tb, 700)))
    outcome.duration_s = time.monotonic() - t0
    return outcome


def format_outcome(outcome: CaseOutcome) -> str:
    status = "PASS" if outcome.passed else "FAIL"
    lines = [f"CASE {outcome.case_id} [{outcome.tier}] {status} ({outcome.duration_s:.2f}s)"]
    lines.append(f"  title: {outcome.title}")
    if outcome.setup_error:
        lines.append(f"  setup_error: {outcome.setup_error}")
    for inv in outcome.invariants:
        mark = "PASS" if inv.passed else "FAIL"
        lines.append(f"  [{mark}] {inv.name}: {redact_text(clip(inv.detail, 600))}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run CDDRM catastrophe P0 regression cases")
    parser.add_argument("--all", action="store_true", help="run every registered case")
    parser.add_argument(
        "--case",
        action="append",
        default=[],
        metavar="CASE_ID",
        help="run a specific case (repeatable)",
    )
    parser.add_argument("--list-cases", action="store_true", help="list registered case IDs")
    parser.add_argument("--json-report", metavar="PATH", help="write structured JSON report")
    args = parser.parse_args(argv)

    if args.list_cases:
        for cid in CASE_ORDER:
            spec = CASES[cid]
            print(f"{cid}\t[{spec['tier']}]\t{spec['title']}")
        return 0

    selected: list[str] = []
    if args.all:
        selected.extend(CASE_ORDER)
    for cid in args.case:
        if cid not in CASES:
            print(f"error: unknown case '{cid}'", file=sys.stderr)
            return 2
        if cid not in selected:
            selected.append(cid)
    if not selected:
        print("error: select --all or at least one --case (see --list-cases)", file=sys.stderr)
        return 2

    # Verify python msgpack early: all daemon RPC cases require it.
    try:
        import msgpack  # noqa: F401
    except ImportError:
        print(
            "error: python 'msgpack' module is required for RPC cases (install python-msgpack)",
            file=sys.stderr,
        )
        return 2

    kerneld = discover_kerneld_bin()
    ui = discover_ui_bin()
    print(f"wright-kerneld: {kerneld if kerneld else '<not found> (set WRIGHT_KERNELD_BIN)'}")
    print(f"wright-ui:      {ui if ui else '<not found> (set WRIGHT_UI_BIN)'}")
    print(f"selected: {len(selected)} case(s)")

    outcomes: list[CaseOutcome] = []
    config_failures: list[str] = []
    for cid in selected:
        needs = BINARY_REQUIRED.get(cid)
        if needs == "kerneld" and kerneld is None:
            config_failures.append(f"{cid}: wright-kerneld binary not found (set WRIGHT_KERNELD_BIN)")
        if needs == "ui" and ui is None:
            config_failures.append(f"{cid}: wright-ui binary not found (set WRIGHT_UI_BIN)")

    if config_failures:
        for msg in config_failures:
            print(f"CONFIG FAIL: {msg}", file=sys.stderr)
        return 2

    for cid in selected:
        outcome = run_case_outcome(cid)
        outcomes.append(outcome)
        print(format_outcome(outcome), flush=True)
        print("", flush=True)

    passed_cases = sum(1 for o in outcomes if o.passed)
    failed_cases = len(outcomes) - passed_cases
    total_inv = sum(len(o.invariants) for o in outcomes)
    passed_inv = sum(1 for o in outcomes for i in o.invariants if i.passed)
    failed_inv = total_inv - passed_inv
    print(
        f"SUMMARY: cases={len(outcomes)} passed={passed_cases} failed={failed_cases} "
        f"| invariants={total_inv} passed={passed_inv} failed={failed_inv}"
    )

    if args.json_report:
        report_path = Path(args.json_report)
        report: dict[str, Any] = {
            "schema": "wright.cddrm.catastrophe_report.v1",
            "kerneld_bin": str(kerneld) if kerneld else None,
            "ui_bin": str(ui) if ui else None,
            "summary": {
                "cases": len(outcomes),
                "passed_cases": passed_cases,
                "failed_cases": failed_cases,
                "invariants": total_inv,
                "passed_invariants": passed_inv,
                "failed_invariants": failed_inv,
            },
            "cases": [redact_obj(o.to_dict()) for o in outcomes],
        }
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"report: {report_path}")
    return 0 if failed_cases == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
