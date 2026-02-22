"""
Single transaction analyzer.

Parses a transaction from hex and produces a JSON report.
Similar structure to block.py but for individual transactions.

Usage:
    python3 -m src.transaction <fixture.json>

Writes output to out/<txid>.json and prints JSON to stdout.
"""

import json
import sys
from pathlib import Path
from typing import Any

from src.parser import parse_transaction_hex
from src.analyzer import analyze


OUT_DIR = Path("out")


def error_report(code: str, message: str) -> dict:
    return {"ok": False, "error": {"code": code, "message": message}}


def _print_error(report: dict) -> None:
    text = json.dumps(report, indent=2)
    print(text)
    print(text, file=sys.stderr)


def _write_report(name: str, report: dict) -> None:
    OUT_DIR.mkdir(exist_ok=True)
    out_path = OUT_DIR / f"{name}.json"
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2)


def run_single_tx(fixture_path: str) -> int:
    """Parse fixture, analyze tx, write + print report. Returns exit code."""
    try:
        with open(fixture_path) as f:
            fixture = json.load(f)
    except FileNotFoundError:
        _print_error(
            error_report("FIXTURE_NOT_FOUND", f"File not found: {fixture_path}")
        )
        return 1
    except json.JSONDecodeError as exc:
        _print_error(error_report("INVALID_FIXTURE", f"JSON parse error: {exc}"))
        return 1

    raw_tx = fixture.get("raw_tx", "")
    prevouts = fixture.get("prevouts", [])
    network = fixture.get("network", "mainnet")

    if not raw_tx:
        _print_error(error_report("INVALID_FIXTURE", "Missing 'raw_tx' field"))
        return 1

    try:
        tx = parse_transaction_hex(raw_tx)
    except ValueError as exc:
        _print_error(error_report("INVALID_TX", str(exc)))
        return 1

    try:
        report = analyze(tx, prevouts, network=network)
    except ValueError as exc:
        _print_error(error_report("INVALID_TX", str(exc)))
        return 1

    txid = report["txid"]
    _write_report(txid, report)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(
            f"Usage: {sys.argv[0]} <fixture.json>\n"
            "Writes output to out/<txid>.json and prints JSON to stdout.",
            file=sys.stderr,
        )
        sys.exit(1)
    sys.exit(run_single_tx(sys.argv[1]))
