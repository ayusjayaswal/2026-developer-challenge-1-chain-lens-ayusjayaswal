"""Single transaction analysis."""

from src.parser import parse_transaction_hex, RawTransaction
from src.analyzer import analyze, Prevout

from ._cli import error_report, _print_error, _write_report


__all__ = [
    "parse_transaction_hex",
    "RawTransaction",
    "analyze",
    "Prevout",
    "error_report",
    "_print_error",
    "_write_report",
    "run_single_tx",
]


def run_single_tx(fixture_path: str) -> int:
    """Parse fixture from path, analyze tx, write + print report. Returns exit code."""
    import json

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
