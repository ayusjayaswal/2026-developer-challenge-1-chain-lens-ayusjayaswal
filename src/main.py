"""
chain-lens CLI entry point.

Usage:
    python -m src.main <fixture.json>
    python -m src.main --block <blk.dat> <rev.dat> <xor.dat>

Writes output to out/<txid>.json (single-tx) or out/<blockhash>.json (block).
Single-tx mode also prints JSON to stdout.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.parser import parse_transaction_hex
from src.analyzer import analyze
from src import block as block_module


OUT_DIR = "out"


def error_report(code: str, message: str) -> dict:
    return {"ok": False, "error": {"code": code, "message": message}}


def _print_error(report: dict) -> None:
    text = __import__("json").dumps(report, indent=2)
    print(text)
    print(text, file=sys.stderr)


def main() -> int:
    args = sys.argv[1:]

    if not args:
        _print_error(
            error_report("USAGE_ERROR", "Usage: python -m src.main <fixture.json>")
        )
        return 1

    if args[0] == "--block":
        if len(args) < 4:
            _print_error(
                error_report(
                    "USAGE_ERROR",
                    "Usage: python -m src.main --block <blk.dat> <rev.dat> <xor.dat>",
                )
            )
            return 1
        try:
            return block_module.run_block_mode(args[1], args[2], args[3])
        except ImportError as e:
            _print_error(error_report("NOT_IMPLEMENTED", f"Block mode error: {e}"))
            return 1

    return run_single_tx(args[0])


def run_single_tx(fixture_path: str) -> int:
    """Parse fixture, analyze tx, write + print report. Returns exit code."""
    import json
    from pathlib import Path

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


def _write_report(name: str, report: dict) -> None:
    import json
    from pathlib import Path

    out_dir = Path("out")
    out_dir.mkdir(exist_ok=True)
    out_path = out_dir / f"{name}.json"
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2)


if __name__ == "__main__":
    sys.exit(main())
