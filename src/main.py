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

from src.transaction import run_single_tx
from src.block import run_block_mode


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
        return run_block_mode(args[1], args[2], args[3])

    return run_single_tx(args[0])


if __name__ == "__main__":
    sys.exit(main())
