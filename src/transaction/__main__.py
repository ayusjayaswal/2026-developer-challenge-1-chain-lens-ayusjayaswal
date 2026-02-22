"""Transaction module CLI entry point."""

import sys
from src.transaction import run_single_tx

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(
            f"Usage: {sys.argv[0]} <fixture.json>\n"
            "Writes output to out/<txid>.json and prints JSON to stdout.",
            file=sys.stderr,
        )
        sys.exit(1)
    sys.exit(run_single_tx(sys.argv[1]))
