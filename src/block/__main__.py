"""Block module CLI entry point."""

import sys
from src.block import run_block_mode

if __name__ == "__main__":
    if len(sys.argv) != 4:
        print(
            f"Usage: {sys.argv[0]} <blk*.dat> <rev*.dat> <xor.dat>\n"
            "Writes one JSON report per block to out/<block_hash>.json",
            file=sys.stderr,
        )
        sys.exit(1)
    sys.exit(run_block_mode(sys.argv[1], sys.argv[2], sys.argv[3]))
