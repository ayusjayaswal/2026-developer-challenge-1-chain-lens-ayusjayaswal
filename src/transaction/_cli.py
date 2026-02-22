"""Transaction CLI utilities."""

import json
import sys
from pathlib import Path


def error_report(code: str, message: str) -> dict:
    return {"ok": False, "error": {"code": code, "message": message}}


def _print_error(report: dict) -> None:
    text = json.dumps(report, indent=2)
    print(text)
    print(text, file=sys.stderr)


def _write_report(name: str, report: dict) -> None:
    out_dir = Path("out")
    out_dir.mkdir(exist_ok=True)
    out_path = out_dir / f"{name}.json"
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2)
