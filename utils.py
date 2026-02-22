import json
import os
from pathlib import Path

OUT_DIR = Path("out")

def error_report(code: str, message: str) -> dict:
    return {"ok": False, "error": {"code": code, "message": message}}

def write_transaction_report(name: str, report: dict) -> None:
    OUT_DIR.mkdir(exist_ok=True)
    out_path = OUT_DIR / f"{name}.json"
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2)
