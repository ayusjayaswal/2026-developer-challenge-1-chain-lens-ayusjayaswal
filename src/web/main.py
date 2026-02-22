"""
Chain Lens Web Visualizer — FastAPI application.

Routes:
  GET  /                    → Single-page app (HTML)
  GET  /api/health          → { "ok": true }
  POST /api/analyze         → Analyze a transaction fixture (JSON body)
  POST /api/analyze-block   → Analyze block files (multipart upload)
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, UploadFile, File, Form
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

# ── import existing CLI logic ────────────────────────────────────────────────
import sys

_root = Path(__file__).parent.parent.parent
if str(_root) not in sys.path:
    sys.path.insert(0, str(_root))

from src.transaction import parse_transaction_hex, analyze, error_report
from src.block import (
    load_xor_key,
    read_blk_file,
    read_rev_file,
    parse_block,
)

# ── app setup ────────────────────────────────────────────────────────────────
app = FastAPI(title="Chain Lens", version="1.0.0")

_static = Path(__file__).parent / "static"
if _static.exists():
    app.mount("/static", StaticFiles(directory=str(_static)), name="static")

_template = Path(__file__).parent / "templates" / "index.html"


# ── health ───────────────────────────────────────────────────────────────────
@app.get("/api/health")
async def health():
    return {"ok": True}


# ── single-transaction analysis ──────────────────────────────────────────────
class AnalyzeRequest(BaseModel):
    raw_tx: str
    prevouts: list = []
    network: str = "mainnet"


@app.post("/api/analyze")
async def analyze_tx(body: AnalyzeRequest):
    if not body.raw_tx:
        raise HTTPException(400, detail=error_report("INVALID_FIXTURE", "Missing 'raw_tx'"))
    try:
        tx = parse_transaction_hex(body.raw_tx)
    except ValueError as exc:
        raise HTTPException(400, detail=error_report("INVALID_TX", str(exc)))
    try:
        report = analyze(tx, body.prevouts, network=body.network)
    except ValueError as exc:
        raise HTTPException(400, detail=error_report("INVALID_TX", str(exc)))
    return report


# ── block analysis ───────────────────────────────────────────────────────────
@app.post("/api/analyze-block")
async def analyze_block(
    blk_file: UploadFile = File(...),
    rev_file: UploadFile = File(...),
    xor_file: UploadFile = File(...),
):
    with tempfile.TemporaryDirectory() as tmp:
        blk_path = os.path.join(tmp, "blk.dat")
        rev_path = os.path.join(tmp, "rev.dat")
        xor_path = os.path.join(tmp, "xor.dat")

        for upload, path in [(blk_file, blk_path), (rev_file, rev_path), (xor_file, xor_path)]:
            data = await upload.read()
            with open(path, "wb") as f:
                f.write(data)

        try:
            xor_key = load_xor_key(xor_path)
        except Exception as exc:
            raise HTTPException(400, detail=error_report("XOR_ERROR", str(exc)))

        try:
            block_payloads = read_blk_file(blk_path, xor_key)
        except Exception as exc:
            raise HTTPException(400, detail=error_report("BLK_ERROR", str(exc)))

        if not block_payloads:
            raise HTTPException(400, detail=error_report("BLK_ERROR", "No blocks found"))

        undo_records = []
        try:
            undo_records = read_rev_file(rev_path, xor_key)
        except Exception:
            pass

        results = []
        for i, block_data in enumerate(block_payloads):
            undo = undo_records[i] if i < len(undo_records) else None
            result = parse_block(block_data, undo)
            results.append(result)

        return {"ok": True, "blocks": results, "block_count": len(results)}


# ── SPA ──────────────────────────────────────────────────────────────────────
@app.get("/", response_class=HTMLResponse)
async def index():
    if _template.exists():
        return _template.read_text(encoding="utf-8")
    return HTMLResponse("<h1>Chain Lens</h1><p>Template not found.</p>", status_code=500)


