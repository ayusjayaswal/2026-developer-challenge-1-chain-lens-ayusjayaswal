"""Block parsing - main entry point."""

import sys
from typing import Optional, List

from ._reader import Reader
from ._utils import (
    sha256d,
    rev_hex,
    classify_script,
    compute_merkle_root,
    decode_bip34_height,
)
from ._tx import parse_transaction, compute_tx_weight
from ._undo import parse_block_undo


def parse_block(block_data: bytes, undo_data: Optional[bytes]) -> dict:
    if len(block_data) < 80:
        return {"ok": False, "mode": "block", "error": "Block too short for header"}

    r_hdr = Reader(block_data[:80])
    version = r_hdr.i32()
    prev_hash = r_hdr.read(32)
    merkle_root_bytes = r_hdr.read(32)
    timestamp = r_hdr.u32()
    bits_raw = r_hdr.u32()
    nonce = r_hdr.u32()

    block_hash = rev_hex(sha256d(block_data[:80]))

    r = Reader(block_data, offset=80)
    try:
        tx_count = r.compact_size()
    except EOFError as e:
        return {"ok": False, "mode": "block", "block_hash": block_hash, "error": str(e)}

    transactions = []
    txids = []
    try:
        for _ in range(tx_count):
            tx, txid_bytes, _ = parse_transaction(r)
            transactions.append(tx)
            txids.append(txid_bytes)
    except Exception as e:
        return {
            "ok": False,
            "mode": "block",
            "block_hash": block_hash,
            "error": f"Transaction parse error: {e}",
        }

    computed_merkle_bytes = compute_merkle_root(txids)
    merkle_valid = computed_merkle_bytes == merkle_root_bytes

    if not merkle_valid:
        return {
            "ok": False,
            "mode": "block",
            "block_hash": block_hash,
            "error": (
                f"Merkle root mismatch: "
                f"header={rev_hex(merkle_root_bytes)} "
                f"computed={rev_hex(computed_merkle_bytes)}"
            ),
            "block_header": {
                "version": version,
                "prev_block_hash": rev_hex(prev_hash),
                "merkle_root": rev_hex(merkle_root_bytes),
                "merkle_root_valid": False,
                "timestamp": timestamp,
                "bits": f"0x{bits_raw:08x}",
                "nonce": nonce,
                "block_hash": block_hash,
            },
        }

    tx_undos: Optional[List] = None
    if undo_data is not None:
        try:
            tx_undos = parse_block_undo(undo_data)
        except Exception as e:
            print(f"[Warning] Failed to parse undo data: {e}", file=sys.stderr)
            tx_undos = None

    def is_coinbase(tx: dict) -> bool:
        return (
            len(tx["vin"]) == 1
            and tx["vin"][0]["txid"] == "0" * 64
            and tx["vin"][0]["vout"] == 0xFFFFFFFF
        )

    script_type_summary: dict = {
        "p2wpkh": 0,
        "p2tr": 0,
        "p2sh": 0,
        "p2pkh": 0,
        "p2wsh": 0,
        "op_return": 0,
        "p2pk": 0,
        "unknown": 0,
    }
    total_fees = 0
    total_weight = 0
    coinbase_info: dict = {}
    processed: List[dict] = []

    for i, tx in enumerate(transactions):
        for out in tx["vout"]:
            stype = out["script_type"]
            script_type_summary[stype] = script_type_summary.get(stype, 0) + 1

        w = compute_tx_weight(tx)
        total_weight += w
        tx["weight"] = w
        tx["vsize"] = (w + 3) // 4

        if is_coinbase(tx):
            cb_hex = tx["vin"][0]["script_sig_hex"]
            coinbase_info = {
                "bip34_height": decode_bip34_height(cb_hex),
                "coinbase_script_hex": cb_hex,
                "total_output_sats": sum(o["value_sats"] for o in tx["vout"]),
            }
        else:
            undo_idx = i - 1
            if tx_undos is not None and undo_idx < len(tx_undos):
                inp_undos = tx_undos[undo_idx]
                input_sum = 0
                for j, inp in enumerate(tx["vin"]):
                    if j < len(inp_undos):
                        prev = inp_undos[j]
                        inp["prevout"] = {
                            "value_sats": prev["value_sats"],
                            "script_pubkey_hex": prev["script_pubkey_hex"],
                            "script_type": prev["script_type"],
                        }
                        input_sum += prev["value_sats"]
                output_sum = sum(o["value_sats"] for o in tx["vout"])
                fee = max(0, input_sum - output_sum)
                tx["fee_sats"] = fee
                total_fees += fee

        tx.pop("_is_segwit", None)
        processed.append(tx)

    fee_txs = [tx for tx in processed[1:] if "fee_sats" in tx]
    avg_fee_rate = 0.0
    if fee_txs:
        total_vsize = sum(tx["vsize"] for tx in fee_txs)
        if total_vsize > 0:
            avg_fee_rate = round(total_fees / total_vsize, 2)

    return {
        "ok": True,
        "mode": "block",
        "block_header": {
            "version": version,
            "prev_block_hash": rev_hex(prev_hash),
            "merkle_root": rev_hex(merkle_root_bytes),
            "merkle_root_valid": merkle_valid,
            "timestamp": timestamp,
            "bits": f"0x{bits_raw:08x}",
            "nonce": nonce,
            "block_hash": block_hash,
        },
        "tx_count": tx_count,
        "coinbase": coinbase_info,
        "transactions": processed,
        "block_stats": {
            "total_fees_sats": total_fees,
            "total_weight": total_weight,
            "avg_fee_rate_sat_vb": avg_fee_rate,
            "script_type_summary": script_type_summary,
        },
    }
