"""
Transaction analyzer.

Takes a parsed RawTransaction + prevout data and produces
the full JSON-ready report dict.
"""

from __future__ import annotations
import math
from dataclasses import dataclass
from typing import Any, Optional

from src.parser import RawTransaction, TxInput, TxOutput
from src.script import (
    classify_output_script,
    classify_input,
    disassemble,
    ScriptInfo,
)


@dataclass
class Prevout:
    txid: str
    vout: int
    value_sats: int
    script_pubkey: bytes


def prevout_from_dict(d: dict) -> Prevout:
    return Prevout(
        txid=d["txid"],
        vout=int(d["vout"]),
        value_sats=int(d["value_sats"]),
        script_pubkey=bytes.fromhex(d["script_pubkey_hex"]),
    )


def _compute_weight(tx: RawTransaction) -> tuple[int, int, int]:
    """Returns (size_bytes, weight, vbytes) per BIP141."""
    full = len(tx._raw_full)

    if not tx.segwit:
        return full, full * 4, full

    witness_overhead = 2
    no_witness = len(tx._raw_no_witness)
    witness_bytes = full - no_witness - witness_overhead

    weight = no_witness * 3 + full
    vbytes = math.ceil(weight / 4)

    return full, weight, vbytes


def _witness_bytes_count(tx: RawTransaction) -> int:
    if not tx.segwit:
        return 0
    return len(tx._raw_full) - len(tx._raw_no_witness) - 2


_LOCKTIME_THRESHOLD = 500_000_000


def _locktime_type(locktime: int) -> str:
    if locktime == 0:
        return "none"
    if locktime < _LOCKTIME_THRESHOLD:
        return "block_height"
    return "unix_timestamp"


def _relative_timelock(sequence: int) -> dict:
    """Decode BIP68 relative timelock from sequence number."""
    DISABLE_FLAG = 1 << 31
    TYPE_FLAG = 1 << 22
    VALUE_MASK = 0xFFFF

    if sequence & DISABLE_FLAG:
        return {"enabled": False}

    value = sequence & VALUE_MASK
    if sequence & TYPE_FLAG:
        return {"enabled": True, "type": "time", "value": value}
    return {"enabled": True, "type": "blocks", "value": value}


def _is_rbf(inputs: list[TxInput]) -> bool:
    """BIP125: any input with sequence <= 0xFFFFFFFD signals RBF."""
    return any(inp.sequence <= 0xFFFFFFFD for inp in inputs)


_DUST_THRESHOLD = 546
_HIGH_FEE_SATS = 1_000_000
_HIGH_FEE_RATE = 200.0


def _compute_warnings(
    fee_sats: int,
    fee_rate: float,
    outputs: list[TxOutput],
    output_infos: list[ScriptInfo],
    rbf: bool,
) -> list[dict]:
    warnings: list[dict] = []

    if rbf:
        warnings.append({"code": "RBF_SIGNALING"})

    if fee_sats > _HIGH_FEE_SATS or fee_rate > _HIGH_FEE_RATE:
        warnings.append({"code": "HIGH_FEE"})

    for out, info in zip(outputs, output_infos):
        if info.script_type != "op_return" and out.value_sats < _DUST_THRESHOLD:
            warnings.append({"code": "DUST_OUTPUT"})
            break

    if any(info.script_type == "unknown" for info in output_infos):
        warnings.append({"code": "UNKNOWN_OUTPUT_SCRIPT"})

    return warnings


def _segwit_savings(tx: RawTransaction) -> Optional[dict]:
    if not tx.segwit:
        return None

    total_bytes = len(tx._raw_full)
    non_witness = len(tx._raw_no_witness)
    witness_b = _witness_bytes_count(tx)
    weight_actual = non_witness * 3 + total_bytes
    weight_if_legacy = total_bytes * 4
    savings_pct = round((1 - weight_actual / weight_if_legacy) * 100, 2)

    return {
        "witness_bytes": witness_b,
        "non_witness_bytes": non_witness,
        "total_bytes": total_bytes,
        "weight_actual": weight_actual,
        "weight_if_legacy": weight_if_legacy,
        "savings_pct": savings_pct,
    }


def _build_input(inp: TxInput, prevout: Prevout) -> dict:
    ptype_info = classify_output_script(prevout.script_pubkey)
    spend_type = classify_input(inp.script_sig, inp.witness, prevout.script_pubkey)

    vin: dict[str, Any] = {
        "txid": inp.txid,
        "vout": inp.vout,
        "sequence": inp.sequence,
        "script_sig_hex": inp.script_sig.hex(),
        "script_asm": disassemble(inp.script_sig),
        "witness": [w.hex() for w in inp.witness],
        "script_type": spend_type,
        "address": ptype_info.address,
        "prevout": {
            "value_sats": prevout.value_sats,
            "script_pubkey_hex": prevout.script_pubkey.hex(),
        },
        "relative_timelock": _relative_timelock(inp.sequence),
    }

    if spend_type in ("p2wsh", "p2sh-p2wsh") and inp.witness:
        witness_script = inp.witness[-1]
        vin["witness_script_asm"] = disassemble(witness_script)

    return vin


def _build_output(out: TxOutput) -> dict:
    info = classify_output_script(out.script_pubkey)
    vout: dict[str, Any] = {
        "n": out.index,
        "value_sats": out.value_sats,
        "script_pubkey_hex": out.script_pubkey.hex(),
        "script_asm": disassemble(out.script_pubkey),
        "script_type": info.script_type,
        "address": info.address,
    }

    if info.op_return is not None:
        vout["op_return_data_hex"] = info.op_return.data_hex
        vout["op_return_data_utf8"] = info.op_return.data_utf8
        vout["op_return_protocol"] = info.op_return.protocol

    return vout


def analyze(
    tx: RawTransaction,
    prevouts_raw: list[dict],
    network: str = "mainnet",
) -> dict:
    """Build the full JSON report for a transaction."""
    prevouts = _match_prevouts(tx, prevouts_raw)

    total_in = sum(p.value_sats for p in prevouts)
    total_out = sum(o.value_sats for o in tx.outputs)
    fee_sats = total_in - total_out

    if fee_sats < 0:
        raise ValueError(
            f"Outputs exceed inputs by {-fee_sats} sats — invalid transaction"
        )

    size_bytes, weight, vbytes = _compute_weight(tx)
    fee_rate = round(fee_sats / vbytes, 2) if vbytes else 0.0

    rbf = _is_rbf(tx.inputs)

    output_infos = [classify_output_script(o.script_pubkey) for o in tx.outputs]

    warnings = _compute_warnings(fee_sats, fee_rate, tx.outputs, output_infos, rbf)

    report: dict[str, Any] = {
        "ok": True,
        "network": network,
        "segwit": tx.segwit,
        "txid": tx.txid,
        "wtxid": tx.wtxid,
        "version": tx.version,
        "locktime": tx.locktime,
        "size_bytes": size_bytes,
        "weight": weight,
        "vbytes": vbytes,
        "total_input_sats": total_in,
        "total_output_sats": total_out,
        "fee_sats": fee_sats,
        "fee_rate_sat_vb": fee_rate,
        "rbf_signaling": rbf,
        "locktime_type": _locktime_type(tx.locktime),
        "locktime_value": tx.locktime,
        "segwit_savings": _segwit_savings(tx),
        "vin": [_build_input(inp, pv) for inp, pv in zip(tx.inputs, prevouts)],
        "vout": [_build_output(out) for out in tx.outputs],
        "warnings": warnings,
    }

    return report


def _match_prevouts(tx: RawTransaction, raw: list[dict]) -> list[Prevout]:
    """Match provided prevouts to transaction inputs by (txid, vout)."""
    by_key: dict[tuple[str, int], Prevout] = {}

    for item in raw:
        p = prevout_from_dict(item)
        key = (p.txid.lower(), p.vout)
        if key in by_key:
            raise ValueError(f"Duplicate prevout: txid={p.txid} vout={p.vout}")
        by_key[key] = p

    matched: list[Prevout] = []
    for inp in tx.inputs:
        key = (inp.txid.lower(), inp.vout)
        if key not in by_key:
            raise ValueError(
                f"Missing prevout for input: txid={inp.txid} vout={inp.vout}"
            )
        matched.append(by_key.pop(key))

    if by_key:
        extra = list(by_key.keys())
        raise ValueError(f"Extra prevouts not referenced by any input: {extra}")

    return matched
