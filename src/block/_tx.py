"""Transaction parsing for blocks."""

import io
from typing import Tuple, List

from ._reader import Reader
from ._utils import sha256d, rev_hex, to_hex, classify_script


def parse_transaction(r: Reader) -> Tuple[dict, bytes, bytes]:
    """Parse one Bitcoin transaction (legacy or segwit)."""
    start = r.pos
    version = r.i32()

    is_segwit = False
    if r.peek(2) == b"\x00\x01":
        r.read(2)
        is_segwit = True

    in_count = r.compact_size()
    inputs = []
    for _ in range(in_count):
        txid_bytes = r.read(32)
        vout = r.u32()
        sig_len = r.compact_size()
        script_sig = r.read(sig_len)
        sequence = r.u32()
        inputs.append(
            {
                "txid": rev_hex(txid_bytes),
                "vout": vout,
                "script_sig_hex": to_hex(script_sig),
                "sequence": sequence,
            }
        )

    out_count = r.compact_size()
    outputs = []
    for _ in range(out_count):
        value = r.i64()
        spk_len = r.compact_size()
        script_pubkey = r.read(spk_len)
        outputs.append(
            {
                "value_sats": value,
                "script_pubkey_hex": to_hex(script_pubkey),
                "script_type": classify_script(script_pubkey),
            }
        )

    witnesses: List[List[str]] = []
    if is_segwit:
        for _ in range(in_count):
            items_count = r.compact_size()
            stack = []
            for _ in range(items_count):
                item_len = r.compact_size()
                item = r.read(item_len)
                stack.append(to_hex(item))
            witnesses.append(stack)

    locktime = r.u32()
    end = r.pos

    for i, w in enumerate(witnesses):
        inputs[i]["witness"] = w

    non_witness_raw = _build_non_witness(version, inputs, outputs, locktime)
    txid_bytes = sha256d(non_witness_raw)

    full_raw = r.data[start:end]
    wtxid_bytes = sha256d(full_raw)

    tx = {
        "txid": rev_hex(txid_bytes),
        "wtxid": rev_hex(wtxid_bytes),
        "version": version,
        "locktime": locktime,
        "_is_segwit": is_segwit,
        "vin": inputs,
        "vout": outputs,
    }
    return tx, txid_bytes, wtxid_bytes


def _build_non_witness(
    version: int, inputs: list, outputs: list, locktime: int
) -> bytes:
    from ._utils import write_compact_size

    buf = io.BytesIO()
    buf.write(version.to_bytes(4, "little", signed=True))
    buf.write(write_compact_size(len(inputs)))
    for inp in inputs:
        buf.write(bytes.fromhex(inp["txid"])[::-1])
        buf.write(inp["vout"].to_bytes(4, "little"))
        sig = bytes.fromhex(inp["script_sig_hex"])
        buf.write(write_compact_size(len(sig)))
        buf.write(sig)
        buf.write(inp["sequence"].to_bytes(4, "little"))
    buf.write(write_compact_size(len(outputs)))
    for out in outputs:
        buf.write(out["value_sats"].to_bytes(8, "little", signed=True))
        spk = bytes.fromhex(out["script_pubkey_hex"])
        buf.write(write_compact_size(len(spk)))
        buf.write(spk)
    buf.write(locktime.to_bytes(4, "little"))
    return buf.getvalue()


def compute_tx_weight(tx: dict) -> int:
    from ._utils import compact_size_len

    nw = 4
    nw += compact_size_len(len(tx["vin"]))
    for inp in tx["vin"]:
        nw += 32 + 4
        sig = bytes.fromhex(inp["script_sig_hex"])
        nw += compact_size_len(len(sig)) + len(sig)
        nw += 4
    nw += compact_size_len(len(tx["vout"]))
    for out in tx["vout"]:
        nw += 8
        spk = bytes.fromhex(out["script_pubkey_hex"])
        nw += compact_size_len(len(spk)) + len(spk)
    nw += 4

    witness_units = 0
    if tx.get("_is_segwit"):
        witness_units += 2
        for inp in tx["vin"]:
            stack = inp.get("witness", [])
            witness_units += compact_size_len(len(stack))
            for item in stack:
                item_bytes = bytes.fromhex(item)
                witness_units += compact_size_len(len(item_bytes)) + len(item_bytes)

    return nw * 4 + witness_units
