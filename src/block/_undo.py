"""Block undo data parsing."""

from typing import List

from ._reader import Reader
from ._utils import decompress_amount, decompress_script, classify_script, to_hex


def parse_block_undo(data: bytes) -> List[List[dict]]:
    """Parse a CBlockUndo record."""
    r = Reader(data)
    num_tx = r.compact_size()
    tx_undos = []
    for _ in range(num_tx):
        num_inputs = r.compact_size()
        input_undos = []
        for _ in range(num_inputs):
            code = r.utxo_varint()
            height = code >> 1
            is_coinbase_output = bool(code & 1)
            if height > 0:
                _tx_version = r.utxo_varint()
            amount_compressed = r.utxo_varint()
            amount = decompress_amount(amount_compressed)
            script = decompress_script(r)
            input_undos.append(
                {
                    "height": height,
                    "is_coinbase_output": is_coinbase_output,
                    "script_pubkey_hex": to_hex(script),
                    "script_type": classify_script(script),
                    "value_sats": amount,
                }
            )
        tx_undos.append(input_undos)
    return tx_undos
