"""
Raw Bitcoin transaction parser.

Produces a plain dataclass tree; no business logic here.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional

from src.reader import ByteReader
from src.crypto import hash256


@dataclass
class TxInput:
    txid: str
    vout: int
    script_sig: bytes
    sequence: int
    witness: list[bytes] = field(default_factory=list)


@dataclass
class TxOutput:
    index: int
    value_sats: int
    script_pubkey: bytes


@dataclass
class RawTransaction:
    version: int
    inputs: list[TxInput]
    outputs: list[TxOutput]
    locktime: int
    segwit: bool
    _raw_full: bytes = field(repr=False)
    _raw_no_witness: bytes = field(repr=False)

    @property
    def txid(self) -> str:
        return hash256(self._raw_no_witness)[::-1].hex()

    @property
    def wtxid(self) -> Optional[str]:
        if not self.segwit:
            return None
        return hash256(self._raw_full)[::-1].hex()


_SEGWIT_MARKER = 0x00
_SEGWIT_FLAG = 0x01


def parse_transaction(raw: bytes) -> RawTransaction:
    """Parse raw transaction bytes into a RawTransaction."""
    r = ByteReader(raw)
    version = r.i32()

    segwit = False
    if r.remaining >= 2 and r.peek(2) == bytes([_SEGWIT_MARKER, _SEGWIT_FLAG]):
        r.read(2)
        segwit = True

    inputs = _parse_inputs(r)
    outputs = _parse_outputs(r)

    if segwit:
        _parse_witness(r, inputs)

    locktime = r.u32()

    if not r.at_end():
        raise ValueError(f"Trailing bytes after transaction: {r.remaining} bytes left")

    raw_no_witness = _serialize_no_witness(version, inputs, outputs, locktime)

    return RawTransaction(
        version=version,
        inputs=inputs,
        outputs=outputs,
        locktime=locktime,
        segwit=segwit,
        _raw_full=raw,
        _raw_no_witness=raw_no_witness,
    )


def parse_transaction_hex(hex_str: str) -> RawTransaction:
    try:
        raw = bytes.fromhex(hex_str)
    except ValueError as exc:
        raise ValueError(f"Invalid hex string: {exc}") from exc
    return parse_transaction(raw)


def parse_transaction_from_reader(r: ByteReader) -> RawTransaction:
    """Parse one transaction from a shared ByteReader, advancing its cursor."""
    start = r.pos
    version = r.i32()

    segwit = False
    if r.remaining >= 2 and r.peek(2) == bytes([_SEGWIT_MARKER, _SEGWIT_FLAG]):
        r.read(2)
        segwit = True

    inputs = _parse_inputs(r)
    outputs = _parse_outputs(r)

    if segwit:
        _parse_witness(r, inputs)

    locktime = r.u32()

    raw_full = r.slice_from(start)
    raw_no_witness = _serialize_no_witness(version, inputs, outputs, locktime)

    return RawTransaction(
        version=version,
        inputs=inputs,
        outputs=outputs,
        locktime=locktime,
        segwit=segwit,
        _raw_full=raw_full,
        _raw_no_witness=raw_no_witness,
    )


def _parse_inputs(r: ByteReader) -> list[TxInput]:
    count = r.varint()
    inputs: list[TxInput] = []
    for _ in range(count):
        txid_raw = r.hash32()
        txid_disp = txid_raw[::-1].hex()
        vout = r.u32()
        script_sig = r.var_bytes()
        sequence = r.u32()
        inputs.append(
            TxInput(txid=txid_disp, vout=vout, script_sig=script_sig, sequence=sequence)
        )
    return inputs


def _parse_outputs(r: ByteReader) -> list[TxOutput]:
    count = r.varint()
    outputs: list[TxOutput] = []
    for idx in range(count):
        value = r.i64()
        script = r.var_bytes()
        outputs.append(TxOutput(index=idx, value_sats=value, script_pubkey=script))
    return outputs


def _parse_witness(r: ByteReader, inputs: list[TxInput]) -> None:
    for inp in inputs:
        item_count = r.varint()
        inp.witness = [r.var_bytes() for _ in range(item_count)]


def _encode_varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def _encode_var_bytes(data: bytes) -> bytes:
    return _encode_varint(len(data)) + data


def _serialize_no_witness(
    version: int,
    inputs: list[TxInput],
    outputs: list[TxOutput],
    locktime: int,
) -> bytes:
    """Serialize transaction WITHOUT witness data (for txid computation)."""
    parts: list[bytes] = []
    parts.append(version.to_bytes(4, "little", signed=True))

    parts.append(_encode_varint(len(inputs)))
    for inp in inputs:
        parts.append(bytes.fromhex(inp.txid)[::-1])
        parts.append(inp.vout.to_bytes(4, "little"))
        parts.append(_encode_var_bytes(inp.script_sig))
        parts.append(inp.sequence.to_bytes(4, "little"))

    parts.append(_encode_varint(len(outputs)))
    for out in outputs:
        parts.append(out.value_sats.to_bytes(8, "little", signed=True))
        parts.append(_encode_var_bytes(out.script_pubkey))

    parts.append(locktime.to_bytes(4, "little"))
    return b"".join(parts)
