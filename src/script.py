"""
Bitcoin script analysis.

Responsibilities:
  - Classify script_pubkey into a known type (or "unknown")
  - Derive addresses from scripts
  - Disassemble scripts to human-readable ASM
  - Classify input spend types
  - Decode OP_RETURN payloads
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Optional

from src.address import (
    p2pkh_address,
    p2sh_address,
    p2wpkh_address,
    p2wsh_address,
    p2tr_address,
)


OP_0 = 0x00
OP_RETURN = 0x6A
OP_DUP = 0x76
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_HASH160 = 0xA9
OP_CHECKSIG = 0xAC
OP_PUSHDATA1 = 0x4C
OP_PUSHDATA2 = 0x4D
OP_PUSHDATA4 = 0x4E
OP_1NEGATE = 0x4F
OP_1 = 0x51

_OPCODE_NAMES: dict[int, str] = {
    0x00: "OP_0",
    0x4F: "OP_1NEGATE",
    0x51: "OP_1",
    0x52: "OP_2",
    0x53: "OP_3",
    0x54: "OP_4",
    0x55: "OP_5",
    0x56: "OP_6",
    0x57: "OP_7",
    0x58: "OP_8",
    0x59: "OP_9",
    0x5A: "OP_10",
    0x5B: "OP_11",
    0x5C: "OP_12",
    0x5D: "OP_13",
    0x5E: "OP_14",
    0x5F: "OP_15",
    0x60: "OP_16",
    0x61: "OP_NOP",
    0x63: "OP_IF",
    0x64: "OP_NOTIF",
    0x67: "OP_ELSE",
    0x68: "OP_ENDIF",
    0x69: "OP_VERIFY",
    0x6A: "OP_RETURN",
    0x6B: "OP_TOALTSTACK",
    0x6C: "OP_FROMALTSTACK",
    0x6D: "OP_2DROP",
    0x6E: "OP_2DUP",
    0x6F: "OP_3DUP",
    0x70: "OP_2OVER",
    0x71: "OP_2ROT",
    0x72: "OP_2SWAP",
    0x73: "OP_IFDUP",
    0x74: "OP_DEPTH",
    0x75: "OP_DROP",
    0x76: "OP_DUP",
    0x77: "OP_NIP",
    0x78: "OP_OVER",
    0x79: "OP_PICK",
    0x7A: "OP_ROLL",
    0x7B: "OP_ROT",
    0x7C: "OP_SWAP",
    0x7D: "OP_TUCK",
    0x7E: "OP_CAT",
    0x7F: "OP_SUBSTR",
    0x80: "OP_LEFT",
    0x81: "OP_RIGHT",
    0x82: "OP_SIZE",
    0x83: "OP_INVERT",
    0x84: "OP_AND",
    0x85: "OP_OR",
    0x86: "OP_XOR",
    0x87: "OP_EQUAL",
    0x88: "OP_EQUALVERIFY",
    0x89: "OP_RESERVED1",
    0x8A: "OP_RESERVED2",
    0x8B: "OP_1ADD",
    0x8C: "OP_1SUB",
    0x8D: "OP_2MUL",
    0x8E: "OP_2DIV",
    0x8F: "OP_NEGATE",
    0x90: "OP_ABS",
    0x91: "OP_NOT",
    0x92: "OP_0NOTEQUAL",
    0x93: "OP_ADD",
    0x94: "OP_SUB",
    0x95: "OP_MUL",
    0x96: "OP_DIV",
    0x97: "OP_MOD",
    0x98: "OP_LSHIFT",
    0x99: "OP_RSHIFT",
    0x9A: "OP_BOOLAND",
    0x9B: "OP_BOOLOR",
    0x9C: "OP_NUMEQUAL",
    0x9D: "OP_NUMEQUALVERIFY",
    0x9E: "OP_NUMNOTEQUAL",
    0x9F: "OP_LESSTHAN",
    0xA0: "OP_GREATERTHAN",
    0xA1: "OP_LESSTHANOREQUAL",
    0xA2: "OP_GREATERTHANOREQUAL",
    0xA3: "OP_MIN",
    0xA4: "OP_MAX",
    0xA5: "OP_WITHIN",
    0xA6: "OP_RIPEMD160",
    0xA7: "OP_SHA1",
    0xA8: "OP_SHA256",
    0xA9: "OP_HASH160",
    0xAA: "OP_HASH256",
    0xAB: "OP_CODESEPARATOR",
    0xAC: "OP_CHECKSIG",
    0xAD: "OP_CHECKSIGVERIFY",
    0xAE: "OP_CHECKMULTISIG",
    0xAF: "OP_CHECKMULTISIGVERIFY",
    0xB0: "OP_NOP1",
    0xB1: "OP_CHECKLOCKTIMEVERIFY",
    0xB2: "OP_CHECKSEQUENCEVERIFY",
    0xB3: "OP_NOP4",
    0xB4: "OP_NOP5",
    0xB5: "OP_NOP6",
    0xB6: "OP_NOP7",
    0xB7: "OP_NOP8",
    0xB8: "OP_NOP9",
    0xB9: "OP_NOP10",
    0xBA: "OP_CHECKSIGADD",
}


def disassemble(script: bytes) -> str:
    """Return space-separated ASM tokens for a script byte string."""
    if not script:
        return ""
    tokens: list[str] = []
    i = 0
    while i < len(script):
        op = script[i]
        i += 1

        if op == OP_0:
            tokens.append("OP_0")

        elif 0x01 <= op <= 0x4B:
            n = op
            data = script[i : i + n]
            i += n
            tokens.append(f"OP_PUSHBYTES_{n} {data.hex()}")

        elif op == OP_PUSHDATA1:
            n = script[i]
            i += 1
            data = script[i : i + n]
            i += n
            tokens.append(f"OP_PUSHDATA1 {data.hex()}")

        elif op == OP_PUSHDATA2:
            n = int.from_bytes(script[i : i + 2], "little")
            i += 2
            data = script[i : i + n]
            i += n
            tokens.append(f"OP_PUSHDATA2 {data.hex()}")

        elif op == OP_PUSHDATA4:
            n = int.from_bytes(script[i : i + 4], "little")
            i += 4
            data = script[i : i + n]
            i += n
            tokens.append(f"OP_PUSHDATA4 {data.hex()}")

        elif op in _OPCODE_NAMES:
            tokens.append(_OPCODE_NAMES[op])

        else:
            tokens.append(f"OP_UNKNOWN_0x{op:02X}")

    return " ".join(tokens)


_KNOWN_PROTOCOLS: dict[str, str] = {
    "6f6d6e69": "omni",
    "0109f91102": "opentimestamps",
}


@dataclass
class OpReturnPayload:
    data_hex: str
    data_utf8: Optional[str]
    protocol: str


def decode_op_return(script: bytes) -> OpReturnPayload:
    """Concatenate all push data after OP_RETURN."""
    i = 1
    chunks: list[bytes] = []

    while i < len(script):
        op = script[i]
        i += 1

        if op == OP_0:
            chunks.append(b"")
        elif 0x01 <= op <= 0x4B:
            n = op
            chunks.append(script[i : i + n])
            i += n
        elif op == OP_PUSHDATA1:
            n = script[i]
            i += 1
            chunks.append(script[i : i + n])
            i += n
        elif op == OP_PUSHDATA2:
            n = int.from_bytes(script[i : i + 2], "little")
            i += 2
            chunks.append(script[i : i + n])
            i += n
        elif op == OP_PUSHDATA4:
            n = int.from_bytes(script[i : i + 4], "little")
            i += 4
            chunks.append(script[i : i + n])
            i += n

    raw = b"".join(chunks)
    data_hex = raw.hex()

    try:
        data_utf8: Optional[str] = raw.decode("utf-8")
    except UnicodeDecodeError:
        data_utf8 = None

    protocol = "unknown"
    for prefix, name in _KNOWN_PROTOCOLS.items():
        if data_hex.startswith(prefix):
            protocol = name
            break

    return OpReturnPayload(data_hex=data_hex, data_utf8=data_utf8, protocol=protocol)


@dataclass
class ScriptInfo:
    script_type: str
    address: Optional[str]
    op_return: Optional[OpReturnPayload] = None


def classify_output_script(script: bytes) -> ScriptInfo:
    """Classify a scriptPubKey and derive its address."""
    n = len(script)

    if (
        n == 25
        and script[0] == 0x76
        and script[1] == 0xA9
        and script[2] == 0x14
        and script[23] == 0x88
        and script[24] == 0xAC
    ):
        return ScriptInfo("p2pkh", p2pkh_address(script[3:23]))

    if n == 23 and script[0] == 0xA9 and script[1] == 0x14 and script[22] == 0x87:
        return ScriptInfo("p2sh", p2sh_address(script[2:22]))

    if n == 22 and script[0] == 0x00 and script[1] == 0x14:
        return ScriptInfo("p2wpkh", p2wpkh_address(script[2:]))

    if n == 34 and script[0] == 0x00 and script[1] == 0x20:
        return ScriptInfo("p2wsh", p2wsh_address(script[2:]))

    if n == 34 and script[0] == 0x51 and script[1] == 0x20:
        return ScriptInfo("p2tr", p2tr_address(script[2:]))

    if n >= 1 and script[0] == OP_RETURN:
        payload = decode_op_return(script)
        return ScriptInfo("op_return", None, op_return=payload)

    return ScriptInfo("unknown", None)


def classify_input(
    script_sig: bytes,
    witness: list[bytes],
    prevout_script: bytes,
) -> str:
    """Classify an input's spend type based on scriptSig, witness, and prevout script."""
    prevout_info = classify_output_script(prevout_script)
    ptype = prevout_info.script_type

    if ptype == "p2wpkh":
        return "p2wpkh"
    if ptype == "p2wsh":
        return "p2wsh"

    if ptype == "p2tr":
        items = list(witness)
        if len(items) >= 2 and items[-1][:1] == b"\x50":
            items = items[:-1]
        if len(items) == 1:
            return "p2tr_keypath"
        return "p2tr_scriptpath"

    if ptype == "p2sh" and script_sig:
        redeem = _last_push(script_sig)
        if redeem is not None:
            rinfo = classify_output_script(redeem)
            if rinfo.script_type == "p2wpkh":
                return "p2sh-p2wpkh"
            if rinfo.script_type == "p2wsh":
                return "p2sh-p2wsh"

    if ptype == "p2pkh":
        return "p2pkh"

    return "unknown"


def _last_push(script_sig: bytes) -> Optional[bytes]:
    """Extract the last pushed data item from a scriptSig."""
    i = 0
    last: Optional[bytes] = None
    while i < len(script_sig):
        op = script_sig[i]
        i += 1
        if 0x01 <= op <= 0x4B:
            last = script_sig[i : i + op]
            i += op
        elif op == OP_PUSHDATA1:
            n = script_sig[i]
            i += 1
            last = script_sig[i : i + n]
            i += n
        elif op == OP_PUSHDATA2:
            n = int.from_bytes(script_sig[i : i + 2], "little")
            i += 2
            last = script_sig[i : i + n]
            i += n
        elif op == OP_PUSHDATA4:
            n = int.from_bytes(script_sig[i : i + 4], "little")
            i += 4
            last = script_sig[i : i + n]
            i += n
    return last
