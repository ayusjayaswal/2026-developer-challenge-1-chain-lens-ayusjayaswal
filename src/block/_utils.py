"""Utility functions for block parsing."""

import hashlib
import struct
from typing import List, Optional


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def rev_hex(b: bytes) -> str:
    return b[::-1].hex()


def to_hex(b: bytes) -> str:
    return b.hex()


def write_compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    elif n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    elif n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def compact_size_len(n: int) -> int:
    if n < 0xFD:
        return 1
    elif n <= 0xFFFF:
        return 3
    elif n <= 0xFFFFFFFF:
        return 5
    return 9


def decompress_amount(x: int) -> int:
    if x == 0:
        return 0
    x -= 1
    e = x % 10
    x //= 10
    if e < 9:
        d = (x % 9) + 1
        x //= 9
        n = x * 10 + d
    else:
        n = x + 1
    while e > 0:
        n *= 10
        e -= 1
    return n


def decompress_script(r) -> bytes:
    script_type = r.utxo_varint()
    if script_type == 0x00:
        h = r.read(20)
        return bytes([0x76, 0xA9, 0x14]) + h + bytes([0x88, 0xAC])
    elif script_type == 0x01:
        h = r.read(20)
        return bytes([0xA9, 0x14]) + h + bytes([0x87])
    elif script_type in (0x02, 0x03):
        x = r.read(32)
        pubkey = bytes([script_type]) + x
        return bytes([0x21]) + pubkey + bytes([0xAC])
    elif script_type in (0x04, 0x05):
        x_bytes = r.read(32)
        compressed_prefix = 0x02 if script_type == 0x04 else 0x03
        try:
            uncompressed = _decompress_pubkey(x_bytes, compressed_prefix)
            return bytes([0x41]) + uncompressed + bytes([0xAC])
        except Exception:
            compressed = bytes([compressed_prefix]) + x_bytes
            return bytes([0x21]) + compressed + bytes([0xAC])
    else:
        length = script_type - 6
        return r.read(length)


def _decompress_pubkey(x_bytes: bytes, prefix: int) -> bytes:
    P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    x = int.from_bytes(x_bytes, "big")
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (prefix == 0x02 and y % 2 != 0) or (prefix == 0x03 and y % 2 == 0):
        y = P - y
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def classify_script(script: bytes) -> str:
    n = len(script)
    if n == 0:
        return "unknown"
    if (
        n == 25
        and script[0] == 0x76
        and script[1] == 0xA9
        and script[2] == 0x14
        and script[-2] == 0x88
        and script[-1] == 0xAC
    ):
        return "p2pkh"
    if n == 23 and script[0] == 0xA9 and script[1] == 0x14 and script[-1] == 0x87:
        return "p2sh"
    if n == 22 and script[0] == 0x00 and script[1] == 0x14:
        return "p2wpkh"
    if n == 34 and script[0] == 0x00 and script[1] == 0x20:
        return "p2wsh"
    if n == 34 and script[0] == 0x51 and script[1] == 0x20:
        return "p2tr"
    if n == 35 and script[0] == 0x21 and script[-1] == 0xAC:
        return "p2pk"
    if n == 67 and script[0] == 0x41 and script[-1] == 0xAC:
        return "p2pk"
    if script[0] == 0x6A:
        return "op_return"
    return "unknown"


def compute_merkle_root(txids: List[bytes]) -> bytes:
    if not txids:
        return b"\x00" * 32
    hashes = list(txids)
    while len(hashes) > 1:
        if len(hashes) % 2 == 1:
            hashes.append(hashes[-1])
        hashes = [sha256d(hashes[i] + hashes[i + 1]) for i in range(0, len(hashes), 2)]
    return hashes[0]


def decode_bip34_height(script_sig_hex: str) -> Optional[int]:
    try:
        script = bytes.fromhex(script_sig_hex)
        if len(script) < 2:
            return None
        push_len = script[0]
        if push_len == 0 or push_len > 5:
            return None
        height_bytes = script[1 : 1 + push_len]
        if len(height_bytes) < push_len:
            return None
        return int.from_bytes(height_bytes, "little")
    except Exception:
        return None
