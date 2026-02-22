"""File reading utilities for blk*.dat and rev*.dat files."""

import struct
from typing import List, Tuple

from ._xor import xor_decrypt
from ._utils import sha256d, rev_hex


KNOWN_MAGICS = {
    b"\xf9\xbe\xb4\xd9",
    b"\x0b\x11\x09\x07",
    b"\x0a\x03\xcf\x40",
    b"\xfa\xbf\xb5\xda",
}


def _scan_records(data: bytes) -> List[Tuple[bytes, bytes]]:
    """Scan XOR-decrypted data for [magic(4)][size(4)][payload] records."""
    records = []
    pos = 0
    total = len(data)
    while pos < total:
        if data[pos : pos + 4] == b"\x00\x00\x00\x00":
            pos += 1
            continue
        if pos + 8 > total:
            break
        magic = data[pos : pos + 4]
        if magic not in KNOWN_MAGICS:
            pos += 1
            continue
        size = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
        end = pos + 8 + size
        if end > total:
            break
        payload = data[pos + 8 : end]
        records.append((magic, payload))
        pos = end
    return records


def read_blk_file(path: str, xor_key: bytes) -> List[bytes]:
    with open(path, "rb") as f:
        raw = f.read()
    decrypted = xor_decrypt(raw, xor_key)
    return [payload for (_, payload) in _scan_records(decrypted)]


def read_rev_file(path: str, xor_key: bytes) -> List[bytes]:
    """Parse rev*.dat records."""
    with open(path, "rb") as f:
        raw = f.read()
    decrypted = xor_decrypt(raw, xor_key)

    records = []
    pos = 0
    total = len(decrypted)
    while pos < total:
        if decrypted[pos : pos + 4] == b"\x00\x00\x00\x00":
            pos += 1
            continue
        if pos + 8 > total:
            break
        magic = decrypted[pos : pos + 4]
        if magic not in KNOWN_MAGICS:
            pos += 1
            continue
        size = struct.unpack("<I", decrypted[pos + 4 : pos + 8])[0]
        undo_start = pos + 8
        undo_end = undo_start + size
        checksum_end = undo_end + 32
        if checksum_end > total:
            break
        undo_data = decrypted[undo_start:undo_end]
        records.append(undo_data)
        pos = checksum_end
    return records
