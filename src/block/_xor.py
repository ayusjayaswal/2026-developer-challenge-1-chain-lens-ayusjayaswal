"""XOR decryption utilities for Bitcoin Core blk*.dat files."""

import os


def load_xor_key(path: str) -> bytes:
    """Read xor.dat. Format: 1-byte length prefix, then that many key bytes."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) == 0:
        return b""
    key_len = data[0]
    if key_len == 0:
        return b""
    key = data[1 : 1 + key_len]
    if len(key) < key_len:
        raise ValueError(f"xor.dat truncated: expected {key_len} bytes, got {len(key)}")
    return key


def xor_decrypt(data: bytes, key: bytes, file_offset: int = 0) -> bytes:
    """XOR-decrypt data. Key cycles from the beginning of the file."""
    if not key or all(b == 0 for b in key):
        return data
    key_len = len(key)
    result = bytearray(len(data))
    for i, b in enumerate(data):
        result[i] = b ^ key[(file_offset + i) % key_len]
    return bytes(result)
