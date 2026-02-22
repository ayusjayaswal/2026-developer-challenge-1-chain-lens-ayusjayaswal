"""
Cryptographic primitives used throughout the analyzer.
"""

import hashlib


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash256(data: bytes) -> bytes:
    """Bitcoin's double-SHA256."""
    return sha256(sha256(data))


def hash160(data: bytes) -> bytes:
    """RIPEMD160(SHA256(data)) — used in P2PKH / P2SH / P2WPKH."""
    h = hashlib.new("ripemd160")
    h.update(sha256(data))
    return h.digest()


def txid_from_bytes(raw: bytes) -> str:
    """Standard display txid: double-SHA256, reversed, hex."""
    return hash256(raw)[::-1].hex()
