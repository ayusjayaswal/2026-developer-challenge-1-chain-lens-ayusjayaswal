"""
Bitcoin address encoding.

Supports:
  - Base58Check  (P2PKH, P2SH)
  - Bech32       (P2WPKH, P2WSH)
  - Bech32m      (P2TR)
"""

from __future__ import annotations
import hashlib

_BASE58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(payload: bytes) -> str:
    n = int.from_bytes(payload, "big")
    result = []
    while n:
        n, rem = divmod(n, 58)
        result.append(_BASE58_ALPHABET[rem])
    for byte in payload:
        if byte == 0:
            result.append(_BASE58_ALPHABET[0])
        else:
            break
    return bytes(reversed(result)).decode("ascii")


def base58check(payload: bytes) -> str:
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return _b58encode(payload + checksum)


def p2pkh_address(pubkey_hash: bytes) -> str:
    """Mainnet P2PKH: version byte 0x00."""
    return base58check(b"\x00" + pubkey_hash)


def p2sh_address(script_hash: bytes) -> str:
    """Mainnet P2SH: version byte 0x05."""
    return base58check(b"\x05" + script_hash)


_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_GENERATOR = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
_BECH32M_CONST = 0x2BC830A3


def _bech32_polymod(values: list[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= _BECH32_GENERATOR[i] if (top >> i) & 1 else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _bech32_create_checksum(hrp: str, data: list[int], *, bech32m: bool) -> list[int]:
    const = _BECH32M_CONST if bech32m else 1
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def _convertbits(data: bytes, frombits: int, tobits: int) -> list[int]:
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = ((acc << frombits) | value) & 0xFFFFFF
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def _bech32_encode(hrp: str, witver: int, witprog: bytes, *, bech32m: bool) -> str:
    data = [witver] + _convertbits(witprog, 8, 5)
    checksum = _bech32_create_checksum(hrp, data, bech32m=bech32m)
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in data + checksum)


def p2wpkh_address(pubkey_hash: bytes) -> str:
    """Mainnet P2WPKH (witness v0, 20-byte program)."""
    return _bech32_encode("bc", 0, pubkey_hash, bech32m=False)


def p2wsh_address(script_hash: bytes) -> str:
    """Mainnet P2WSH (witness v0, 32-byte program)."""
    return _bech32_encode("bc", 0, script_hash, bech32m=False)


def p2tr_address(x_only_pubkey: bytes) -> str:
    """Mainnet P2TR (witness v1, 32-byte x-only pubkey)."""
    return _bech32_encode("bc", 1, x_only_pubkey, bech32m=True)
