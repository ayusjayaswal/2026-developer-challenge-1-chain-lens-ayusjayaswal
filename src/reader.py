"""
Low-level binary reader with a cursor.
All Bitcoin parsing flows through this.
"""

from __future__ import annotations
import struct


class ByteReader:
    """Stateful cursor over a bytes buffer."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    @property
    def pos(self) -> int:
        return self._pos

    @property
    def remaining(self) -> int:
        return len(self._data) - self._pos

    def at_end(self) -> bool:
        return self._pos >= len(self._data)

    def peek(self, n: int = 1) -> bytes:
        return self._data[self._pos : self._pos + n]

    def read(self, n: int) -> bytes:
        if self._pos + n > len(self._data):
            raise ValueError(
                f"Need {n} bytes at offset {self._pos}, only {self.remaining} remaining"
            )
        chunk = self._data[self._pos : self._pos + n]
        self._pos += n
        return chunk

    def read_all(self) -> bytes:
        return self.read(self.remaining)

    def u8(self) -> int:
        return struct.unpack_from("<B", self.read(1))[0]

    def u16(self) -> int:
        return struct.unpack_from("<H", self.read(2))[0]

    def u32(self) -> int:
        return struct.unpack_from("<I", self.read(4))[0]

    def i32(self) -> int:
        return struct.unpack_from("<i", self.read(4))[0]

    def u64(self) -> int:
        return struct.unpack_from("<Q", self.read(8))[0]

    def i64(self) -> int:
        return struct.unpack_from("<q", self.read(8))[0]

    def varint(self) -> int:
        """Read a Bitcoin CompactSize (varint)."""
        first = self.u8()
        if first < 0xFD:
            return first
        if first == 0xFD:
            return self.u16()
        if first == 0xFE:
            return self.u32()
        return self.u64()

    def var_bytes(self) -> bytes:
        """Read a length-prefixed byte string."""
        length = self.varint()
        return self.read(length)

    def hash32(self) -> bytes:
        """Read 32 raw bytes (txid / block hash)."""
        return self.read(32)

    def slice_from(self, start: int) -> bytes:
        """Return bytes[start:current_pos]."""
        return self._data[start : self._pos]

    def fork_at(self, offset: int, length: int) -> "ByteReader":
        """Return a sub-reader over a slice without moving this cursor."""
        return ByteReader(self._data[offset : offset + length])
