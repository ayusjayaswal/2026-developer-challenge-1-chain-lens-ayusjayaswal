"""Binary reader for block parsing."""

import struct


class Reader:
    def __init__(self, data: bytes, offset: int = 0):
        self.data = data
        self.pos = offset

    def read(self, n: int) -> bytes:
        end = self.pos + n
        if end > len(self.data):
            raise EOFError(
                f"Need {n} bytes at offset {self.pos}, "
                f"only {len(self.data) - self.pos} remain"
            )
        chunk = self.data[self.pos : end]
        self.pos = end
        return chunk

    def peek(self, n: int = 1) -> bytes:
        return self.data[self.pos : self.pos + n]

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def u8(self) -> int:
        return struct.unpack("<B", self.read(1))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.read(4))[0]

    def i32(self) -> int:
        return struct.unpack("<i", self.read(4))[0]

    def i64(self) -> int:
        return struct.unpack("<q", self.read(8))[0]

    def compact_size(self) -> int:
        """Standard Bitcoin P2P compact-size integer."""
        first = self.u8()
        if first < 0xFD:
            return first
        elif first == 0xFD:
            return struct.unpack("<H", self.read(2))[0]
        elif first == 0xFE:
            return struct.unpack("<I", self.read(4))[0]
        else:
            return struct.unpack("<Q", self.read(8))[0]

    def utxo_varint(self) -> int:
        """Bitcoin Core UTXO-style variable-length integer."""
        n = 0
        while True:
            b = self.u8()
            n = (n << 7) | (b & 0x7F)
            if b & 0x80:
                n += 1
            else:
                break
        return n
