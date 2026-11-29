"""Read the target PE timestamp and file size from a PA30/PA31 delta header.

Cumulative updates ship most files as deltas.  The header alone identifies
the file the delta produces, which is enough to locate it on the symbol server.
"""

from __future__ import annotations

import hashlib


class _Bits:
    """LSB-first bit reader."""

    def __init__(self, data: bytes) -> None:
        self.data, self.pos = data, 3  # three padding bits

    def bits(self, count: int) -> int:
        value = 0
        for i in range(count):
            bit = self.pos + i
            value |= ((self.data[bit >> 3] >> (bit & 7)) & 1) << i
        self.pos += count
        return value

    def number(self) -> int:
        nibbles = 1
        while not self.bits(1):
            nibbles += 1
        return self.bits(nibbles * 4)

    def buffer(self) -> bytes:
        size = self.number()
        start = (self.pos + 7) >> 3
        self.pos = (start + size) << 3
        return self.data[start : start + size]


def _header(bits: _Bits) -> tuple[int, int, int, bytes]:
    """Common header fields -> (file_type_set, target_size, hash algorithm, target hash)."""
    file_type_set = bits.number()
    bits.number()  # file type
    bits.number()  # flags
    target_size = bits.number()
    algorithm = bits.number()
    digest = bits.buffer()
    return file_type_set, target_size, algorithm, digest


def _timestamp(preprocess: bytes) -> int | None:
    if len(preprocess) < 17:
        return None
    bits = _Bits(preprocess)
    bits.bits(64)  # image base
    bits.bits(32)  # global pointer
    return bits.bits(32)


def target_of(delta: bytes) -> tuple[int, int] | None:
    """(PE timestamp, target file size) of the file a delta produces, or None."""
    start = 4 if delta[4:8] in (b"PA30", b"PA31") else 0  # optional CRC prefix
    magic = delta[start : start + 4]
    try:
        if magic == b"PA30":
            bits = _Bits(delta[start + 12 :])
            _, target_size, _, _ = _header(bits)
            timestamp = _timestamp(bits.buffer())
        elif magic == b"PA31":
            outer = _Bits(delta[start + 12 :])
            inner = _Bits(outer.buffer())
            file_type_set, target_size, _, _ = _header(inner)
            if file_type_set & 0x100:
                return None
            timestamp = _timestamp(outer.buffer())
        else:
            return None
    except IndexError:
        return None
    return (timestamp, target_size) if timestamp else None


_HASHES = {0x8003: "md5", 0x8004: "sha1", 0x800C: "sha256"}  # CryptoAPI ALG_IDs


def produces(delta: bytes, data: bytes) -> bool | None:
    """Whether *data* is exactly the file the delta produces.

    The header carries a hash of the target file.  None when the delta has no
    hash in a known algorithm.
    """
    start = 4 if delta[4:8] in (b"PA30", b"PA31") else 0
    magic = delta[start : start + 4]
    try:
        if magic == b"PA30":
            _, size, algorithm, digest = _header(_Bits(delta[start + 12 :]))
        elif magic == b"PA31":
            _, size, algorithm, digest = _header(_Bits(_Bits(delta[start + 12 :]).buffer()))
        else:
            return None
    except IndexError:
        return None
    name = _HASHES.get(algorithm)
    if name is None or not digest:
        return None
    return len(data) == size and hashlib.new(name, data).digest() == digest
