"""Read-only PDB 7.0 parser: public symbol RVAs and struct/union member offsets."""

from __future__ import annotations

import struct
from pathlib import Path

_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"

# CodeView leaf kinds
_LF_FIELDLIST, _LF_BITFIELD = 0x1203, 0x1205
_LF_CLASS, _LF_STRUCTURE, _LF_UNION = 0x1504, 0x1505, 0x1506
_NUMERIC = {
    0x8000: ("<b", 1), 0x8001: ("<h", 2), 0x8002: ("<H", 2), 0x8003: ("<i", 4),
    0x8004: ("<I", 4), 0x8009: ("<q", 8), 0x800A: ("<Q", 8),
}
# Field-list entries: bytes before the (optional) numeric leaf, numeric leaves, has name
_FIELD_LAYOUT = {
    0x1400: (8, 1, False),   # LF_BCLASS
    0x1401: (12, 2, False),  # LF_VBCLASS
    0x1402: (12, 2, False),  # LF_IVBCLASS
    0x1409: (8, 0, False),   # LF_VFUNCTAB
    0x1502: (4, 1, True),    # LF_ENUMERATE
    0x150D: (8, 1, True),    # LF_MEMBER
    0x150E: (8, 0, True),    # LF_STMEMBER
    0x150F: (8, 0, True),    # LF_METHOD
    0x1510: (8, 0, True),    # LF_NESTTYPE
    0x1512: (8, 0, True),    # LF_NESTTYPEEX
    0x1513: (8, 0, True),    # LF_MEMBERMODIFY
}


class Ambiguous(Exception):
    """A plain name matches several different public symbols."""


def plain_name(public: str) -> str | None:
    """Undecorated base name of an MSVC C++ public: '?g_x@Ns@@3HA' -> 'g_x'."""
    if not public.startswith("?") or public.startswith("??"):
        return None
    end = public.find("@", 1)
    return public[1:end] if end > 1 else None


def _numeric(data: bytes, pos: int) -> tuple[int, int]:
    value = struct.unpack_from("<H", data, pos)[0]
    if value < 0x8000:
        return value, pos + 2
    fmt, size = _NUMERIC[value]
    return struct.unpack_from(fmt, data, pos + 2)[0], pos + 2 + size


class PDB:
    def __init__(self, path: Path) -> None:
        self._f = open(path, "rb")
        try:
            if self._f.read(32) != _MAGIC:
                raise ValueError("not a PDB 7.0 file")
            self._page, _, _, dir_size, _ = struct.unpack("<5I", self._f.read(20))
            if not 0x200 <= self._page <= 0x10000 or self._page & (self._page - 1):
                raise ValueError(f"damaged PDB: page size {self._page:#x}")
            dir_pages = -(-dir_size // self._page)
            map_pages = struct.unpack(
                f"<{-(-dir_pages * 4 // self._page)}I",
                self._f.read(-(-dir_pages * 4 // self._page) * 4),
            )
            page_map = b"".join(self._read_page(p) for p in map_pages)
            directory = b"".join(
                self._read_page(p) for p in struct.unpack_from(f"<{dir_pages}I", page_map)
            )[:dir_size]
            count = struct.unpack_from("<I", directory)[0]
            sizes = [0 if s == 0xFFFFFFFF else s
                     for s in struct.unpack_from(f"<{count}I", directory, 4)]
            pos = 4 + count * 4
            self._streams: list[tuple[int, tuple[int, ...]]] = []
            for size in sizes:
                n = -(-size // self._page)
                self._streams.append((size, struct.unpack_from(f"<{n}I", directory, pos)))
                pos += n * 4
        except BaseException:
            self._f.close()
            raise
        self._publics: tuple[dict[str, int], dict[str, set[int]]] | None = None
        self._types: tuple[bytes, dict[int, tuple[int, int, int]], dict[str, int]] | None = None
        self._members: dict[str, dict[str, tuple[int, str | None]]] = {}

    def close(self) -> None:
        self._f.close()

    def __enter__(self) -> PDB:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _read_page(self, number: int) -> bytes:
        self._f.seek(number * self._page)
        return self._f.read(self._page)

    def _stream(self, index: int) -> bytes:
        if not 0 <= index < len(self._streams):
            return b""
        size, pages = self._streams[index]
        return b"".join(self._read_page(p) for p in pages)[:size]

    # ── public symbols ────────────────────────────────────────────────

    def _load_publics(self) -> tuple[dict[str, int], dict[str, set[int]]]:
        if self._publics is not None:
            return self._publics
        dbi = self._stream(3)
        if len(dbi) < 64:
            raise ValueError("PDB has no DBI stream")
        symrec = struct.unpack_from("<H", dbi, 20)[0]
        modi, contrib, secmap, srcinfo, tsmap, _, dbghdr, ec = struct.unpack_from(
            "<8i", dbi, 24
        )
        hdr = 64 + modi + contrib + secmap + srcinfo + tsmap + ec
        streams = struct.unpack_from(f"<{dbghdr // 2}H", dbi, hdr)
        omap_idx = streams[4] if len(streams) > 4 else 0xFFFF
        orig_idx = streams[10] if len(streams) > 10 else 0xFFFF
        translate = omap_idx != 0xFFFF and orig_idx != 0xFFFF
        sections_raw = self._stream(orig_idx if translate else streams[5])
        section_rvas = [
            struct.unpack_from("<I", sections_raw, i + 12)[0]
            for i in range(0, len(sections_raw) - 39, 40)
        ]
        omap = []
        if translate:
            raw = self._stream(omap_idx)
            omap = [struct.unpack_from("<II", raw, i) for i in range(0, len(raw) - 7, 8)]

        def to_rva(segment: int, offset: int) -> int | None:
            if not 0 < segment <= len(section_rvas):
                return None
            rva = section_rvas[segment - 1] + offset
            if not omap:
                return rva
            lo, hi = 0, len(omap) - 1
            while lo <= hi:
                mid = (lo + hi) // 2
                if omap[mid][0] <= rva:
                    lo = mid + 1
                else:
                    hi = mid - 1
            if hi < 0 or omap[hi][1] == 0:
                return None
            return omap[hi][1] + rva - omap[hi][0]

        exact: dict[str, int] = {}
        plain: dict[str, set[int]] = {}
        data = self._stream(symrec)
        pos = 0
        while pos + 4 <= len(data):
            length, kind = struct.unpack_from("<HH", data, pos)
            end = pos + 2 + length
            if length < 2:
                break
            if kind == 0x110E and pos + 14 < end:  # S_PUB32
                offset, segment = struct.unpack_from("<IH", data, pos + 8)
                nul = data.find(b"\0", pos + 14, end)
                name = data[pos + 14 : nul if nul != -1 else end].decode("utf-8", "replace")
                rva = to_rva(segment, offset)
                if rva is not None:
                    exact.setdefault(name, rva)
                    base = plain_name(name)
                    if base:
                        plain.setdefault(base, set()).add(rva)
            pos = end
        self._publics = (exact, plain)
        return self._publics

    def symbol(self, name: str) -> int | None:
        """RVA of a public symbol, by exact name or by undecorated C++ name.

        Raises ``Ambiguous`` when an undecorated name matches several symbols;
        list the full decorated name in offsets.toml to pick one.
        """
        exact, plain = self._load_publics()
        if name in exact:
            return exact[name]
        rvas = plain.get(name)
        if not rvas:
            return None
        if len(rvas) > 1:
            raise Ambiguous(f"{name} matches {len(rvas)} decorated symbols")
        return next(iter(rvas))

    # ── struct / union members ────────────────────────────────────────

    def _load_types(self) -> tuple[bytes, dict[int, tuple[int, int, int]], dict[str, int]]:
        if self._types is not None:
            return self._types
        tpi = self._stream(2)
        if len(tpi) < 56:
            raise ValueError("PDB has no type information")
        header_size, first, last = struct.unpack_from("<III", tpi, 4)
        records: dict[int, tuple[int, int, int]] = {}  # index -> (leaf, start, end)
        structs: dict[str, int] = {}  # name -> field list type index
        sizes: dict[str, int] = {}
        pos, index = header_size, first
        while index < last and pos + 4 <= len(tpi):
            length, leaf = struct.unpack_from("<HH", tpi, pos)
            start, end = pos + 4, pos + 2 + length
            if leaf in (_LF_FIELDLIST, _LF_BITFIELD):
                records[index] = (leaf, start, end)
            elif leaf in (_LF_CLASS, _LF_STRUCTURE, _LF_UNION):
                props, fields = struct.unpack_from("<HI", tpi, start + 2)
                if not props & 0x80:  # skip forward references
                    size, name_pos = _numeric(tpi, start + (8 if leaf == _LF_UNION else 16))
                    name = tpi[name_pos : tpi.index(b"\0", name_pos)].decode("utf-8", "replace")
                    # A name can be defined more than once (e.g. a truncated _KPCR);
                    # the largest definition is the complete one.
                    if size >= sizes.get(name, -1):
                        sizes[name], structs[name] = size, fields
            pos, index = end, index + 1
        self._types = (tpi, records, structs)
        return self._types

    def _walk(self, field_list: int, out: dict[str, tuple[int, str | None]]) -> None:
        tpi, records, _ = self._load_types()
        if field_list not in records or records[field_list][0] != _LF_FIELDLIST:
            return
        _, pos, end = records[field_list]
        while pos + 4 <= end:
            kind = struct.unpack_from("<H", tpi, pos)[0]
            if kind == 0x1404:  # LF_INDEX: continued in another field list
                self._walk(struct.unpack_from("<I", tpi, pos + 4)[0], out)
                pos += 8
            elif kind == 0x1511:  # LF_ONEMETHOD
                attrs = struct.unpack_from("<H", tpi, pos + 2)[0]
                pos += 12 if (attrs >> 2) & 7 in (4, 6) else 8
                pos = tpi.index(b"\0", pos) + 1
            elif kind in _FIELD_LAYOUT:
                fixed, numerics, has_name = _FIELD_LAYOUT[kind]
                type_index = struct.unpack_from("<I", tpi, pos + 4)[0]
                cursor, value = pos + fixed, 0
                for _ in range(numerics):
                    value, cursor = _numeric(tpi, cursor)
                if has_name:
                    nul = tpi.index(b"\0", cursor)
                    if kind == 0x150D:  # LF_MEMBER
                        name = tpi[cursor:nul].decode("utf-8", "replace")
                        bits = None
                        if records.get(type_index, (0,))[0] == _LF_BITFIELD:
                            length, position = struct.unpack_from(
                                "<BB", tpi, records[type_index][1] + 4
                            )
                            bits = f"{position}:{length}"
                        out.setdefault(name, (value, bits))
                    cursor = nul + 1
                pos = cursor
            else:
                raise ValueError(f"unknown field-list entry {kind:#x}")
            while pos < end and tpi[pos] >= 0xF0:  # alignment padding
                pos += 1

    def members(self, struct_name: str) -> dict[str, tuple[int, str | None]] | None:
        """``{member: (byte offset, 'bit position:length' or None)}``; None if unknown."""
        if struct_name not in self._members:
            _, _, structs = self._load_types()
            if struct_name not in structs:
                return None
            out: dict[str, tuple[int, str | None]] = {}
            self._walk(structs[struct_name], out)
            self._members[struct_name] = out
        return self._members[struct_name]
