"""Minimal PE reader: headers, sections, and the CodeView (RSDS) PDB reference."""

from __future__ import annotations

import struct
from dataclasses import dataclass


@dataclass(frozen=True)
class Section:
    name: str
    vaddr: int
    vsize: int
    raw_ptr: int
    raw_size: int
    flags: int = 0


class PE:
    def __init__(self, data: bytes) -> None:
        if data[:2] != b"MZ":
            raise ValueError("not a PE file")
        self.data = data
        try:
            self._read_headers()
        except struct.error:
            raise ValueError("PE file cut short") from None

    def _read_headers(self) -> None:
        data = self.data
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe : pe + 4] != b"PE\0\0":
            raise ValueError("bad PE signature")
        self.machine, nsections, self.timestamp = struct.unpack_from("<HHI", data, pe + 4)
        opt_size = struct.unpack_from("<H", data, pe + 20)[0]
        opt = pe + 24
        self._pe32plus = struct.unpack_from("<H", data, opt)[0] == 0x20B
        self.image_size = struct.unpack_from("<I", data, opt + 56)[0]
        self._data_dirs = opt + (112 if self._pe32plus else 96)
        self.sections = []
        for i in range(nsections):
            s = opt + opt_size + i * 40
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, s + 8)
            name = data[s : s + 8].rstrip(b"\0").decode("ascii", "replace")
            flags = struct.unpack_from("<I", data, s + 36)[0]
            self.sections.append(Section(name, vaddr, vsize, raw_ptr, raw_size, flags))

    def code_sections(self) -> list[Section]:
        """Sections marked executable (.text, and PAGE/INIT in drivers)."""
        return [s for s in self.sections if s.flags & 0x20000000]

    def section(self, name: str) -> Section | None:
        return next((s for s in self.sections if s.name == name), None)

    def section_at(self, rva: int) -> Section | None:
        return next(
            (s for s in self.sections if s.vaddr <= rva < s.vaddr + max(s.vsize, 1)), None
        )

    def offset_of(self, rva: int) -> int | None:
        s = self.section_at(rva)
        if s is None or rva - s.vaddr >= s.raw_size:
            return None
        return s.raw_ptr + rva - s.vaddr

    def pdb_reference(self) -> tuple[str, str, int]:
        """Return (pdb_name, GUID as 32 hex digits, age) from the debug directory."""
        try:
            return self._pdb_reference()
        except struct.error:
            raise ValueError("damaged debug directory") from None

    def _pdb_reference(self) -> tuple[str, str, int]:
        rva, size = struct.unpack_from("<II", self.data, self._data_dirs + 6 * 8)
        start = self.offset_of(rva) if rva else None
        if start is None:
            raise ValueError("no debug directory")
        for entry in range(start, start + size, 28):
            kind, data_size, _, ptr = struct.unpack_from("<IIII", self.data, entry + 12)
            cv = self.data[ptr : ptr + data_size]
            if kind == 2 and cv[:4] == b"RSDS":
                d1, d2, d3 = struct.unpack_from("<IHH", cv, 4)
                guid = f"{d1:08X}{d2:04X}{d3:04X}{cv[12:20].hex().upper()}"
                age = struct.unpack_from("<I", cv, 20)[0]
                name = cv[24:].split(b"\0")[0].decode("utf-8", "replace")
                return name.replace("\\", "/").rsplit("/", 1)[-1], guid, age
        raise ValueError("no RSDS debug entry")

    def file_version(self) -> str | None:
        """FileVersion from the version resource, e.g. '10.0.20348.2700'; None without one."""
        try:
            return self._file_version()
        except struct.error:  # damaged resources
            return None

    def _file_version(self) -> str | None:
        root_rva = struct.unpack_from("<I", self.data, self._data_dirs + 2 * 8)[0]
        root = self.offset_of(root_rva) if root_rva else None
        if root is None:
            return None

        def child(directory: int, wanted: int | None) -> int | None:
            named, ids = struct.unpack_from("<HH", self.data, directory + 12)
            for i in range(named + ids):
                ident, target = struct.unpack_from("<II", self.data, directory + 16 + i * 8)
                if wanted is None or ident == wanted:
                    return target
            return None

        target = child(root, 16)  # RT_VERSION -> name -> language -> data entry
        for _ in range(2):
            if target is None or not target & 0x80000000:
                return None
            target = child(root + (target & 0x7FFFFFFF), None)
        if target is None or target & 0x80000000:
            return None
        rva, size = struct.unpack_from("<II", self.data, root + target)
        start = self.offset_of(rva)
        if start is None:
            return None
        fixed = self.data.find(b"\xBD\x04\xEF\xFE", start, start + size)
        if fixed == -1:
            return None
        ms, ls = struct.unpack_from("<II", self.data, fixed + 8)
        return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
