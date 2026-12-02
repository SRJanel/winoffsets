"""Small files in Microsoft's formats, built for the tests: a PDB, a PE, and a stand-in for the network.

Nothing here is copied from a real file. The layouts follow the public
descriptions of the formats: LLVM's "The PDB File Format", the microsoft-pdb
repository and the PE/COFF specification. The tests in tests/live read real
files from Microsoft's symbol server.
"""

from __future__ import annotations

import shutil
import struct
import subprocess
import tempfile
import unittest
import unittest.mock
from pathlib import Path

import requests

MSF_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
ABSENT = 0xFFFF  # "no such stream" in a PDB
INTEGER = 0x23  # the type number of a 64-bit unsigned integer


def offline() -> None:
    """Call from setUpModule: a real request then fails instead of leaving the machine."""
    patch = unittest.mock.patch(
        "requests.adapters.HTTPAdapter.send",
        side_effect=AssertionError("an offline test tried to use the network"),
    )
    patch.start()
    unittest.addModuleCleanup(patch.stop)


# ── PDB ───────────────────────────────────────────────────────────────


def _ints(values) -> bytes:
    return struct.pack(f"<{len(values)}I", *values)


def msf(streams: list[bytes | None], page: int = 0x400) -> bytes:
    """A PDB container holding *streams*; None is a stream that was deleted."""
    pages: list[bytes] = [b""] * 3  # the header, then the two free-page maps

    def put(data: bytes) -> list[int]:
        numbers = []
        for at in range(0, len(data), page):
            numbers.append(len(pages))
            pages.append(data[at : at + page].ljust(page, b"\0"))
        return numbers

    where = [put(s or b"") for s in streams]
    directory = _ints([len(streams)] + [0xFFFFFFFF if s is None else len(s) for s in streams])
    directory += b"".join(_ints(numbers) for numbers in where)
    page_map = put(_ints(put(directory)))
    header = MSF_MAGIC + _ints([page, 1, len(pages), len(directory), 0]) + _ints(page_map)
    pages[0] = header.ljust(page, b"\0")
    pages[1] = pages[2] = b"\0" * page
    return b"".join(pages)


def _symbol(kind: int, data: bytes) -> bytes:
    body = struct.pack("<H", kind) + data
    body += b"\0" * (-(len(body) + 2) % 4)
    return struct.pack("<H", len(body)) + body


def public(name: str, section: int, offset: int) -> bytes:
    """The record of a public symbol (S_PUB32): a section number and an offset in it."""
    return _symbol(0x110E, struct.pack("<IIH", 2, offset, section) + name.encode() + b"\0")


def section_headers(addresses) -> bytes:
    return b"".join(
        struct.pack("<8sIIII12xI", b".sect", 0x1000, rva, 0x1000, 0x400, 0x60000020)
        for rva in addresses
    )


def dbi(symbols: int, sections: int, omap: int = ABSENT, original_sections: int = ABSENT) -> bytes:
    """The DBI stream. The reader takes one thing from it: where the other streams are."""
    # Six parts lie between the header and the list of streams. Their content is not read.
    modules, contributions, section_map, sources, type_servers, edit_and_continue = (
        b"M" * 24, b"C" * 12, b"S" * 20, b"F" * 8, b"", b"E" * 16)
    listed = [ABSENT] * 11
    listed[4], listed[5], listed[10] = omap, sections, original_sections
    streams = struct.pack("<11H", *listed)
    header = struct.pack("<iIIHHHHHH", -1, 19990903, 1, ABSENT, 0, ABSENT, 0, symbols, 0)
    header += struct.pack(
        "<8i", len(modules), len(contributions), len(section_map), len(sources),
        len(type_servers), 0, len(streams), len(edit_and_continue))
    header += struct.pack("<HHI", 0, 0x8664, 0)
    return (header + modules + contributions + section_map + sources + type_servers
            + edit_and_continue + streams)


def _padding(length: int) -> bytes:
    """The filler that brings a record or an entry of *length* bytes to a multiple of four."""
    return bytes(0xF0 + n for n in range(-length % 4, 0, -1))


def number(value: int) -> bytes:
    """A number as type records write it: two bytes, or a marker and a wider value."""
    if 0 <= value < 0x8000:
        return struct.pack("<H", value)
    if 0 <= value < 0x10000:
        return struct.pack("<HH", 0x8002, value)
    return struct.pack("<HI", 0x8004, value)


class Types:
    """The type records of a PDB. Each is known by its number, from 0x1000 on."""

    def __init__(self) -> None:
        self.records: list[bytes] = []

    def add(self, leaf: int, data: bytes) -> int:
        body = struct.pack("<H", leaf) + data
        body += _padding(len(body) + 2)
        self.records.append(struct.pack("<H", len(body)) + body)
        return 0x1000 + len(self.records) - 1

    def fields(self, *entries: bytes) -> int:
        """A list of fields (LF_FIELDLIST), which a structure then names."""
        return self.add(0x1203, b"".join(entries))

    def structure(self, name: str, fields: int, size: int, *, forward: bool = False,
                  leaf: int = 0x1505) -> int:
        """LF_STRUCTURE (0x1504 for a class); *forward* declares the name without its fields."""
        return self.add(leaf, struct.pack("<HHIII", 1, 0x80 if forward else 0, fields, 0, 0)
                        + number(size) + name.encode() + b"\0")

    def union(self, name: str, fields: int, size: int) -> int:
        return self.add(0x1506, struct.pack("<HHI", 1, 0, fields)
                        + number(size) + name.encode() + b"\0")

    def bitfield(self, position: int, length: int) -> int:
        return self.add(0x1205, struct.pack("<IBB", INTEGER, length, position))

    def stream(self) -> bytes:
        body = b"".join(self.records)
        header = struct.pack("<5IHHII", 20040203, 56, 0x1000, 0x1000 + len(self.records),
                             len(body), ABSENT, ABSENT, 4, 0x1000)
        return header.ljust(56, b"\0") + body


def _entry(data: bytes) -> bytes:
    return data + _padding(len(data))


def member(name: str, offset: int, kind: int = INTEGER) -> bytes:
    """LF_MEMBER: a data member at *offset*; *kind* is its type, a bitfield record for instance."""
    return _entry(struct.pack("<HHI", 0x150D, 3, kind) + number(offset) + name.encode() + b"\0")


def more(fields: int) -> bytes:
    """LF_INDEX: the list goes on in another record."""
    return struct.pack("<HHI", 0x1404, 0, fields)


def base_class(offset: int) -> bytes:
    return _entry(struct.pack("<HHI", 0x1400, 3, 0x1000) + number(offset))  # LF_BCLASS


def virtual_base(offset: int, index: int) -> bytes:
    return _entry(struct.pack("<HHII", 0x1401, 3, 0x1000, 0x1000)  # LF_VBCLASS
                  + number(offset) + number(index))


def method(name: str, introduces_virtual: bool = False) -> bytes:
    """LF_ONEMETHOD; one that introduces a virtual function carries four more bytes."""
    attributes = 3 | (4 << 2 if introduces_virtual else 0)
    slot = struct.pack("<I", 8) if introduces_virtual else b""
    return _entry(struct.pack("<HHI", 0x1511, attributes, 0x1000) + slot + name.encode() + b"\0")


def overloads(name: str) -> bytes:
    return _entry(struct.pack("<HHI", 0x150F, 2, 0x1000) + name.encode() + b"\0")  # LF_METHOD


def nested(name: str) -> bytes:
    return _entry(struct.pack("<HHI", 0x1510, 0, 0x1000) + name.encode() + b"\0")  # LF_NESTTYPE


def static(name: str) -> bytes:
    return _entry(struct.pack("<HHI", 0x150E, 3, INTEGER) + name.encode() + b"\0")  # LF_STMEMBER


def vtable() -> bytes:
    return struct.pack("<HHI", 0x1409, 0, 0x1000)  # LF_VFUNCTAB


def pdb(publics=(), types: Types | None = None, sections=(0x1000, 0x5000),
        omap=None, original_sections=(), page: int = 0x400) -> bytes:
    """A PDB with these public symbols, each (name, section number, offset), and these types.

    *sections* are the addresses of the sections of the image. With *omap*
    (pairs: address before, address after) the image was rearranged after
    the link, and the symbols are placed in *original_sections*.
    """
    symbols = _symbol(0x1125, b"\0" * 10 + b"elsewhere\0")  # another kind of record
    symbols += b"".join(public(*p) for p in publics)
    streams = [b"", b"info", (types or Types()).stream(), b"", None, symbols,
               section_headers(sections)]
    omap_at = original_at = ABSENT
    if omap is not None:
        omap_at, original_at = 7, 8
        streams += [b"".join(struct.pack("<II", *pair) for pair in omap),
                    section_headers(original_sections)]
    streams[3] = dbi(5, 6, omap_at, original_at)
    return msf(streams, page)


# ── PE ────────────────────────────────────────────────────────────────


def _raw(data: bytes) -> bytes:
    return data.ljust(-(-len(data) // 0x200) * 0x200, b"\0")


def _version_resource(version: str, at: int) -> bytes:
    """A resource section, placed at address *at*, whose only content is the file version."""
    a, b, c, d = (int(part) for part in version.split("."))
    fixed = struct.pack("<IIII", 0xFEEF04BD, 0x10000, a << 16 | b, c << 16 | d).ljust(52, b"\0")
    info = (struct.pack("<HHH", 92, 52, 0) + "VS_VERSION_INFO\0".encode("utf-16-le")
            + b"\0\0" + fixed)

    def folder(*entries: tuple[int, int]) -> bytes:
        return struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(entries)) + b"".join(
            struct.pack("<II", ident, target) for ident, target in entries)

    below = 0x80000000  # the entry leads to another folder
    return (folder((3, below | 32), (16, below | 48))  # root: icons, then the version (type 16)
            + folder()                                  # 32: no icon
            + folder((1, below | 72))                   # 48: the resource named 1
            + folder((0x409, 96))                       # 72: its English copy
            + struct.pack("<IIII", at + 112, len(info), 0, 0)  # 96: where the data is
            + info)                                     # 112


def pe(code: bytes = b"\xCC" * 16, *, timestamp: int = 0x2A, image_size: int = 0x4000,
       machine: int = 0x8664, pdb: tuple[str, str, int] | None = None,
       version: str | None = None) -> bytes:
    """An x64 image with *code* in its .text section, at address 0x1000.

    *pdb* is the PDB it names: (name or path, GUID as 32 hex digits, age).
    *version* is its file version, such as "10.0.19041.1".
    """
    sections = [(b".text", 0x1000, code, 0x60000020)]
    directories = [(0, 0)] * 16
    if pdb is not None:
        name, guid, age = pdb
        record = (b"RSDS" + struct.pack("<IHH", int(guid[:8], 16), int(guid[8:12], 16),
                                        int(guid[12:16], 16))
                  + bytes.fromhex(guid[16:]) + struct.pack("<I", age) + name.encode() + b"\0")
        at = 0x400 + len(_raw(code))  # where .rdata is in the file
        entry = struct.pack("<IIHHIIII", 0, timestamp, 0, 0, 2, len(record), 0x2000 + 28, at + 28)
        sections.append((b".rdata", 0x2000, entry + record, 0x40000040))
        directories[6] = (0x2000, 28)
    if version is not None:
        resources = _version_resource(version, 0x3000)
        sections.append((b".rsrc", 0x3000, resources, 0x40000040))
        directories[2] = (0x3000, len(resources))
    optional = bytearray(240)
    struct.pack_into("<H", optional, 0, 0x20B)
    struct.pack_into("<I", optional, 56, image_size)
    struct.pack_into("<I", optional, 108, 16)
    for i, (rva, size) in enumerate(directories):
        struct.pack_into("<II", optional, 112 + i * 8, rva, size)
    table, body, at = b"", b"", 0x400
    for name, rva, data, flags in sections:
        table += struct.pack("<8sIIII12xI", name, len(data), rva, len(_raw(data)), at, flags)
        body += _raw(data)
        at += len(_raw(data))
    dos = b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40)
    coff = b"PE\0\0" + struct.pack("<HHIIIHH", machine, len(sections), timestamp, 0, 0, 240, 0x22)
    return (dos + coff + bytes(optional) + table).ljust(0x400, b"\0") + body


# ── deltas ────────────────────────────────────────────────────────────


class _BitWriter:
    """Writes bits the way a delta header packs them: the inverse of delta._Bits."""

    def __init__(self):
        self.bits = [0, 0, 0]  # three padding bits

    def raw(self, value, count):
        self.bits += [(value >> i) & 1 for i in range(count)]

    def number(self, value):
        nibbles = max(1, (value.bit_length() + 3) // 4)
        self.bits += [0] * (nibbles - 1) + [1]
        self.raw(value, nibbles * 4)

    def buffer(self, data):
        self.number(len(data))
        self.bits += [0] * (-len(self.bits) % 8)
        for byte in data:
            self.raw(byte, 8)

    def bytes(self):
        bits = self.bits + [0] * (-len(self.bits) % 8)
        return bytes(
            sum(bit << i for i, bit in enumerate(bits[n : n + 8])) for n in range(0, len(bits), 8)
        )


def _image_facts(timestamp) -> bytes:
    """What a delta says of the image it produces: its base, a pointer, its timestamp."""
    facts = _BitWriter()
    facts.raw(0x180000000, 64)
    facts.raw(0, 32)
    facts.raw(timestamp, 32)
    facts.raw(0, 32)
    return facts.bytes()


def _target(head, target_size, digest, algorithm, file_types=0xF) -> None:
    for value in (file_types, 1, 0, target_size, algorithm):
        head.number(value)
    head.buffer(digest)


def pa30(timestamp, target_size, digest=b"\x11" * 16, algorithm=0x8003):
    """A PA30 delta, as far as its header goes: the timestamp and the size of the file
    it produces, and the hash of that file (*algorithm* 0x8003 is MD5)."""
    head = _BitWriter()
    _target(head, target_size, digest, algorithm)
    head.buffer(_image_facts(timestamp))
    return b"PA30" + b"\0" * 8 + head.bytes() + b"\0" * 16


def pa31(timestamp, target_size, digest=b"\x11" * 16, algorithm=0x8003, file_types=0xF):
    """The same in the PA31 form, where the description of the target is a block of its own."""
    target = _BitWriter()
    _target(target, target_size, digest, algorithm, file_types)
    head = _BitWriter()
    head.buffer(target.bytes())
    head.buffer(_image_facts(timestamp))
    return b"PA31" + b"\0" * 8 + head.bytes() + b"\0" * 16


# ── archives ──────────────────────────────────────────────────────────


def wim(files: dict[str, bytes]) -> bytes:
    """A WIM archive holding *files* (paths written with "/"), made by 7z.

    Update packages and installation images are archives inside archives; 7z
    reads them all, and WIM is the one of their formats it can also write.
    A test that needs an archive is skipped when 7z is not installed.
    """
    if shutil.which("7z") is None:
        raise unittest.SkipTest("7z is not installed")
    with tempfile.TemporaryDirectory() as tmp:
        content = Path(tmp) / "content"
        for name, data in files.items():
            target = content / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        subprocess.run(["7z", "a", "-twim", "../made.wim", "."], cwd=content,
                       capture_output=True, check=True)
        return (Path(tmp) / "made.wim").read_bytes()


def seven_zip(case: unittest.TestCase, installed: bool = True) -> None:
    """For a test that stands in for the reading of archives, or reads none: the tool
    finds 7z, or does not, whatever this machine has."""
    real = shutil.which
    patch = unittest.mock.patch.object(
        shutil, "which", lambda name, *a, **k: (
            ("/usr/bin/7z" if installed else None) if name == "7z" else real(name, *a, **k)))
    patch.start()
    case.addCleanup(patch.stop)


# ── the network ───────────────────────────────────────────────────────


class Reply:
    """What a server answered."""

    def __init__(self, body: bytes | str = b"", status: int = 200, headers: dict | None = None):
        self.content = body.encode() if isinstance(body, str) else body
        self.status_code = status
        self.headers = headers or {}

    @property
    def text(self) -> str:
        return self.content.decode()

    def iter_content(self, size: int):
        for at in range(0, len(self.content), size):
            yield self.content[at : at + size]

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code} Server Error")

    def __enter__(self) -> Reply:
        return self

    def __exit__(self, *_: object) -> None:
        pass


class Cut(Reply):
    """An answer whose connection drops once the body was sent."""

    def iter_content(self, size: int):
        yield from super().iter_content(size)
        raise requests.exceptions.ChunkedEncodingError("connection broken")


class Web:
    """Stands in for the network: a session that answers from a table.

    *pages* maps an address to the body to send, a Reply, an exception to
    raise, or a function called with (address, arguments of the request). An
    address that is not in the table gets *otherwise*, a 404 unless said.
    `asked` lists every request as (method, address).
    """

    def __init__(self, pages: dict | None = None, otherwise=None) -> None:
        self.pages = dict(pages or {})
        self.otherwise = Reply(status=404) if otherwise is None else otherwise
        self.asked: list[tuple[str, str]] = []

    def _answer(self, method: str, url: str, kwargs: dict) -> Reply:
        self.asked.append((method, url))
        found = self.pages.get(url, self.otherwise)
        if callable(found):
            found = found(url, kwargs)
        if isinstance(found, Exception):
            raise found
        return found if isinstance(found, Reply) else Reply(found)

    def get(self, url: str, **kwargs) -> Reply:
        return self._answer("GET", url, kwargs)

    def head(self, url: str, **kwargs) -> Reply:
        return self._answer("HEAD", url, kwargs)

    def post(self, url: str, **kwargs) -> Reply:
        return self._answer("POST", url, kwargs)
