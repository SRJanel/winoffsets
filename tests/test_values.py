"""Offline tests for where the values are made: the PDB reader, the PE reader,
the resolver and the cache of the symbol server. The files are built by builders.py."""

import hashlib
import os
import shutil
import struct
import subprocess
import tempfile
import time
import unittest
import unittest.mock
from dataclasses import replace
from pathlib import Path

import requests

import builders
from winoffsets import resolve, symsrv
from winoffsets.config import load
from winoffsets.db import DB
from winoffsets.pdb import PDB, Ambiguous
from winoffsets.pe import PE
from winoffsets.symsrv import NotAvailable, Store


def setUpModule():
    builders.offline()


class PdbTests(unittest.TestCase):
    def open(self, data: bytes) -> PDB:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "demo.pdb"
        path.write_bytes(data)
        pdb = PDB(path)
        self.addCleanup(pdb.close)
        return pdb

    def test_a_symbol_is_at_the_address_of_its_section_plus_its_offset(self):
        pdb = self.open(builders.pdb([("PsActiveProcessHead", 2, 0x40), ("NtBuildNumber", 1, 0)]))
        self.assertEqual(pdb.symbol("PsActiveProcessHead"), 0x5040)
        self.assertEqual(pdb.symbol("NtBuildNumber"), 0x1000)
        self.assertIsNone(pdb.symbol("NoSuchSymbol"))

    def test_a_symbol_outside_the_sections_is_left_out(self):
        pdb = self.open(builders.pdb([("Absolute", 0, 0x40), ("Beyond", 3, 0x40), ("Kept", 2, 0)]))
        self.assertIsNone(pdb.symbol("Absolute"))
        self.assertIsNone(pdb.symbol("Beyond"))
        self.assertEqual(pdb.symbol("Kept"), 0x5000)

    def test_a_cpp_symbol_is_found_by_its_plain_name_or_its_decorated_one(self):
        pdb = self.open(builders.pdb([
            ("?g_x@Ns@@3HA", 1, 0x10),
            ("?Query@CDefPolicy@@UEAAJPEAH@Z", 1, 0x20), ("?Query@CSLQuery@@SAJXZ", 1, 0x30),
            ("?Same@A@@3HA", 2, 8), ("?Same@B@@3HA", 2, 8),
        ]))
        self.assertEqual(pdb.symbol("g_x"), 0x1010)
        self.assertEqual(pdb.symbol("?g_x@Ns@@3HA"), 0x1010)
        with self.assertRaisesRegex(Ambiguous, "Query matches 2 decorated symbols"):
            pdb.symbol("Query")
        self.assertEqual(pdb.symbol("?Query@CSLQuery@@SAJXZ"), 0x1030)  # the full name picks one
        self.assertEqual(pdb.symbol("Same"), 0x5008)  # two names for one address: no doubt

    def test_addresses_follow_the_omap_of_an_image_rearranged_after_the_link(self):
        pdb = self.open(builders.pdb(
            [("Moved", 1, 0x10), ("OnAnEntry", 1, 0x1000), ("Later", 1, 0x1004),
             ("Removed", 1, 0x810), ("Before", 1, 0)],
            sections=(0x1000,), original_sections=(0x2000,),
            omap=[(0x2008, 0x6000), (0x2800, 0), (0x3000, 0x9000)],
        ))
        self.assertEqual(pdb.symbol("Moved"), 0x6008)  # 0x2010 is 8 bytes after 0x2008
        self.assertEqual(pdb.symbol("OnAnEntry"), 0x9000)
        self.assertEqual(pdb.symbol("Later"), 0x9004)
        self.assertIsNone(pdb.symbol("Removed"))  # that code is not in the image any more
        self.assertIsNone(pdb.symbol("Before"))  # before the first entry of the map

    def test_streams_and_their_directory_may_span_many_pages(self):
        many = [(f"Symbol{i:04}", 1, i * 8) for i in range(3000)]
        data = builders.pdb(many, page=0x200)
        pages_of_the_directory = struct.unpack_from("<I", data, 44)[0] // 0x200 + 1
        self.assertGreater(pages_of_the_directory, 1)
        pdb = self.open(data)
        self.assertEqual(pdb.symbol("Symbol0000"), 0x1000)
        self.assertEqual(pdb.symbol("Symbol2999"), 0x1000 + 2999 * 8)

    def test_members_of_a_structure_with_their_offsets_and_bits(self):
        types = builders.Types()
        flag = types.bitfield(position=3, length=2)
        rest = types.fields(builders.member("Late", 0x12345), builders.member("Flag", 0x10, flag))
        first = types.fields(builders.member("First", 0), builders.member("Member", 8),
                             builders.member("Far", 0x9000), builders.more(rest))
        types.structure("_S", first, 0x12350)
        types.union("_U", types.fields(builders.member("AsLong", 0),
                                       builders.member("AsPointer", 0)), 8)
        pdb = self.open(builders.pdb(types=types))
        self.assertEqual(pdb.members("_S"), {
            "First": (0, None), "Member": (8, None), "Far": (0x9000, None),
            "Late": (0x12345, None), "Flag": (0x10, "3:2"),  # the list goes on in a second record
        })
        self.assertEqual(pdb.members("_U"), {"AsLong": (0, None), "AsPointer": (0, None)})
        self.assertIsNone(pdb.members("_NoSuchStructure"))

    def test_a_class_gives_its_data_members_and_nothing_else(self):
        types = builders.Types()
        types.structure("CThing", types.fields(
            builders.base_class(0), builders.vtable(), builders.method("Run"),
            builders.method("Start", introduces_virtual=True), builders.overloads("Stop"),
            builders.nested("Inner"), builders.static("s_count"), builders.virtual_base(8, 1),
            builders.member("m_value", 0x18),
        ), 0x20, leaf=0x1504)
        self.assertEqual(self.open(builders.pdb(types=types)).members("CThing"),
                         {"m_value": (0x18, None)})

    def test_a_bare_declaration_or_a_shorter_copy_does_not_hide_the_structure(self):
        for order in ("short then whole", "whole then short"):
            types = builders.Types()
            short = types.fields(builders.member("Self", 0x18))
            whole = types.fields(builders.member("Self", 0x18), builders.member("Prcb", 0x180))
            types.structure("_KPCR", 0, 0, forward=True)
            for fields, size in ((short, 0x20), (whole, 0x200))[:: 1 if order[0] == "s" else -1]:
                types.structure("_KPCR", fields, size)
            types.structure("_KPCR", 0, 0, forward=True)
            types.structure("_ONLY_DECLARED", 0, 0, forward=True)
            pdb = self.open(builders.pdb(types=types))
            self.assertEqual(pdb.members("_KPCR"),
                             {"Self": (0x18, None), "Prcb": (0x180, None)}, order)
            self.assertIsNone(pdb.members("_ONLY_DECLARED"))

    def test_what_is_not_a_pdb_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "demo.pdb"
            path.write_bytes(b"MZ" + b"\0" * 200)
            with self.assertRaisesRegex(ValueError, "not a PDB 7.0 file"):
                PDB(path)
            path.write_bytes(builders.MSF_MAGIC + b"\0" * 200)  # the right start, then nothing
            with self.assertRaisesRegex(ValueError, "damaged PDB: page size 0x0"):
                PDB(path)
        for streams in ([b""], [b"", b"info", b"", b""]):  # no symbols, no types
            pdb = self.open(builders.msf(streams))
            with self.assertRaisesRegex(ValueError, "no DBI stream"):
                pdb.symbol("Anything")
            with self.assertRaisesRegex(ValueError, "no type information"):
                pdb.members("_S")

    def test_a_field_the_reader_does_not_know_stops_it_instead_of_misplacing_the_rest(self):
        types = builders.Types()
        types.structure("_S", types.fields(builders.member("Before", 0),
                                           struct.pack("<HHI", 0x1234, 0, 0),
                                           builders.member("After", 8)), 0x10)
        with self.assertRaisesRegex(ValueError, "unknown field-list entry 0x1234"):
            self.open(builders.pdb(types=types)).members("_S")


class PeTests(unittest.TestCase):
    GUID = "0123456789ABCDEF0123456789ABCDEF"

    def test_headers_and_sections(self):
        image = PE(builders.pe(b"\x90" * 40, timestamp=0x5A820AF0, image_size=0x9000))
        self.assertEqual((image.machine, image.timestamp, image.image_size),
                         (0x8664, 0x5A820AF0, 0x9000))
        self.assertEqual([s.name for s in image.code_sections()], [".text"])
        self.assertEqual(image.section(".text").vaddr, 0x1000)
        self.assertIsNone(image.section(".data"))
        self.assertEqual(image.offset_of(0x1004), 0x404)
        self.assertIsNone(image.offset_of(0x1000 + 40))  # the first byte after the section
        self.assertIsNone(image.offset_of(0x8000))

    def test_the_pdb_a_file_names(self):
        image = PE(builders.pe(pdb=("d:\\os\\obj\\amd64fre\\demo.pdb", self.GUID, 3)))
        self.assertEqual(image.pdb_reference(), ("demo.pdb", self.GUID, 3))  # without the folder
        with self.assertRaisesRegex(ValueError, "no debug directory"):
            PE(builders.pe()).pdb_reference()

    def test_the_version_is_read_from_the_resources(self):
        both = PE(builders.pe(pdb=("demo.pdb", self.GUID, 1), version="10.0.19041.5965"))
        self.assertEqual(both.file_version(), "10.0.19041.5965")
        self.assertEqual([s.name for s in both.sections], [".text", ".rdata", ".rsrc"])
        self.assertIsNone(PE(builders.pe()).file_version())

    def test_what_is_not_an_image_is_refused(self):
        with self.assertRaisesRegex(ValueError, "not a PE file"):
            PE(b"PA30" + b"\0" * 100)
        with self.assertRaisesRegex(ValueError, "bad PE signature"):
            PE(b"MZ" + b"\0" * 200)
        for cut in (2, 0x44, 0x90):  # in the first header, in the second, before the sections
            with self.assertRaisesRegex(ValueError, "PE file cut short"):
                PE(builders.pe()[:cut])

    def test_damaged_directories_are_said_or_give_nothing(self):
        image = bytearray(builders.pe(pdb=("demo.pdb", self.GUID, 1), version="10.0.19041.1"))
        whole = PE(bytes(image))
        debug, resources = whole.offset_of(0x2000), whole.offset_of(0x3000)
        image[debug + 24 : debug + 28] = b"\xFF\xFF\xFF\x7F"  # the record is far outside the file
        with self.assertRaisesRegex(ValueError, "no RSDS debug entry"):
            PE(bytes(image)).pdb_reference()
        image[resources + 12 : resources + 16] = b"\xFF\xFF\xFF\xFF"  # 65,535 entries twice
        image[resources + 20 : resources + 24] = b"\xFF\xFF\xFF\xFF"
        self.assertIsNone(PE(bytes(image)[: resources + 40]).file_version())


CONFIG = """
[[editions]]
label = "2004"
name = "Windows 10 2004"
build = 19041

[modules."demo.dll"]
symbols = ["Plain", "Stored = First | Second", "Query", "Located", "Nowhere"]
fields = ["_S.Member", "_S.Flag", "_S.Absent", "_NoSuch.Member"]

[[modules."demo.dll".scan]]
name = "Located"
pattern = "48 8D 0D ?? ?? ?? ??"
disp_offset = 3

[[modules."demo.dll".scan]]
name = "Plain"
pattern = "48 8B 05 ?? ?? ?? ??"
disp_offset = 3

[modules."bare.dll"]
symbols = ["Plain"]
"""


def reference(opcode: bytes, at: int, target: int) -> bytes:
    """An instruction of 7 bytes placed at address *at*, whose operand is the address *target*."""
    return opcode + struct.pack("<i", target - (at + 7))


class Resolving(unittest.TestCase):
    """A database, and a cache that holds every file there is: nothing else can be downloaded."""

    GUID = "0123456789ABCDEF0123456789ABCDEF"
    PDB = ("demo.pdb", GUID, 2)
    TIMESTAMP, SIZE = 0x5A820AF0, 0x9000

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        (root / "offsets.toml").write_text(CONFIG)
        self.cfg = load(root / "offsets.toml")
        self.db = DB(self.cfg.db_path)
        self.addCleanup(self.db.close)
        self.store = Store(self.cfg.cache_dir, 1)
        patch = unittest.mock.patch.object(
            Store, "_download", side_effect=NotAvailable("not on the symbol server"))
        self.download = patch.start()
        self.addCleanup(patch.stop)
        # lea rcx, [0x2040] at 0x1008 and mov rax, [0x2080] at 0x1010: what the two patterns find
        code = (b"\x90" * 8 + reference(b"\x48\x8D\x0D", 0x1008, 0x2040) + b"\x90"
                + reference(b"\x48\x8B\x05", 0x1010, 0x2080) + b"\x90" * 9)
        self.image = builders.pe(code, timestamp=self.TIMESTAMP, image_size=self.SIZE,
                                 pdb=self.PDB, version="10.0.19041.500")
        self.sha = hashlib.sha256(self.image).hexdigest()

    def symbols(self) -> bytes:
        types = builders.Types()
        flag = types.bitfield(position=3, length=2)
        types.structure("_S", types.fields(builders.member("Member", 8),
                                           builders.member("Flag", 0x10, flag)), 0x18)
        return builders.pdb([
            ("Plain", 1, 0x10), ("Second", 2, 0x20),
            ("?Query@CDefPolicy@@UEAAJPEAH@Z", 1, 0x30), ("?Query@CSLQuery@@SAJXZ", 1, 0x40),
        ], types)

    def cache_image(self, data: bytes | None = None, module: str = "demo.dll") -> Path:
        path = self.cfg.cache_dir / module / f"{self.TIMESTAMP:08X}{self.SIZE:x}" / module
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self.image if data is None else data)
        return path

    def cache_pdb(self, data: bytes | None = None) -> Path:
        path = self.cfg.cache_dir / "demo.pdb" / f"{self.GUID}2" / "demo.pdb"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self.symbols() if data is None else data)
        return path

    def row(self, sha: str | None = None, module: str = "demo.dll", *,
            version: str | None = "10.0.19041.500", timestamp: int | None = TIMESTAMP,
            pdb_known: bool = False):
        sha = sha or self.sha
        self.db.upsert_binary(sha, module, version, timestamp,
                              None if timestamp is None else self.SIZE, len(self.image))
        if pdb_known:
            self.db.conn.execute(
                "UPDATE binaries SET pdb_name = ?, pdb_guid = ?, pdb_age = ? WHERE sha256 = ?",
                (*self.PDB, sha))
        self.db.conn.commit()
        return self.db.binary(sha)

    def resolved(self, row, module: str = "demo.dll", **changes):
        wanted = replace(self.cfg.modules[module], **changes)
        return resolve.resolve_binary(self.store, wanted, row)


class ResolveTests(Resolving):
    def test_values_come_from_the_pdb_the_file_names(self):
        self.cache_image()
        self.cache_pdb()
        result = self.resolved(self.row())
        self.assertEqual((result.state, result.pdb, result.hash_verified), ("ok", self.PDB, True))
        self.assertEqual(result.offsets, [
            ("Plain", "symbol", 0x1010, None, "pdb"),
            ("Stored", "symbol", 0x5020, None, "pdb"),  # "First" is not there, "Second" is
            ("_S.Member", "field", 8, None, "pdb"),
            ("_S.Flag", "field", 0x10, "3:2", "pdb"),
            ("Located", "symbol", 0x2040, None, "scan"),  # not in the PDB: the pattern found it
        ])
        self.assertEqual(result.detail, "Query matches 2 decorated symbols")

    def test_a_look_alike_file_is_resolved_and_flagged(self):
        self.cache_image()
        self.cache_pdb()
        result = self.resolved(self.row("f" * 64))  # the index names another hash
        self.assertEqual((result.state, result.hash_verified), ("ok", False))

    def test_the_file_is_not_fetched_when_its_pdb_is_known_and_no_pattern_is_needed(self):
        self.cache_pdb()
        result = self.resolved(self.row(module="bare.dll", pdb_known=True), "bare.dll")
        self.assertEqual((result.state, result.offsets, result.hash_verified),
                         ("ok", [("Plain", "symbol", 0x1010, None, "pdb")], None))
        self.download.assert_not_called()

    def test_a_pattern_that_cannot_be_tried_is_reported(self):
        self.cache_pdb()
        result = self.resolved(self.row(pdb_known=True))  # the file itself is not available
        self.assertEqual(result.state, "ok")
        self.assertNotIn("Located", [o[0] for o in result.offsets])
        self.assertEqual(result.detail, "Query matches 2 decorated symbols; "
                                        "scan skipped (not on the symbol server)")

    def test_without_a_pdb_the_patterns_are_all_there_is(self):
        self.cache_image()
        result = self.resolved(self.row())
        # Not "ok", whatever the patterns found: the names without a value are not names
        # this build does not have, and the PDB is to be asked for again.
        self.assertEqual((result.state, result.detail, result.pdb),
                         ("no_pdb", "PDB not on the symbol server", self.PDB))
        self.assertEqual(result.offsets, [("Located", "symbol", 0x2040, None, "scan"),
                                          ("Plain", "symbol", 0x2080, None, "scan")])
        self.cache_image(module="bare.dll")
        none = self.resolved(self.row("b" * 64, "bare.dll"), "bare.dll")
        self.assertEqual((none.state, none.detail, none.offsets),
                         ("no_pdb", "PDB not on the symbol server", []))

    def test_a_pattern_is_tried_on_the_builds_it_was_written_for(self):
        self.cache_image()
        located, plain = self.cfg.modules["demo.dll"].scans
        for low, high, tried in ((0, 999999, True), (19041, 19041, True),
                                 (0, 18363, False), (19042, 999999, False)):
            result = self.resolved(self.row(), scans=(
                replace(located, min_build=low, max_build=high), plain))
            self.assertEqual("Located" in [o[0] for o in result.offsets], tried, (low, high))

    def test_a_file_that_cannot_be_downloaded_is_unavailable(self):
        result = self.resolved(self.row())
        self.assertEqual((result.state, result.detail, result.offsets),
                         ("unavailable", "not on the symbol server", []))

    def test_another_file_under_the_same_key_is_refused_and_removed(self):
        path = self.cache_image(builders.pe(timestamp=self.TIMESTAMP + 1, image_size=self.SIZE,
                                            pdb=self.PDB))
        result = self.resolved(self.row())
        self.assertEqual((result.state, result.detail),
                         ("unavailable", "symbol server returned a different binary"))
        self.assertFalse(path.exists())

    def test_a_file_the_index_could_not_identify_says_why(self):
        for key, reason in (("unlocated:demo.dll:5a820af0:1", "not on the symbol server"),
                            ("unreadable:demo.dll:10.0.19041.500", "could not read"),
                            ("e" * 64, "index has no timestamp/image size")):
            result = self.resolved(self.row(key, timestamp=None))
            self.assertEqual(result.state, "unavailable", key)
            self.assertIn(reason, result.detail)
        self.download.assert_not_called()
        # Why a package could not be read is recorded with the file: that is what is said.
        self.db.conn.execute("UPDATE binaries SET detail = 'it needed a program' "
                             "WHERE sha256 LIKE 'unreadable:%'")
        row = self.db.binary("unreadable:demo.dll:10.0.19041.500")
        self.assertEqual(self.resolved(row).detail, "it needed a program")

    def test_a_pdb_cut_short_is_an_error_to_try_again(self):
        self.cache_image()
        whole = self.symbols()
        self.cache_pdb(whole[: len(whole) // 2])
        result = self.resolved(self.row())
        self.assertEqual((result.state, result.offsets, result.pdb), ("error", [], self.PDB))
        self.assertTrue(result.detail.startswith("PDB: "))
        self.cache_pdb(builders.MSF_MAGIC + b"\0" * 400)  # the header itself is nonsense
        result = self.resolved(self.row())
        self.assertEqual((result.state, result.detail), ("error", "PDB: damaged PDB: page size 0x0"))


class ResolveAllTests(Resolving):
    def test_every_file_waiting_is_resolved_and_stored(self):
        self.cache_image()
        self.cache_pdb()
        self.row()
        self.row("b" * 64, "bare.dll", timestamp=self.TIMESTAMP + 5)  # not in the cache
        self.row("unlocated:demo.dll:5a820af0:1", timestamp=None)
        said = []
        tally = resolve.resolve_all(self.cfg, self.db, workers=2, log=said.append)
        self.assertEqual(tally, {"ok": 1, "unavailable": 1})
        self.assertEqual((said[0], said[-1]),
                         ("Resolving 2 new binaries (reading offsets from Microsoft's PDB "
                          "files)...", "  2 of 2 done (1 ok, 1 not available)"))
        # The third is a file that could not be had: there is no binary to resolve, and none
        # is announced or counted. Why it is missing is recorded all the same.
        missing = self.db.binary("unlocated:demo.dll:5a820af0:1")
        self.assertEqual((missing["state"], missing["detail"]),
                         ("unavailable", "not on the symbol server"))
        self.row("unreadable:demo.dll:10.0.19041.500", timestamp=None)
        said.clear()
        self.assertEqual(resolve.resolve_all(self.cfg, self.db, log=said.append), {})
        self.assertEqual(said, [])  # with nothing else waiting, nothing is said at all
        self.assertEqual(self.db.binary("unreadable:demo.dll:10.0.19041.500")["state"],
                         "unavailable")
        # One that is read again, after a change of offsets.toml, is not a new one.
        self.db.conn.execute("UPDATE binaries SET digest = 'of before' WHERE sha256 = ?",
                             (self.sha,))
        said.clear()
        resolve.resolve_all(self.cfg, self.db, workers=2, log=said.append)
        self.assertEqual(said[0],
                         "Resolving 1 binary (reading offsets from Microsoft's PDB files)...")
        stored = self.db.binary(self.sha)
        self.assertEqual((stored["state"], stored["digest"], stored["verified"], stored["pdb_guid"]),
                         ("ok", self.cfg.modules["demo.dll"].digest, 1, self.GUID))
        self.assertEqual({o["name"]: (o["value"], o["bits"], o["source"])
                          for o in self.db.offsets(self.sha)},
                         {"Plain": (0x1010, None, "pdb"), "Stored": (0x5020, None, "pdb"),
                          "_S.Member": (8, None, "pdb"), "_S.Flag": (0x10, "3:2", "pdb"),
                          "Located": (0x2040, None, "scan")})
        # Nothing is left to do, unless the files the server did not have are asked again.
        said.clear()
        self.assertEqual(resolve.resolve_all(self.cfg, self.db, log=said.append), {})
        self.assertEqual(said, [])
        # Tried again when asked: the one file the symbol server may have by now.
        self.assertEqual(resolve.resolve_all(self.cfg, self.db, retry=True, log=said.append),
                         {"unavailable": 1})

    def test_only_the_files_asked_for(self):
        self.cache_image()
        self.cache_pdb()
        self.row()
        self.row("b" * 64, "bare.dll", timestamp=self.TIMESTAMP + 5)
        tally = resolve.resolve_all(self.cfg, self.db, only={self.sha}, log=lambda _: None)
        self.assertEqual(tally, {"ok": 1})
        self.assertEqual(self.db.binary("b" * 64)["state"], "new")

    def test_one_failure_does_not_stop_the_others_and_is_tried_again_next_time(self):
        self.cache_image()
        self.cache_pdb()
        self.row()
        with unittest.mock.patch.object(resolve, "resolve_binary",
                                        side_effect=RuntimeError("boom")):
            tally = resolve.resolve_all(self.cfg, self.db, log=lambda _: None)
        self.assertEqual(tally, {"error": 1})
        stored = self.db.binary(self.sha)
        self.assertEqual((stored["state"], stored["detail"]), ("error", "RuntimeError: boom"))
        self.assertEqual(resolve.resolve_all(self.cfg, self.db, log=lambda _: None), {"ok": 1})

    def test_a_file_without_its_pdb_keeps_what_the_patterns_found_and_is_asked_again(self):
        self.cache_image()
        self.row()
        self.assertEqual(resolve.resolve_all(self.cfg, self.db, log=lambda _: None), {"no_pdb": 1})
        stored = self.db.binary(self.sha)
        self.assertEqual((stored["state"], stored["detail"]),
                         ("no_pdb", "PDB not on the symbol server"))
        self.assertEqual({o["name"]: o["source"] for o in self.db.offsets(self.sha)},
                         {"Located": "scan", "Plain": "scan"})
        # A plain update leaves it. Asked again, the PDB is there by then: the file is
        # resolved, and the value of the PDB replaces the one of the pattern.
        self.assertEqual(resolve.resolve_all(self.cfg, self.db, log=lambda _: None), {})
        self.cache_pdb()
        self.assertEqual(resolve.resolve_all(self.cfg, self.db, retry=True, log=lambda _: None),
                         {"ok": 1})
        sources = {o["name"]: o["source"] for o in self.db.offsets(self.sha)}
        self.assertEqual(sources["Plain"], "pdb")

    def test_stopped_the_files_not_begun_are_dropped(self):
        for n in range(40):
            self.row(f"{n:064x}")
        begun: list[str] = []

        def slow(store, module, row):
            begun.append(row["sha256"])
            time.sleep(0.02)
            return resolve.Result(row["sha256"], "ok")

        # Ctrl-C comes where the results are stored. Left to the pool, the 39 other files
        # would all be read first, and what was read of them thrown away.
        with unittest.mock.patch.object(resolve, "resolve_binary", slow), \
                unittest.mock.patch.object(self.db, "save_result", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                resolve.resolve_all(self.cfg, self.db, workers=1, log=lambda _: None)
        self.assertLess(len(begun), 5)

    def test_what_became_of_the_binaries_is_said_and_a_failure_is_not_one_resolved(self):
        self.assertEqual(resolve.outcome({"ok": 18}), "18 binaries resolved")
        self.assertEqual(resolve.outcome({"ok": 1}), "1 binary resolved")
        self.assertEqual(resolve.outcome({"ok": 2, "error": 1, "unavailable": 3, "no_pdb": 1}),
                         "2 binaries resolved, 5 not (1 failed, 1 without a PDB, 3 not available)")
        self.assertEqual(resolve.outcome({"error": 1}), "0 binaries resolved, 1 not (1 failed)")

    def test_a_file_the_package_flagged_as_a_twin_stays_flagged(self):
        self.cache_image()
        self.cache_pdb()
        self.row()
        # The update package said it ships another build of this file than the server has.
        self.db.conn.execute("UPDATE binaries SET verified = 0 WHERE sha256 = ?", (self.sha,))
        self.db.conn.commit()
        resolve.resolve_all(self.cfg, self.db, log=lambda _: None)
        stored = self.db.binary(self.sha)
        self.assertEqual((stored["state"], stored["verified"]), ("ok", 0))

    def test_new_values_replace_the_old_ones_of_a_file(self):
        self.cache_image()
        self.cache_pdb()
        self.row()
        self.db.save_result(self.sha, "ok", None, "an older offsets.toml", None,
                            [("Dropped", "symbol", 1, None, "pdb")])
        resolve.resolve_all(self.cfg, self.db, log=lambda _: None)
        self.assertNotIn("Dropped", [o["name"] for o in self.db.offsets(self.sha)])
        self.assertIn("Plain", [o["name"] for o in self.db.offsets(self.sha)])


class ScanCheckTests(Resolving):
    def stored(self, located: int, plain: int, source: str = "pdb") -> None:
        self.cache_image()
        self.row()
        self.db.link(self.db.upsert_update(19041, 500, "KB1", "2004", "2020-09-08"),
                     "demo.dll", self.sha)
        self.db.save_result(self.sha, "ok", None, "d", self.PDB, [
            ("Located", "symbol", located, None, source), ("Plain", "symbol", plain, None, source)])

    def test_a_pattern_that_gives_the_address_of_the_pdb_everywhere_is_clean(self):
        self.stored(0x2040, 0x2080)
        said = []
        self.assertTrue(resolve.check_scans(self.cfg, self.db, log=said.append))
        self.assertEqual(said[:3], [
            "demo.dll  Located",
            "  compared with the PDB on 1 binaries: 1 match, 0 no match, 0 wrong",
            f"    {'Windows 10 2004':<44} 1 match",
        ])

    def test_a_pattern_that_points_elsewhere_is_reported_and_fails_the_check(self):
        self.stored(0x2040, 0x1010)  # the PDB says Plain is at 0x1010, the pattern 0x2080
        said = []
        self.assertFalse(resolve.check_scans(self.cfg, self.db, log=said.append))
        self.assertIn("  compared with the PDB on 1 binaries: 0 match, 0 no match, 1 wrong", said)
        self.assertIn("  WRONG     10.0.19041.500  pattern 0x2080, PDB 0x1010  in 19041.500 KB1",
                      said)

    def test_a_pattern_that_matches_nothing_is_reported_but_harmless(self):
        self.stored(0x2040, 0x2080)
        self.cache_image(builders.pe(timestamp=self.TIMESTAMP, image_size=self.SIZE))  # other code
        said = []
        self.assertTrue(resolve.check_scans(self.cfg, self.db, log=said.append))
        self.assertIn("  NO MATCH  10.0.19041.500  (PDB 0x2040)  in 19041.500 KB1", said)

    def test_values_that_only_a_pattern_gave_are_listed(self):
        self.stored(0x2040, 0x2080, source="scan")
        said = []
        self.assertTrue(resolve.check_scans(self.cfg, self.db, log=said.append))
        self.assertIn("  used (no PDB): 0x2040  10.0.19041.500  in 19041.500 KB1", said)
        self.assertIn("  compared with the PDB on 0 binaries: 0 match, 0 no match, 0 wrong", said)


class VersionTests(Resolving):
    def test_a_missing_version_is_read_from_the_file_when_it_is_the_very_file(self):
        self.cache_image()
        for sha in (self.sha, "f" * 64):  # the second has the same key and another hash
            self.row(sha, version=None)
            self.db.save_result(sha, "ok", None, "d", None, [], verified=True)
        said = []
        resolve.fill_versions(self.cfg, self.db, log=said.append)
        self.assertEqual(self.db.binary(self.sha)["version"], "10.0.19041.500")
        self.assertIsNone(self.db.binary("f" * 64)["version"])
        self.assertEqual(said, ["Read the version of 1 of 2 files that had none"])
        said.clear()
        self.db.conn.execute("DELETE FROM binaries WHERE sha256 = ?", ("f" * 64,))
        resolve.fill_versions(self.cfg, self.db, log=said.append)
        self.assertEqual(said, [])  # nothing without a version: nothing said

    def test_the_version_is_read_for_the_files_asked_for_and_without_a_pdb_too(self):
        self.cache_image()
        self.row(version=None)
        self.db.save_result(self.sha, "no_pdb", "PDB not on the symbol server", "d", None, [],
                            verified=True)
        said = []
        resolve.fill_versions(self.cfg, self.db, log=said.append, only={"f" * 64})
        self.assertEqual((self.db.binary(self.sha)["version"], said), (None, []))
        resolve.fill_versions(self.cfg, self.db, log=said.append, only={self.sha})
        self.assertEqual(self.db.binary(self.sha)["version"], "10.0.19041.500")


class StoreTests(unittest.TestCase):
    """The cache, with a stand-in for the symbol server."""

    IMAGE = f"{symsrv.SERVER}/demo.dll/5A820AF09000/demo.dll"
    SYMBOLS = f"{symsrv.SERVER}/demo.pdb/0123456789ABCDEF0123456789ABCDEF2/demo.pdb"
    GUID = "0123456789ABCDEF0123456789ABCDEF"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cache = Path(self.tmp.name) / "cache"
        self.store = Store(self.cache, 1)
        self.web = builders.Web()
        patch = unittest.mock.patch.object(Store, "_session", self.web)
        patch.start()
        self.addCleanup(patch.stop)

    def files(self) -> list[str]:
        return sorted(str(p.relative_to(self.cache)) for p in self.cache.rglob("*") if p.is_file())

    def test_a_file_is_downloaded_once_and_kept_under_its_key(self):
        self.web.pages[self.IMAGE] = b"MZ file"
        path = self.store.pe("demo.dll", 0x5A820AF0, 0x9000)
        self.assertEqual(path, self.cache / "demo.dll" / "5A820AF09000" / "demo.dll")
        self.assertEqual(path.read_bytes(), b"MZ file")
        self.assertEqual(self.store.pe("demo.dll", 0x5A820AF0, 0x9000), path)
        self.assertEqual(self.web.asked, [("GET", self.IMAGE)])
        self.assertEqual(self.files(), ["demo.dll/5A820AF09000/demo.dll"])  # no temporary file

    def test_the_key_is_the_timestamp_on_eight_digits_then_the_size(self):
        self.web.pages[f"{symsrv.SERVER}/demo.dll/00ABCDEFab000/demo.dll"] = b"MZ"
        self.store.pe("demo.dll", 0xABCDEF, 0xAB000)
        self.assertEqual(self.files(), ["demo.dll/00ABCDEFab000/demo.dll"])

    def test_a_file_the_server_does_not_have(self):
        with self.assertRaisesRegex(NotAvailable, "not on the symbol server"):
            self.store.pe("demo.dll", 0x5A820AF0, 0x9000)
        self.assertEqual(self.files(), [])

    def test_a_server_or_network_failure_is_not_taken_for_a_missing_file(self):
        self.web.pages[self.IMAGE] = builders.Reply(status=503)
        with self.assertRaises(OSError) as failed:
            self.store.pe("demo.dll", 0x5A820AF0, 0x9000)
        self.assertNotIsInstance(failed.exception, NotAvailable)
        self.web.pages[self.IMAGE] = requests.ConnectionError("no route to host")
        with self.assertRaisesRegex(OSError, "network error: no route to host"):
            self.store.pe("demo.dll", 0x5A820AF0, 0x9000)
        self.assertEqual(self.files(), [])

    def test_a_download_that_stops_midway_leaves_nothing_behind(self):
        self.web.pages[self.IMAGE] = builders.Cut(b"MZ first part")
        with self.assertRaises(OSError):
            self.store.pe("demo.dll", 0x5A820AF0, 0x9000)
        self.assertEqual(self.files(), [])

    def test_a_pdb_is_kept_only_if_it_is_one(self):
        self.web.pages[self.SYMBOLS] = builders.pdb([("Plain", 1, 0)])
        path = self.store.pdb("demo.pdb", self.GUID, 2)
        self.assertEqual(self.files(), [f"demo.pdb/{self.GUID}2/demo.pdb"])
        self.assertEqual(self.store.pdb("demo.pdb", self.GUID, 2), path)
        self.assertEqual(len(self.web.asked), 1)
        path.unlink()
        self.web.pages[self.SYMBOLS] = b"<html>an error page</html>"
        with self.assertRaisesRegex(NotAvailable, "not an MSF 7.0 file"):
            self.store.pdb("demo.pdb", self.GUID, 2)
        self.assertEqual(self.files(), [])

    def test_a_pdb_the_server_only_has_compressed_is_asked_under_its_other_name(self):
        with unittest.mock.patch.object(symsrv.shutil, "which", return_value=None):
            with self.assertRaisesRegex(NotAvailable, "not on the symbol server"):
                self.store.pdb("demo.pdb", self.GUID, 2)  # neither form is there
            self.assertEqual([url for _, url in self.web.asked],
                             [self.SYMBOLS, self.SYMBOLS[:-1] + "_"])
            self.web.pages[self.SYMBOLS[:-1] + "_"] = b"MSCF compressed"
            with self.assertRaisesRegex(NotAvailable, "7z is not installed"):
                self.store.pdb("demo.pdb", self.GUID, 2)
            self.assertEqual(self.files(), [])  # the compressed file is not left behind

    @unittest.skipUnless(shutil.which("7z"), "7z is not installed")
    def test_a_compressed_pdb_is_expanded_with_7z(self):
        whole = builders.pdb([("Plain", 1, 0)])
        (Path(self.tmp.name) / "demo.pdb").write_bytes(whole)
        subprocess.run(["7z", "a", "packed.zip", "demo.pdb"], cwd=self.tmp.name,
                       capture_output=True, check=True)
        self.web.pages[self.SYMBOLS[:-1] + "_"] = (Path(self.tmp.name) / "packed.zip").read_bytes()
        path = self.store.pdb("demo.pdb", self.GUID, 2)
        self.assertEqual(path.read_bytes(), whole)
        self.assertEqual(self.files(), [f"demo.pdb/{self.GUID}2/demo.pdb"])  # the archive is gone

    def sizes_asked(self) -> list[int]:
        """The image sizes the server was asked about, in order."""
        return [int(url.split("/")[-2][8:], 16) for _, url in self.web.asked]

    def test_the_size_a_file_is_filed_under_is_searched_around_its_size_on_disk(self):
        there = f"{symsrv.SERVER}/demo.dll/5A820AF0{0xB000:x}/demo.dll"
        self.web.pages[there] = b""
        self.assertEqual(self.store.locate("demo.dll", 0x5A820AF0, 0x8200), 0xB000)
        # 0x8200 bytes on disk make 0x9000 in memory at least: the eight sizes nearest to
        # that are asked first, and the search stops with the group that has the file.
        self.assertEqual({method for method, _ in self.web.asked}, {"HEAD"})
        self.assertEqual(sorted(self.sizes_asked()), list(range(0x5000, 0xD000, 0x1000)))
        # Further away, the sizes are asked 64 at a time.
        self.web.asked.clear()
        del self.web.pages[there]
        self.web.pages[there.replace(f"{0xB000:x}", f"{0x20000:x}")] = b""
        ticks: list[int] = []
        self.assertEqual(self.store.locate("demo.dll", 0x5A820AF0, 0x8200,
                                           tick=lambda: ticks.append(len(self.web.asked))), 0x20000)
        self.assertEqual(sorted(self.sizes_asked()), list(range(0x1000, 0x49000, 0x1000)))
        self.assertEqual(ticks, [8])  # said once the first group had nothing
        self.web.asked.clear()
        self.web.pages.clear()
        self.assertIsNone(self.store.locate("demo.dll", 0x5A820AF0, 0x8200))
        # Every size up to 1 MB above, and none below one page: there is no such image.
        self.assertEqual(sorted(self.sizes_asked()), list(range(0x1000, 0x9000 + 0x100000, 0x1000)))

    def test_the_search_starts_where_the_previous_file_was_found(self):
        self.store.locate("demo.dll", 0x5A820AF0, 0x8200, hint=0x30000)
        first = self.sizes_asked()[:8]
        self.assertLessEqual(max(abs(size - 0x39000) for size in first), 4 * 0x1000)

    def test_a_server_that_does_not_answer_is_not_taken_for_a_missing_file(self):
        self.web.otherwise = requests.ConnectionError("down")
        with unittest.mock.patch.object(symsrv.time, "sleep") as wait:
            with self.assertRaisesRegex(NotAvailable, "symbol server did not answer"):
                self.store.locate("demo.dll", 0x5A820AF0, 0x8200)
        self.assertTrue(wait.called)

    def test_a_size_the_server_will_not_answer_a_head_for_is_asked_with_a_get(self):
        def refused(answer: int):  # 405 to a HEAD; *answer* to a GET of the first byte
            return lambda url, kwargs: builders.Reply(
                status=answer if "Range" in kwargs["headers"] else 405, headers={"Allow": "GET"})

        at = (symsrv.SERVER + "/demo.dll/5A820AF0{:x}/demo.dll").format
        self.web.pages[at(0xA000)] = refused(404)  # seen on msdl: a size at which nothing is
        self.web.pages[at(0xB000)] = b""
        with unittest.mock.patch.object(symsrv.time, "sleep") as wait:
            self.assertEqual(self.store.locate("demo.dll", 0x5A820AF0, 0x8200), 0xB000)
            self.web.pages[at(0xB000)] = refused(206)  # and a file that is there
            self.assertEqual(self.store.locate("demo.dll", 0x5A820AF0, 0x8200), 0xB000)
        self.assertFalse(wait.called)  # it answered: nothing to wait for and try again

    def aged(self, name: str, size: int, days: float) -> Path:
        path = self.cache / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"\0" * size)
        then = time.time() - days * 86400
        os.utime(path, (then, then))
        return path

    def test_trim_of_a_cache_that_was_never_filled_does_nothing(self):
        self.assertFalse(self.cache.exists())
        self.store.trim()  # a fresh clone has no cache folder

    def test_trim_deletes_the_oldest_files_first_and_stops_at_the_limit(self):
        oldest = self.aged("a.dll/KEY/a.dll", 1000, 3)
        older = self.aged("b.dll/KEY/b.dll", 1000, 2)
        old = self.aged("c.pdb/KEY/c.pdb", 1000, 1)
        recent = self.aged("d.dll/KEY/d.dll", 5000, 0)
        self.store.limit = 9000
        self.store.trim()
        self.assertTrue(oldest.exists())  # 8,000 bytes: under the limit, nothing to do
        self.store.limit = 7000
        self.store.trim()
        self.assertEqual([p.exists() for p in (oldest, older, old, recent)],
                         [False, True, True, True])

    def test_trim_spares_what_was_used_in_the_last_ten_minutes_and_the_work_areas(self):
        old = self.aged("a.dll/KEY/a.dll", 1000, 3)
        recent = self.aged("d.dll/KEY/d.dll", 5000, 0)
        work = self.aged(".packages/KB1.msu", 9000, 5)  # a package being read by another run
        self.store.limit = 0
        self.store.trim()
        self.assertEqual([p.exists() for p in (old, recent, work)], [False, True, True])

    def test_a_file_taken_from_the_cache_counts_as_used(self):
        path = self.aged("demo.dll/5A820AF09000/demo.dll", 1000, 3)
        self.store.pe("demo.dll", 0x5A820AF0, 0x9000)
        self.store.limit = 0
        self.store.trim()
        self.assertTrue(path.exists())


if __name__ == "__main__":
    unittest.main()
