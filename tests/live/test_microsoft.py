"""Tests on real files from Microsoft's symbol server. They need the network:

    python -m unittest discover tests/live -v

The files go to cache/ like any other download of the tool, and are found
there the next time. These tests are written for the offsets.toml and the
database that come with the repository.
"""

import hashlib
import re
import shutil
import sqlite3
import subprocess
import unittest
from pathlib import Path

from winoffsets import edr, resolve
from winoffsets.config import load
from winoffsets.db import version_key
from winoffsets.pdb import plain_name
from winoffsets.pe import PE
from winoffsets.symsrv import Store

ROOT = Path(__file__).resolve().parents[2]

# Rows of the offset files in the EDRSandblast repository (commit 0710fad, June 2024)
# for the files of KB5031356, build 19045.3570. Nothing in them comes from this tool.
VERSION = "10.0.19041.3570"
EDRSANDBLAST = {
    "ntoskrnl.exe": "ntoskrnl_19041-3570.exe,cec660,cec460,cec260,87a,c197d8,20,60,cfc410,cfc440,"
                    "c8,c1d900",
    "ci.dll": "ci_19041-3570.dll,39418,50680",
    "fltmgr.sys": "fltmgr_19041-3570.sys,29600,58,68,8,48,10,60,68,58,a0,70",
    "wdigest.dll": "wdigest_19041-3570.dll,45a14,452e8",
}


def llvm_publics(pdb: Path) -> dict[str, set[int]] | None:
    """The public symbols of a PDB and their addresses as llvm-pdbutil reads them.

    None when it cannot read the file, or when the image was rearranged after
    the link: llvm-pdbutil then prints the addresses of before.
    """
    done = subprocess.run(
        ["llvm-pdbutil", "dump", "-publics", "-section-headers", str(pdb)],
        capture_output=True, text=True, errors="replace", timeout=900)
    now, _, before = done.stdout.partition("Original Section Headers")
    sections = [int(x, 16) for x in re.findall(r"^\s*([0-9A-Fa-f]+) virtual address", now, re.M)]
    if done.returncode or not sections or "virtual address" in before:
        return None
    publics: dict[str, set[int]] = {}
    for name, section, offset in re.findall(
        r"S_PUB32 \[size = \d+\] `([^`]*)`\s*\n\s*flags = [^\n]*?, addr = (\d+):(\d+)", now
    ):
        if 0 < int(section) <= len(sections):
            publics.setdefault(name, set()).add(sections[int(section) - 1] + int(offset))
    return publics or None


class MicrosoftTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cfg = load(ROOT / "offsets.toml")
        cls.db = sqlite3.connect(f"file:{cls.cfg.db_path}?mode=ro", uri=True)
        cls.db.row_factory = sqlite3.Row
        cls.store = Store(cls.cfg.cache_dir, cls.cfg.cache_limit_gb)

    @classmethod
    def tearDownClass(cls):
        cls.db.close()
        cls.store.trim()

    def file(self, module: str, version: str = VERSION) -> sqlite3.Row:
        row = self.db.execute("SELECT * FROM binaries WHERE module = ? AND version = ?",
                              (module, version)).fetchone()
        self.assertIsNotNone(row, f"{module} {version} is not in the database")
        return row

    def newest(self) -> list[sqlite3.Row]:
        """The newest file of each tracked module that was resolved and names its PDB."""
        rows = []
        for module in self.cfg.modules:
            found = self.db.execute(
                "SELECT * FROM binaries WHERE module = ? AND state = 'ok' "
                "AND pdb_guid IS NOT NULL AND timestamp IS NOT NULL", (module,)).fetchall()
            if found:
                rows.append(max(found, key=lambda r: version_key(r["version"])))
        return rows

    def resolved(self, row: sqlite3.Row) -> resolve.Result:
        result = resolve.resolve_binary(self.store, self.cfg.modules[row["module"]], row)
        self.assertEqual(result.state, "ok", f"{row['module']} {row['version']}: {result.detail}")
        return result

    def test_the_values_edrsandblast_publishes_for_the_same_files(self):
        for module, theirs in EDRSANDBLAST.items():
            with self.subTest(module=module):
                values = {name: value for name, _, value, _, _ in
                          self.resolved(self.file(module)).offsets}
                columns = next(c for _, m, _, c in edr.FILES if m == module)
                stem, _, ext = module.rpartition(".")
                ours = ",".join([f"{stem}_19041-3570.{ext}",
                                 *(f"{values.get(name, 0):x}" for _, name in columns)])
                self.assertEqual(ours, theirs)

    def test_every_value_the_database_holds_for_the_newest_file_of_each_module(self):
        compared = 0
        for row in self.newest():
            module = self.cfg.modules[row["module"]]
            tracked = ({s.name for s in module.symbols} | set(module.fields)
                       | {s.name for s in module.scans})
            stored = {o["name"]: (o["value"], o["bits"]) for o in self.db.execute(
                "SELECT * FROM offsets WHERE sha256 = ?", (row["sha256"],)) if o["name"] in tracked}
            with self.subTest(module=row["module"], version=row["version"]):
                found = {name: (value, bits) for name, _, value, bits, _ in
                         self.resolved(row).offsets}
                self.assertEqual({name: found.get(name) for name in stored}, stored)
                compared += len(stored)
        self.assertGreater(compared, 0)

    @unittest.skipUnless(shutil.which("llvm-pdbutil"), "llvm-pdbutil is not installed")
    def test_llvm_pdbutil_reads_the_same_addresses_in_the_same_pdbs(self):
        compared = 0
        for row in self.newest() + [self.file(module) for module in EDRSANDBLAST]:
            module = self.cfg.modules[row["module"]]
            names = {s.name: s.candidates for s in module.symbols}
            result = self.resolved(row)
            with self.subTest(module=row["module"], version=row["version"]):
                theirs = llvm_publics(self.store.pdb(*result.pdb))
                if theirs is None:
                    self.skipTest("llvm-pdbutil cannot read this PDB, or the image was rearranged")
                for name, kind, value, _, source in result.offsets:
                    if kind != "symbol" or source != "pdb":
                        continue
                    for candidate in names[name]:  # as the tool does: the full name, else the plain one
                        found = theirs.get(candidate) or {
                            rva for public, rvas in theirs.items()
                            if plain_name(public) == candidate for rva in rvas}
                        if len(found) == 1:
                            break
                    self.assertEqual(found, {value}, name)
                    compared += 1
        self.assertGreater(compared, 0)

    def test_a_downloaded_file_is_the_one_the_database_describes(self):
        row = self.file("ci.dll")  # verified = 1: the very file the update ships
        data = self.store.pe("ci.dll", row["timestamp"], row["image_size"]).read_bytes()
        image = PE(data)
        self.assertEqual(hashlib.sha256(data).hexdigest(), row["sha256"])
        self.assertEqual((image.machine, image.timestamp, image.image_size),
                         (0x8664, row["timestamp"], row["image_size"]))
        self.assertEqual(image.pdb_reference(), (row["pdb_name"], row["pdb_guid"], row["pdb_age"]))
        self.assertEqual(image.file_version(), row["version"])

    def test_a_twin_has_another_hash_and_names_the_same_pdb(self):
        row = self.file("wdigest.dll")  # verified = 0: the server has another build of it
        data = self.store.pe("wdigest.dll", row["timestamp"], row["image_size"]).read_bytes()
        self.assertEqual(row["verified"], 0)
        self.assertNotEqual(hashlib.sha256(data).hexdigest(), row["sha256"])
        self.assertEqual(PE(data).pdb_reference(),
                         (row["pdb_name"], row["pdb_guid"], row["pdb_age"]))

    def test_the_byte_patterns_find_the_address_the_pdb_gives(self):
        row = self.file("wdigest.dll")
        module = self.cfg.modules["wdigest.dll"]
        from_pdb = {name: value for name, _, value, _, source in self.resolved(row).offsets
                    if source == "pdb"}
        image = PE(self.store.pe("wdigest.dll", row["timestamp"], row["image_size"]).read_bytes())
        tried = 0
        for scan in module.scans:
            if scan.name in from_pdb and scan.min_build <= 19041 <= scan.max_build:
                found = resolve.scan_target(image, scan)
                if found is not None:
                    self.assertEqual(found, from_pdb[scan.name], scan.name)
                    tried += 1
        self.assertGreater(tried, 0)


if __name__ == "__main__":
    unittest.main()
