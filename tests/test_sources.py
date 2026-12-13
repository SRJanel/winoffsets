"""Offline tests for where the list of updates and files comes from: the Winbindex
index, the Update Catalog, the update packages and the installation media.

The network is a stand-in (builders.Web). The archives are real ones, made and
read by 7z; the tests that need one are skipped when 7z is not installed.
"""

import contextlib
import gzip
import hashlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
import unittest.mock
from dataclasses import replace
from pathlib import Path

import requests

import builders
from winoffsets import browse, catalog, cli, index, media, msu, resolve, symsrv, sync
from winoffsets.config import load
from winoffsets.db import DB
from winoffsets.pe import PE
from winoffsets.symsrv import Store

HAVE_7Z = shutil.which("7z") is not None

CONFIG = """
[[editions]]
label = "server-2022"
name = "Windows Server 2022"
build = 20348
catalog_title = "server operating system"
media = "iso/media.bin"

[modules."demo.dll"]
symbols = ["Plain"]

[modules."other.sys"]
symbols = ["Plain"]
"""

# The same binaries serve a client and a server version: Windows 11 24H2 and Server 2025.
SHARED = CONFIG + """
[[editions]]
label = "11-24H2"
name = "Windows 11 24H2"
build = 26100

[[editions]]
label = "server-2025"
name = "Windows Server 2025"
build = 26100
catalog_title = "server operating system"
"""


def setUpModule():
    builders.offline()


class Server(unittest.TestCase):
    """A Windows Server version whose updates are read from packages."""

    CONFIG = CONFIG
    STAMP = 0x61000000

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        (root / "offsets.toml").write_text(self.CONFIG)
        self.cfg = load(root / "offsets.toml")
        self.db = DB(self.cfg.db_path)
        self.addCleanup(self.db.close)
        self.web = builders.Web()  # every session made from here on is this one
        patch = unittest.mock.patch.object(requests, "Session", return_value=self.web)
        patch.start()
        self.addCleanup(patch.stop)
        self.store = Store(self.cfg.cache_dir, 1)

    def image(self, version: str | None = "10.0.20348.230", stamp: int = STAMP) -> bytes:
        return builders.pe(timestamp=stamp, image_size=0x9000, version=version)

    def serve(self, image: bytes, module: str = "demo.dll") -> str:
        """Put *image* on the stand-in symbol server; gives its SHA-256."""
        pe = PE(image)
        key = f"{pe.timestamp:08X}{pe.image_size:x}"
        self.web.pages[f"{symsrv.SERVER}/{module}/{key}/{module}"] = image
        return hashlib.sha256(image).hexdigest()

    def files_of(self, update_id: int) -> dict:
        return {r["module"]: r for r in self.db.conn.execute(
            "SELECT b.*, f.exact, f.shipped_version FROM update_files f "
            "JOIN binaries b ON b.sha256 = f.sha256 WHERE f.update_id = ?", (update_id,))}

    def read_modules(self, update_id: int) -> set[str]:
        return {r[0] for r in self.db.conn.execute(
            "SELECT module FROM package_scans WHERE update_id = ?", (update_id,))}


class RegisterTests(Server):
    """One file found in a package: which file it is, and how sure that is."""

    def setUp(self):
        super().setUp()
        self.update = self.db.upsert_update(20348, 261, "KB5006699", "server-2022", "2021-10-12")
        self.hints: dict[str, int] = {}

    def register(self, payload: bytes, version: str = "10.0.20348.261", update: int | None = None):
        outcome = catalog._register(self.db, self.store, update or self.update, "demo.dll",
                                    version, payload, self.hints)
        self.db.conn.commit()
        return outcome

    def recorded(self):
        return self.files_of(self.update).get("demo.dll")

    def test_a_whole_file_that_the_server_has_too_is_proven(self):
        image = self.image("10.0.20348.261")
        sha = self.serve(image)
        self.assertEqual(self.register(image), "new")
        row = self.recorded()
        self.assertEqual((row["sha256"], row["version"], row["timestamp"], row["image_size"],
                          row["file_size"], row["verified"], row["exact"], row["shipped_version"]),
                         (sha, "10.0.20348.261", self.STAMP, 0x9000, len(image), 1, 1,
                          "10.0.20348.261"))

    def test_a_twin_on_the_server_takes_the_version_the_package_names(self):
        sha = self.serve(self.image("10.0.20348.288"))  # same key, stamped with a later version
        self.assertEqual(self.register(self.image("10.0.20348.261")), "new")
        row = self.recorded()
        self.assertEqual((row["sha256"], row["version"], row["verified"], row["exact"]),
                         (sha, "10.0.20348.261", 0, 0))

    def test_an_older_stamp_is_an_unchanged_file_and_keeps_its_own_version(self):
        image = self.image("10.0.20348.230")
        self.serve(image)
        self.register(image, "10.0.20348.261")  # the component was rebuilt, not the file
        row = self.recorded()
        self.assertEqual((row["version"], row["verified"], row["exact"], row["shipped_version"]),
                         ("10.0.20348.230", 1, 1, "10.0.20348.261"))

    def test_the_earliest_version_known_for_a_file_is_kept(self):
        self.serve(self.image("10.0.20348.288"))
        self.assertEqual(self.register(self.image("10.0.20348.261"), "10.0.20348.261"), "new")
        later = self.db.upsert_update(20348, 320, "KB5007205", "server-2022", "2021-11-09")
        # The same file again, in a later update: the database has it already.
        self.assertEqual(self.register(self.image("10.0.20348.320"), "10.0.20348.320", later),
                         "known")
        self.assertEqual(self.recorded()["version"], "10.0.20348.261")
        self.assertEqual(self.files_of(later)["demo.dll"]["shipped_version"], "10.0.20348.320")

    def test_a_delta_is_identified_by_its_header_and_proven_by_the_hash_it_carries(self):
        image = self.image("10.0.20348.261")
        sha = self.serve(image)
        patch = builders.pa30(self.STAMP, len(image), hashlib.md5(image).digest())
        self.assertEqual(self.register(patch), "new")
        row = self.recorded()
        self.assertEqual((row["sha256"], row["verified"], row["exact"]), (sha, 1, 1))
        # The gap between the size on disk and the size in memory is where the next search starts.
        self.assertEqual(self.hints, {"demo.dll": 0x9000 - 0x1000})
        self.assertIn(("HEAD", f"{symsrv.SERVER}/demo.dll/{self.STAMP:08X}9000/demo.dll"),
                      self.web.asked)

    def test_a_delta_that_produces_another_file_than_the_server_has_is_flagged(self):
        image = self.image("10.0.20348.261")
        self.serve(self.image("10.0.20348.288"))
        self.register(builders.pa30(self.STAMP, len(image), hashlib.md5(image).digest()))
        row = self.recorded()
        self.assertEqual((row["verified"], row["exact"]), (0, 0))

    def test_a_delta_without_a_known_hash_proves_nothing(self):
        image = self.image("10.0.20348.261")
        self.serve(image)
        self.register(builders.pa30(self.STAMP, len(image), b"\x11" * 16, algorithm=0x1234))
        row = self.recorded()
        self.assertEqual((row["verified"], row["exact"]), (1, None))  # same version: taken as it

    def test_a_file_in_a_form_that_could_not_be_read_is_recorded_as_such(self):
        self.assertEqual(self.register(msu.UNREADABLE), "could not be read from the package")
        row = self.recorded()
        self.assertEqual((row["sha256"], row["timestamp"], row["shipped_version"]),
                         ("unreadable:demo.dll:10.0.20348.261", None, "10.0.20348.261"))

    def test_why_a_file_could_not_be_read_is_recorded_with_it(self):
        with unittest.mock.patch.object(msu, "_ms_delta", return_value=None):
            self.register(msu.UNREADABLE)
        self.assertEqual(self.recorded()["detail"], catalog.NEEDS_MS_DELTA)
        with unittest.mock.patch.object(msu, "_ms_delta", return_value="/usr/bin/ms-delta"):
            self.register(msu.UNREADABLE)  # the program is there, and did not read it
            self.assertEqual(self.recorded()["detail"], catalog.UNREADABLE)
        with unittest.mock.patch.object(msu, "_ms_delta", return_value=None):
            self.register(self.image()[:0x50])  # cut short: no program is missing for that
        self.assertEqual(self.recorded()["detail"], catalog.UNREADABLE)
        # The resolver says the same of it: the program is not blamed when it was there.
        resolve.resolve_all(self.cfg, self.db, log=lambda _: None)
        row = self.recorded()
        self.assertEqual((row["state"], row["detail"]), ("unavailable", catalog.UNREADABLE))

    def missing(self) -> str:
        return f"unlocated:demo.dll:{self.STAMP:08x}:"

    def test_a_whole_file_the_server_does_not_have_is_recorded_as_such(self):
        image = self.image("10.0.20348.261")
        self.assertEqual(self.register(image), "not on the symbol server")
        self.assertEqual(self.recorded()["sha256"], self.missing() + str(len(image)))

    def test_another_file_under_the_same_key_is_recorded_as_missing(self):
        self.web.pages[f"{symsrv.SERVER}/demo.dll/{self.STAMP:08X}9000/demo.dll"] = (
            self.image(stamp=self.STAMP + 1))
        self.assertEqual(self.register(builders.pa30(self.STAMP, 0x800)),
                         "symbol server returned a different binary")
        self.assertEqual(self.recorded()["sha256"], self.missing() + str(0x800))
        self.web.pages[f"{symsrv.SERVER}/demo.dll/{self.STAMP:08X}9000/demo.dll"] = b"MZ"
        shutil.rmtree(self.cfg.cache_dir)
        self.assertEqual(self.register(builders.pa30(self.STAMP, 0x800)),
                         "symbol server returned a damaged file")

    def test_a_whole_file_cut_short_cannot_be_identified(self):
        self.assertEqual(self.register(self.image()[:0x50]), "could not be read from the package")
        self.assertEqual(self.recorded()["sha256"], "unreadable:demo.dll:10.0.20348.261")

    def test_a_network_failure_is_not_an_answer(self):
        image = self.image("10.0.20348.261")
        self.web.pages[f"{symsrv.SERVER}/demo.dll/{self.STAMP:08X}9000/demo.dll"] = (
            requests.ConnectionError("connection reset"))
        with self.assertRaisesRegex(OSError, "network error: connection reset"):
            self.register(image)
        self.assertIsNone(self.recorded())  # the caller reads the package again later

    def test_a_delta_whose_file_the_server_does_not_have_is_recorded_as_such(self):
        self.assertEqual(self.register(builders.pa30(self.STAMP, 0x800)),
                         "not on the symbol server")
        row = self.recorded()
        self.assertEqual((row["sha256"], row["timestamp"], row["image_size"], row["file_size"]),
                         (f"unlocated:demo.dll:{self.STAMP:08x}:{0x800}", self.STAMP, None, 0x800))


class Catalog(Server):
    """The updates of a Server version: listed from a page, each read from its package."""

    HISTORY = ("<table><tr><td>2021-09-14</td><td>20348.230</td><td>KB5005575</td></tr>"
               "<tr><td>2021-10-12</td><td>20348.288</td><td>KB5006699</td></tr>"
               "<tr><td>2024-10-08</td><td>26100.2033</td><td>KB5044284</td></tr>"
               "<tr><td>2024-11-12</td><td>26100.2314</td><td>KB5046617</td></tr></table>")

    def setUp(self):
        super().setUp()
        self.web.pages[catalog.HISTORY_URL] = self.HISTORY
        builders.seven_zip(self)  # the reading of a package is stood in for below
        self.packages: dict[str, object] = {}  # KB -> {module: (version, payload)}, or an error
        self.read: list[tuple[str, set[str]]] = []  # the packages read, and for which modules

        self.downloaded: list[str] = []

        def download(url, dest, session, progress=None):
            self.downloaded.append(url)
            progress(0, 334_000_000)  # as the real one does when the server answers
            dest.write_bytes(b"package")

        def module_files(package, work, modules):
            self.read.append((package.stem, set(modules)))
            found = self.packages.get(package.stem, {})
            if isinstance(found, Exception):
                raise found
            return found

        for target, name, stand_in in (
            (catalog, "package_url", lambda kb, words, session: f"https://download.test/{kb}.msu"),
            (catalog, "download", download), (msu, "module_files", module_files),
        ):
            patch = unittest.mock.patch.object(target, name, stand_in)
            patch.start()
            self.addCleanup(patch.stop)

    def sync(self, **more) -> list[str]:
        said: list[str] = []
        catalog.sync(self.cfg, self.db, log=said.append, **more)
        return said

    def update(self, kb: str):
        return next(u for u in self.db.updates() if u["kb"] == kb)



class CatalogSyncTests(Catalog):
    def test_each_update_is_read_once_and_what_it_ships_is_recorded(self):
        image = self.image()
        sha = self.serve(image)
        self.packages = {"KB5005575": {"demo.dll": ("10.0.20348.230", image)}}
        self.assertEqual(self.sync(), [
            "  Windows Server 2022: 2 updates on Microsoft's list, 2 new",
            "  Windows Server 2022: 2 updates to read from their packages",
            "  KB5005575 (20348.230): looking for its package in the Microsoft Update Catalog...",
            "  KB5005575 (20348.230): downloading the package (334 MB)...",
            "  KB5005575 (20348.230): unpacking the package...",
            "  KB5005575 (20348.230): getting 1 file from Microsoft's symbol server...",
            "  KB5005575 (20348.230): 1 of 2 modules found: 1 new binary",
            "  KB5006699 (20348.288): looking for its package in the Microsoft Update Catalog...",
            "  KB5006699 (20348.288): downloading the package (334 MB)...",
            "  KB5006699 (20348.288): unpacking the package...",
            "  KB5006699 (20348.288): 0 of 2 modules found",
        ])
        first = self.update("KB5005575")
        self.assertEqual((first["line"], first["ubr"], first["label"], first["released"]),
                         (20348, 230, "server-2022", "2021-09-14"))
        self.assertEqual(self.files_of(first["id"])["demo.dll"]["sha256"], sha)
        self.assertEqual(self.files_of(self.update("KB5006699")["id"]), {})
        self.assertEqual(self.read_modules(first["id"]), {"demo.dll", "other.sys"})
        self.assertFalse((self.cfg.cache_dir / ".packages").exists())  # the package is deleted
        self.read.clear()
        self.assertEqual(self.sync()[2:], [])  # everything was read: no package is fetched again
        self.assertEqual(self.read, [])

    def test_a_module_added_later_is_looked_for_in_the_packages_already_read(self):
        self.sync()
        self.read.clear()
        self.db.conn.execute("DELETE FROM package_scans WHERE module = 'other.sys'")
        self.sync()
        self.assertEqual(self.read, [("KB5005575", {"other.sys"}), ("KB5006699", {"other.sys"})])

    def test_only_the_updates_asked_for(self):
        self.sync(only={20348: {"KB5006699"}})
        self.assertEqual([kb for kb, _ in self.read], ["KB5006699"])
        self.read.clear()
        self.assertEqual(self.sync(only={19041: {"KB5006699"}}), [])  # another Windows version
        self.assertEqual(self.read, [])

    def test_a_package_that_cannot_be_read_is_reported_and_read_again_next_time(self):
        self.packages = {"KB5005575": OSError("7z could not extract KB5005575.msu")}
        said = self.sync()
        self.assertIn("  KB5005575 (20348.230): OSError: 7z could not extract KB5005575.msu", said)
        self.assertIn("  KB5006699 (20348.288): 0 of 2 modules found", said)  # the others go on
        self.assertEqual(self.read_modules(self.update("KB5005575")["id"]), set())
        self.read.clear()
        self.sync()
        self.assertEqual([kb for kb, _ in self.read], ["KB5005575"])

    def test_a_file_that_could_not_be_identified_is_named_on_the_line_of_its_update(self):
        self.packages = {"KB5005575": {"demo.dll": ("10.0.20348.230", msu.UNREADABLE)}}
        self.assertIn("  KB5005575 (20348.230): 1 of 2 modules found "
                      "(demo.dll could not be read from the package)", self.sync())

    def test_a_file_an_earlier_update_brought_is_counted_apart_from_the_new_ones(self):
        # What is resolved afterwards is the new binaries: the line of each update
        # gives their number, so that the two add up.
        image, other = self.image(), self.image("10.0.20348.288", self.STAMP + 1)
        self.serve(image)
        self.serve(other, "other.sys")
        self.packages = {
            "KB5005575": {"demo.dll": ("10.0.20348.230", image)},
            "KB5006699": {"demo.dll": ("10.0.20348.288", image),  # not rebuilt since
                          "other.sys": ("10.0.20348.288", other)},
        }
        said = self.sync()
        self.assertIn("  KB5005575 (20348.230): 1 of 2 modules found: 1 new binary", said)
        self.assertIn("  KB5006699 (20348.288): getting 2 files from Microsoft's symbol server...",
                      said)
        self.assertEqual(said[-1], "  KB5006699 (20348.288): 2 of 2 modules found: "
                                   "1 new binary, 1 already known")
        waiting = self.db.pending({name: m.digest for name, m in self.cfg.modules.items()})
        self.assertEqual(len(waiting), 2)  # one for each update

    def test_a_long_search_of_the_symbol_server_says_how_far_it_is(self):
        image, other = self.image(), self.image(stamp=self.STAMP + 1)
        self.serve(image)
        self.serve(other, "other.sys")
        self.packages = {"KB5005575": {"demo.dll": ("10.0.20348.230", image),
                                       "other.sys": ("10.0.20348.230", other)}}
        with unittest.mock.patch.object(catalog, "SAY_EVERY", 0):  # as if each file took long
            said = self.sync()
        at = said.index("  KB5005575 (20348.230): getting 2 files from Microsoft's symbol server...")
        self.assertEqual(said[at + 1:], [
            "  KB5005575 (20348.230): 0 of 2 files done, looking for demo.dll",
            "  KB5005575 (20348.230): 1 of 2 files done, looking for other.sys",
            "  KB5005575 (20348.230): 2 of 2 modules found: 2 new binaries",
            *said[-4:],  # the other update
        ])
        # A file that is searched for says so as the search goes on: here it is not there.
        self.db.conn.execute("DELETE FROM package_scans")
        self.packages = {"KB5005575": {"demo.dll": ("10.0.20348.230",
                                                    builders.pa30(self.STAMP + 2, 0x800))}}
        with unittest.mock.patch.object(catalog, "SAY_EVERY", 0):
            said = self.sync(only={20348: {"KB5005575"}})
        waiting = "  KB5005575 (20348.230): 0 of 1 files done, looking for demo.dll"
        self.assertGreater(said.count(waiting), 2)  # at the start, then after each group of sizes
        self.assertEqual(said[-1], "  KB5005575 (20348.230): 1 of 2 modules found "
                                   "(demo.dll not on the symbol server)")

    def test_the_search_for_a_file_starts_where_the_same_module_was_found_before(self):
        # A kernel is several MB larger in memory than on disk. Searched from its size on
        # disk, it is found after hundreds of requests; from where the one before was, at once.
        first = self.image()  # 0x9000 in memory, less than a page on disk: 0x8000 more
        self.serve(first)
        self.packages = {"KB5005575": {"demo.dll": ("10.0.20348.230", first)}}
        self.sync(only={20348: {"KB5005575"}})
        later = builders.pe(timestamp=self.STAMP + 1, image_size=0x20000 + 0x8000)
        self.serve(later)
        self.packages["KB5006699"] = {"demo.dll": ("10.0.20348.288", builders.pa30(
            self.STAMP + 1, 0x20000, hashlib.md5(later).digest()))}
        self.web.asked.clear()
        self.sync()  # another run: what it starts from is what the database knows
        self.assertEqual(len([1 for method, _ in self.web.asked if method == "HEAD"]), 8)
        self.assertEqual(self.files_of(self.update("KB5006699")["id"])["demo.dll"]["sha256"],
                         hashlib.sha256(later).hexdigest())

    def test_a_symbol_server_that_does_not_answer_leaves_the_package_to_be_read_again(self):
        self.packages = {"KB5005575": {"demo.dll": ("10.0.20348.230",
                                                    builders.pa30(self.STAMP, 0x800))}}
        self.web.otherwise = requests.ConnectionError("down")
        self.web.pages[catalog.HISTORY_URL] = self.HISTORY
        with unittest.mock.patch.object(symsrv.time, "sleep"):
            said = self.sync()
        self.assertIn("  KB5005575 (20348.230): demo.dll: symbol server did not answer", said)
        self.assertEqual([u["kb"] for u in self.db.updates()], ["KB5006699"])  # nothing kept of it
        self.read.clear()
        self.web.otherwise = builders.Reply(status=404)
        self.sync()
        self.assertEqual([kb for kb, _ in self.read], ["KB5005575"])
        self.assertEqual(self.files_of(self.update("KB5005575")["id"])["demo.dll"]["sha256"],
                         f"unlocated:demo.dll:{self.STAMP:08x}:{0x800}")

    def test_a_file_whose_download_fails_leaves_the_package_to_be_read_again(self):
        image = self.image()
        self.packages = {"KB5005575": {"demo.dll": ("10.0.20348.230", image)}}
        address = f"{symsrv.SERVER}/demo.dll/{self.STAMP:08X}9000/demo.dll"
        self.web.pages[address] = requests.ConnectionError("connection reset")
        said = self.sync()
        self.assertIn("  KB5005575 (20348.230): network error: connection reset", said)
        self.assertEqual([u["kb"] for u in self.db.updates()], ["KB5006699"])
        self.read.clear()
        sha = self.serve(image)
        self.sync()
        self.assertEqual([kb for kb, _ in self.read], ["KB5005575"])
        self.assertEqual(self.files_of(self.update("KB5005575")["id"])["demo.dll"]["sha256"], sha)

    def test_without_7z_no_package_is_downloaded(self):
        builders.seven_zip(self, installed=False)
        said = self.sync()
        self.assertEqual(said[-1],
                         "  Windows Server 2022: 7z is not installed, the update packages are not read")
        self.assertEqual((self.downloaded, self.read), ([], []))
        self.assertEqual(self.db.updates(), [])  # nothing was learnt: nothing is listed

    def test_packages_that_all_fail_stop_being_downloaded(self):
        self.web.pages[catalog.HISTORY_URL] = "<table>" + "".join(
            f"<tr><td>2021-09-{day:02}</td><td>20348.{day}</td><td>KB{day}</td></tr>"
            for day in range(1, 7)) + "</table>"
        self.packages = {f"KB{day}": OSError(f"7z could not read KB{day}.msu") for day in range(1, 7)}
        said = self.sync()
        self.assertEqual([kb for kb, _ in self.read], ["KB1", "KB2", "KB3"])
        self.assertEqual(said[-1], "  Windows Server 2022: three packages in a row could not be "
                                   "read, the others are left for a later run")
        self.read.clear()
        self.packages["KB2"] = {}  # one that can be read in between: the count starts again
        self.sync()
        self.assertEqual([kb for kb, _ in self.read], ["KB1", "KB2", "KB3", "KB4", "KB5"])

    def test_a_history_page_that_cannot_be_fetched_is_reported(self):
        self.web.pages[catalog.HISTORY_URL] = requests.ConnectionError("no route to host")
        self.assertEqual(self.sync(), ["  Windows Server 2022: no route to host"])
        # A refusal is not a list without updates either.
        self.web.pages[catalog.HISTORY_URL] = builders.Reply("Too many requests", status=429)
        self.assertEqual(self.sync(), ["  Windows Server 2022: 429 Server Error"])
        self.assertEqual(self.db.updates(), [])

    def test_a_package_that_is_not_the_file_the_catalog_names_is_not_read(self):
        address = f"https://download.test/windows10.0-kb5005575-x64_{'0' * 40}.msu"
        with unittest.mock.patch.object(catalog, "package_url", lambda kb, words, session: address):
            said = self.sync(only={20348: {"KB5005575"}})
        self.assertTrue(said[-1].startswith(
            "  KB5005575 (20348.230): OSError: the downloaded package is not the file the "
            "Update Catalog names (SHA-1 "), said[-1])
        self.assertEqual(self.read, [])
        # Nothing was learnt of it: its package is read again at the next run.
        self.assertEqual(self.read_modules(self.update("KB5005575")["id"]), set())

    def test_asked_again_a_package_is_read_once_more_when_the_program_it_needed_is_there(self):
        one = {"only": {20348: {"KB5005575"}}}
        self.packages = {"KB5005575": {"demo.dll": ("10.0.20348.230", msu.UNREADABLE)}}
        with unittest.mock.patch.object(msu, "_ms_delta", return_value=None):
            self.sync(**one)
            self.read.clear()
            self.sync(**one, retry=True)  # still not installed: nothing to gain
        self.assertEqual(self.read, [])
        image = self.image()
        sha = self.serve(image)
        self.packages = {"KB5005575": {"demo.dll": ("10.0.20348.230", image)}}
        with unittest.mock.patch.object(msu, "_ms_delta", return_value="/usr/bin/ms-delta"):
            self.sync(**one)  # a plain update leaves what was read
            self.assertEqual(self.read, [])
            self.sync(**one, retry=True)
        self.assertEqual(self.read, [("KB5005575", {"demo.dll"})])
        self.assertEqual(self.files_of(self.update("KB5005575")["id"])["demo.dll"]["sha256"], sha)
        # The record of its absence has no use any more.
        self.assertIsNone(self.db.binary("unreadable:demo.dll:10.0.20348.230"))

    def test_a_file_no_program_reads_is_not_fetched_again_at_every_retry(self):
        one = {"only": {20348: {"KB5005575"}}}
        self.packages = {"KB5005575": {"demo.dll": ("10.0.20348.230", msu.UNREADABLE)}}
        with unittest.mock.patch.object(msu, "_ms_delta", return_value="/usr/bin/ms-delta"):
            self.sync(**one)
            self.read.clear()
            self.sync(**one, retry=True)
        self.assertEqual(self.read, [])  # a package is hundreds of MB

    def test_asked_again_a_file_the_symbol_server_lacked_is_looked_for_without_its_package(self):
        one = {"only": {20348: {"KB5005575"}}}
        image = self.image()
        self.packages = {"KB5005575": {"demo.dll": ("10.0.20348.230", builders.pa30(
            self.STAMP, len(image), hashlib.md5(image).digest()))}}
        self.sync(**one)
        update = self.update("KB5005575")["id"]
        missing = f"unlocated:demo.dll:{self.STAMP:08x}:{len(image)}"
        self.assertEqual(self.files_of(update)["demo.dll"]["sha256"], missing)
        self.read.clear()
        self.assertEqual(self.sync(**one, retry=True)[-2:], [
            "  Windows Server 2022: looking again for 1 file the symbol server did not have...",
            "  KB5005575 (20348.230): demo.dll is still not on the symbol server"])
        sha = self.serve(image)  # Microsoft has published it since
        self.assertEqual(self.sync(**one, retry=True)[-1],
                         "  KB5005575 (20348.230): demo.dll found: its offsets are read next")
        row = self.files_of(update)["demo.dll"]
        # Whether it is the very file is what the package said: without it, not known.
        self.assertEqual((row["sha256"], row["exact"], row["shipped_version"], row["state"]),
                         (sha, None, "10.0.20348.230", "new"))
        self.assertIsNone(self.db.binary(missing))
        self.assertEqual(self.read, [])  # the package itself was not downloaded again
        self.assertEqual(len(self.sync(**one, retry=True)), 1)  # nothing is left to look for


class UnreadPackageTests(Server):
    """A Server update whose package was not read: nothing is known of what it ships."""

    def setUp(self):
        super().setUp()
        digest = self.cfg.modules["demo.dll"].digest
        self.db.upsert_binary("a" * 64, "demo.dll", "10.0.20348.230", 1, 1, 1)
        first = self.db.upsert_update(20348, 230, "KB5005575", "server-2022", "2021-09-14")
        self.db.link(first, "demo.dll", "a" * 64)
        self.db.save_result("a" * 64, "ok", None, digest, None,
                            [("Plain", "symbol", 0x10, None, "pdb")])
        self.db.conn.executemany("INSERT INTO package_scans VALUES (?, ?)",
                                 [(first, "demo.dll"), (first, "other.sys")])
        # The next update is listed, and its package could not be had.
        self.later = self.db.upsert_update(20348, 288, "KB5006699", "server-2022", "2021-10-12")
        self.db.conn.commit()

    def view(self):
        (update,) = browse.search(browse.list_updates(self.cfg, self.db), "KB5006699")
        return browse.details(self.cfg, self.db, update)[0]

    def test_the_file_of_the_update_before_is_not_shown_in_its_place(self):
        view = self.view()
        self.assertEqual((view.state, view.detail, view.sha256, view.offsets),
                         ("missing", browse.UNREAD, "", []))
        updates = browse.list_updates(self.cfg, self.db)
        self.assertEqual(
            [(s.updates, s.value, s.why)
             for s in browse.history(self.cfg, self.db, updates, "demo.dll", ["Plain"])["Plain"]],
            [(1, 0x10, None), (1, None, browse.UNREAD)])
        *_, found = browse.lookup(self.cfg, self.db, updates)
        self.assertEqual([u.kb for u in browse.updates_with(found, updates, ["plain"])],
                         ["KB5005575"])  # the filter of the TUI follows the same rule

    def test_once_the_package_was_read_a_file_it_does_not_ship_comes_from_before(self):
        self.db.conn.execute("INSERT INTO package_scans VALUES (?, 'demo.dll')", (self.later,))
        view = self.view()
        self.assertEqual((view.state, view.carried_from, view.sha256),
                         ("ok", "KB5005575 (.230)", "a" * 64))

    def test_it_is_asked_again_when_the_build_is_looked_up(self):
        (update,) = browse.search(browse.list_updates(self.cfg, self.db), "KB5006699")
        self.assertTrue(sync.incomplete(self.cfg, self.db, update))


class SharedLineTests(Catalog):
    CONFIG = SHARED

    def test_an_update_known_through_the_index_is_listed_once(self):
        # The same KB was once listed as a Server update, and its package gave nothing.
        self.db.upsert_binary("a" * 64, "demo.dll", "10.0.26100.2033", 1, 1, 1)
        self.db.link(self.db.upsert_update(26100, 2033, "KB5044284", "11-24H2", "2024-10-08"),
                     "demo.dll", "a" * 64)
        self.db.upsert_update(26100, 2033, "KB5044284", "server-2025", "2024-10-08")
        self.db.conn.commit()
        (only,) = browse.search(browse.list_updates(self.cfg, self.db), "KB5044284")
        self.assertEqual((only.label, only.edition), ("11-24H2", "Windows 11 24H2"))
        self.assertEqual(browse.details(self.cfg, self.db, only)[0].sha256, "a" * 64)

    def test_updates_the_index_already_lists_are_not_read_from_packages(self):
        # KB5044284 came with the index of the client version, files included.
        self.db.upsert_binary("a" * 64, "demo.dll", "10.0.26100.2033", 1, 1, 1)
        self.db.link(self.db.upsert_update(26100, 2033, "KB5044284", "11-24H2", "2024-10-08"),
                     "demo.dll", "a" * 64)
        said = self.sync(only={26100: {"KB5044284", "KB5046617"}})
        self.assertEqual(said[:2], ["  Windows Server 2025: 2 updates on Microsoft's list, "
                                    "1 shared with Windows 10/11, 1 new",
                                    "  Windows Server 2025: 1 update to read from its package"])
        self.assertEqual([kb for kb, _ in self.read], ["KB5046617"])
        self.assertEqual(self.update("KB5046617")["label"], "server-2025")
        # An update of the server alone is named and numbered as such; the other one is shared.
        mine, shared = browse.search(browse.list_updates(self.cfg, self.db), "26100")
        self.assertEqual((mine.kb, mine.edition, browse.builds(self.cfg, mine)),
                         ("KB5046617", "Windows Server 2025", ["26100.2314"]))
        self.assertEqual((shared.kb, shared.edition),
                         ("KB5044284", "Windows 11 24H2 / Server 2025"))

    def test_an_update_is_named_after_the_versions_that_get_it_and_found_by_them(self):
        # Microsoft lists KB5044284 and KB5046617 for the server. The index has the first,
        # and a later update of the client version that the server does not get.
        self.db.upsert_binary("a" * 64, "demo.dll", "10.0.26100.2033", 1, 1, 1)
        for ubr, kb, date in ((2033, "KB5044284", "2024-10-08"), (2454, "KB5046740", "2024-11-21")):
            self.db.link(self.db.upsert_update(26100, ubr, kb, "11-24H2", date),
                         "demo.dll", "a" * 64)
        self.sync(only={26100: {"KB5046617"}})
        updates = browse.list_updates(self.cfg, self.db)
        self.assertEqual({u.kb: u.edition for u in updates}, {
            "KB5044284": "Windows 11 24H2 / Server 2025",
            "KB5046617": "Windows Server 2025",
            "KB5046740": "Windows 11 24H2",
        })
        found = lambda text: sorted(u.kb for u in browse.search(updates, text))  # noqa: E731
        self.assertEqual(found("server 2025"), ["KB5044284", "KB5046617"])
        self.assertEqual(found("windows 11 24h2"), ["KB5044284", "KB5046740"])
        self.assertEqual(found("26100"), ["KB5044284", "KB5046617", "KB5046740"])
        # The newest update of each version: here they are two different ones...
        self.assertEqual(sorted(u.kb for u in browse.latest(updates)), ["KB5046617", "KB5046740"])
        # ...and one alone when the newest is an update both get.
        self.assertEqual([u.kb for u in browse.latest(updates[-1:])], ["KB5044284"])
        # The line as a whole, as `history` names it, is the line of both.
        self.assertEqual(browse.family_name(self.cfg, 26100), "Windows 11 24H2 / Server 2025")
        self.assertEqual(browse.family_name(self.cfg, 20348), "Windows Server 2022")

    def test_an_update_read_from_its_package_then_indexed_is_listed_once_under_one_kb(self):
        self.db.upsert_binary("a" * 64, "demo.dll", "10.0.26100.2033", 1, 1, 1)
        for label in ("server-2025", "11-24H2"):  # the package was read before the index had it
            self.db.link(self.db.upsert_update(26100, 2033, "KB5044284", label, "2024-10-08"),
                         "demo.dll", "a" * 64)
        (only,) = browse.list_updates(self.cfg, self.db)
        self.assertEqual((only.kb, only.label), ("KB5044284", "11-24H2"))

    def test_an_update_known_twice_is_one_though_a_twin_names_its_file_differently(self):
        # The package named the file after the copy of the symbol server, a twin of it;
        # the index after the file itself. Two hashes, one update.
        for label, sha in (("server-2025", "b"), ("11-24H2", "a")):
            self.db.upsert_binary(sha * 64, "demo.dll", "10.0.26100.2033", 1, 1, 1)
            self.db.link(self.db.upsert_update(26100, 2033, "KB5044284", label, "2024-10-08"),
                         "demo.dll", sha * 64)
        (only,) = browse.list_updates(self.cfg, self.db)
        self.assertEqual((only.kb, only.label), ("KB5044284", "11-24H2"))
        self.assertEqual([u.kb for u in browse.find([only], "26100.2033")], ["KB5044284"])
        # The side that knows more files is the one shown.
        package = next(u["id"] for u in self.db.updates() if u["label"] == "server-2025")
        self.db.upsert_binary("c" * 64, "other.sys", "10.0.26100.2033", 2, 2, 2)
        self.db.link(package, "other.sys", "c" * 64)
        (only,) = browse.list_updates(self.cfg, self.db)
        self.assertEqual(only.label, "server-2025")

    def test_what_a_package_could_not_give_is_forgotten_once_the_index_names_the_file(self):
        # Microsoft lists an update before the index has it: read from its package in
        # between, with one file that could not be read and one the symbol server lacked.
        self.packages = {"KB5044284": {
            "demo.dll": ("10.0.26100.2033", msu.UNREADABLE),
            "other.sys": ("10.0.26100.2033", builders.pa30(self.STAMP, 0x600, b"\0" * 16))}}
        self.sync(only={26100: {"KB5044284"}})
        package = self.update("KB5044284")["id"]
        gone = {"demo.dll": "unreadable:demo.dll:10.0.26100.2033",
                "other.sys": f"unlocated:other.sys:{self.STAMP:08x}:1536"}
        self.assertEqual({m: f["sha256"] for m, f in self.files_of(package).items()}, gone)
        # The index then names demo.dll for the client version, which gets that update too.
        self.db.upsert_binary("a" * 64, "demo.dll", "10.0.26100.2033", 1, 1, 1)
        self.db.link(self.db.upsert_update(26100, 2033, "KB5044284", "11-24H2", "2024-10-08"),
                     "demo.dll", "a" * 64)
        self.sync()
        # Of the two only the file the index does not name is still said to be missing.
        self.assertEqual({m: f["sha256"] for m, f in self.files_of(package).items()},
                         {"other.sys": gone["other.sys"]})
        self.assertIsNone(self.db.binary(gone["demo.dll"]))
        (shown,) = browse.find(browse.list_updates(self.cfg, self.db), "KB5044284")
        self.assertEqual(shown.label, "11-24H2")  # the side with a file in hand

    def test_of_an_update_known_twice_the_side_with_more_files_in_hand_is_shown(self):
        # The index names the new file of an update some days before it says where to get
        # it. The package, read in between, gave the file itself.
        self.db.upsert_binary("a" * 64, "demo.dll", None, None, None, None)
        self.db.save_result("a" * 64, "unavailable", "index has no timestamp/image size", "x",
                            None, [])
        self.db.upsert_binary("b" * 64, "demo.dll", "10.0.26100.2033", 1, 1, 1)
        for label, sha in (("11-24H2", "a"), ("server-2025", "b")):
            self.db.link(self.db.upsert_update(26100, 2033, "KB5044284", label, "2024-10-08"),
                         "demo.dll", sha * 64)
        (only,) = browse.list_updates(self.cfg, self.db)
        self.assertEqual(only.label, "server-2025")
        # Once the index says where the file is, its side is the one shown again.
        self.db.upsert_binary("a" * 64, "demo.dll", "10.0.26100.2033", 1, 1, 1)
        (only,) = browse.list_updates(self.cfg, self.db)
        self.assertEqual(only.label, "11-24H2")

    def test_a_version_named_among_other_words_is_not_cut_into_its_words(self):
        for line, ubr, kb, label in ((20348, 3807, "KB5060526", "server-2022"),
                                     (26100, 4349, "KB5060842", "server-2025")):
            self.db.upsert_update(line, ubr, kb, label, "2025-06-10")
        self.db.conn.commit()
        updates = browse.list_updates(self.cfg, self.db)
        # "2025" alone is in the date of every update of that year: one of Server 2022 too.
        self.assertEqual(browse.terms(updates, "server 2025 2025-06"), ["server 2025", "2025-06"])
        self.assertEqual([u.kb for u in browse.search(updates, "server 2025 2025-06")],
                         ["KB5060842"])

    def test_the_newest_update_of_a_build_two_versions_share_says_whose_it_is_not(self):
        self.db.upsert_binary("a" * 64, "demo.dll", "10.0.26100.2033", 1, 1, 1)
        for ubr, kb, date in ((2033, "KB5044284", "2024-10-08"), (2454, "KB5046740", "2024-11-21")):
            self.db.link(self.db.upsert_update(26100, ubr, kb, "11-24H2", date),
                         "demo.dll", "a" * 64)
        self.sync(only={26100: {"KB5046617"}})  # of the server alone, 2024-11-12
        updates = browse.list_updates(self.cfg, self.db)

        def pick(query: str) -> tuple[str, str]:
            said = io.StringIO()
            with contextlib.redirect_stderr(said):
                chosen = cli._pick(self.cfg, updates, query)
            return chosen.kb, said.getvalue()

        # 26100 is the build of both: the newest update is not one the server gets.
        self.assertEqual(pick("26100 latest"), ("KB5046740", (
            "26100.2454 is the newest update of Windows 11 24H2. The newest of Windows Server "
            "2025 is 26100.2314 (KB5046617): name the version to get it.\n")))
        # Asked by its name, a version gets its own newest and nothing is to be said.
        self.assertEqual(pick("server 2025 latest"), ("KB5046617", ""))
        self.assertEqual(pick("24h2 latest"), ("KB5046740", ""))


class OwnHistoryPageTests(Catalog):
    """A Server version listed on a support page of its own instead of the common one."""

    CONFIG = CONFIG + """
[[editions]]
label = "server-23h2"
name = "Windows Server 23H2"
build = 25398
catalog_title = "server operating system"
history_url = "https://support.test/server-23h2-history"
"""

    def test_its_updates_are_taken_from_that_page(self):
        self.web.pages["https://support.test/server-23h2-history"] = (
            "<a>May 12, 2026&mdash;KB5087541 (OS Build 25398.2330)</a>")
        said = self.sync(only={25398: {"KB5087541"}})
        self.assertEqual(said[0], "  Windows Server 23H2: 1 update on Microsoft's list, 1 new")
        update = self.update("KB5087541")
        self.assertEqual((update["line"], update["ubr"], update["released"]),
                         (25398, 2330, "2026-05-12"))


class NewUpdateTests(Catalog):
    """A Server update released since the last run. Only Microsoft's page tells that it
    exists, so the page is read before an update is chosen, not after."""

    def setUp(self):
        super().setUp()
        for target, name, result in ((media, "sync", None), (resolve, "resolve_all", {})):
            patch = unittest.mock.patch.object(target, name, return_value=result)
            patch.start()
            self.addCleanup(patch.stop)

    def some(self, pick, said: list[str] | None = None) -> list[str]:
        log = (lambda _: None) if said is None else said.append
        chosen, _ = sync.some(self.cfg, self.db, pick, log=log)
        return [u.kb for u in chosen]

    def test_the_newest_update_is_the_newest_one_listed_not_the_newest_one_known(self):
        self.sync(only={20348: {"KB5005575"}})  # the only update there was at the last run
        self.read.clear()
        self.assertEqual(self.some(browse.latest), ["KB5006699"])
        self.assertEqual([kb for kb, _ in self.read], ["KB5006699"])

    def test_an_update_the_database_never_saw_can_be_asked_for(self):
        self.assertEqual(self.some(lambda ups: browse.search(ups, "KB5006699")), ["KB5006699"])
        self.assertEqual([kb for kb, _ in self.read], ["KB5006699"])  # no other package is read

    def test_the_updates_that_were_not_asked_for_are_listed_unread(self):
        self.some(browse.latest)
        (older,) = browse.search(browse.list_updates(self.cfg, self.db), "KB5005575")
        self.assertEqual({(v.state, v.detail) for v in browse.details(self.cfg, self.db, older)},
                         {("missing", browse.UNREAD)})
        self.assertTrue(sync.incomplete(self.cfg, self.db, older))  # asking for it reads it

    def test_the_page_is_fetched_once_and_a_failure_is_said_once(self):
        said: list[str] = []
        self.some(browse.latest, said)
        self.assertEqual(self.web.asked.count(("GET", catalog.HISTORY_URL)), 1)
        self.assertEqual([line for line in said if "Microsoft's list" in line],
                         ["  Windows Server 2022: 2 updates on Microsoft's list, 2 new"])
        # At the next run both are known: the list is the same, and nothing on it is new.
        said.clear()
        self.some(browse.latest, said)
        self.assertEqual([line for line in said if "Microsoft's list" in line],
                         ["  Windows Server 2022: 2 updates on Microsoft's list, none new"])
        self.web.pages[catalog.HISTORY_URL] = requests.ConnectionError("no route to host")
        said.clear()
        self.some(browse.latest, said)
        self.assertEqual([line for line in said if line.startswith("  Windows Server 2022")],
                         ["  Windows Server 2022: no route to host"])


class IncompleteTests(Server):
    """Whether asking for a build should first go and fetch something."""

    def setUp(self):
        super().setUp()
        digest = self.cfg.modules["demo.dll"].digest
        self.db.upsert_binary("a" * 64, "demo.dll", "10.0.20348.230", 1, 1, 1)
        self.update = self.db.upsert_update(20348, 230, "KB5005575", "server-2022", "2021-09-14")
        self.db.link(self.update, "demo.dll", "a" * 64)
        self.db.save_result("a" * 64, "ok", None, digest, None, [])

    def incomplete(self) -> bool:
        (update,) = browse.search(browse.list_updates(self.cfg, self.db), "KB5005575")
        return sync.incomplete(self.cfg, self.db, update)

    def test_a_module_without_a_file_counts_until_it_was_looked_for(self):
        self.assertTrue(self.incomplete())  # other.sys was never indexed at all
        self.db.upsert_binary("f" * 64, "other.sys", "10.0.20348.1", 2, 2, 2)
        self.assertTrue(self.incomplete())  # indexed, but this package was not read for it
        self.db.conn.execute("INSERT INTO package_scans VALUES (?, 'other.sys')", (self.update,))
        self.assertFalse(self.incomplete())  # read: the update does not ship it, that is all

    def test_the_release_media_counts_until_it_was_read(self):
        base = self.db.upsert_update(20348, None, "BASE", "server-2022", None)
        self.db.upsert_binary("f" * 64, "other.sys", "10.0.20348.1", 2, 2, 2)
        (rtm,) = browse.search(browse.list_updates(self.cfg, self.db), "rtm")
        self.assertTrue(sync.incomplete(self.cfg, self.db, rtm))
        self.db.conn.executemany("INSERT INTO package_scans VALUES (?, ?)",
                                 [(base, "demo.dll"), (base, "other.sys")])
        self.assertFalse(sync.incomplete(self.cfg, self.db, rtm))


class PackageUrlTests(unittest.TestCase):
    KB = "KB5006699"
    ARM, CLIENT, SERVER, DOTNET = (f"{n}{n}{n}{n}{n}{n}{n}{n}-0000-4000-8000-000000000000"
                                   for n in "abcd")
    TITLES = {
        ARM: "2021-10 Cumulative Update for Microsoft server operating system version 21H2 "
             "for ARM64-based Systems (KB5006699)",
        CLIENT: "2021-10 Cumulative Update for Windows 10 Version 21H2 for x64-based Systems "
                "(KB5006699)",
        SERVER: "2021-10 Cumulative Update for Microsoft server operating system version 21H2 "
                "for x64-based Systems (KB5006699)",
        DOTNET: "2021-10 Cumulative Update for .NET Framework 3.5 and 4.8 for Windows 10 "
                "Version 21H2 for x64 (KB5006699)",
    }
    LINKS = ("downloadInformation[0].files[0].url = 'https://catalog.sf.dl.test/c/"
             "windows10.0-kb5005039-x64_1.msu';\ndownloadInformation[0].files[1].url = "
             "'https://catalog.sf.dl.test/c/windows10.0-kb5006699-x64_2.msu';")

    def url(self, listed, words=("server operating system",), dialog=LINKS):
        page = "".join(
            f'<a id="{i}_link" href="javascript:void(0);" onclick=\'goToDetails("{i}");\' '
            f'class="contentTextItemSpacerNoBreakLink">\n      {self.TITLES[i]}\n   </a>'
            for i in listed)
        self.posted = []

        def answer(url, kwargs):
            self.posted.append(kwargs["data"]["updateIDs"])
            return dialog

        self.web = builders.Web({catalog.SEARCH_URL: page, catalog.DOWNLOAD_URL: answer})
        return catalog.package_url(self.KB, list(words), self.web)

    def test_the_x64_package_whose_title_has_the_words_is_chosen(self):
        link = self.url([self.ARM, self.CLIENT, self.SERVER, self.DOTNET])
        self.assertEqual(link, "https://catalog.sf.dl.test/c/windows10.0-kb5006699-x64_2.msu")
        self.assertEqual(len(self.posted), 1)
        self.assertIn(self.SERVER, self.posted[0])

    def test_an_update_published_once_under_the_client_name_is_taken(self):
        self.url([self.DOTNET, self.ARM, self.CLIENT])
        self.assertIn(self.CLIENT, self.posted[0])

    def test_no_x64_package_and_no_link_are_said(self):
        with self.assertRaisesRegex(LookupError, "KB5006699: no matching x64 package"):
            self.url([self.ARM, self.DOTNET])
        with self.assertRaisesRegex(LookupError, "KB5006699: the Update Catalog returned no download link"):
            self.url([self.SERVER], dialog="<html>Try again later</html>")

    def test_a_link_for_another_kb_is_used_when_it_is_the_only_one(self):
        only = "url = 'https://catalog.sf.dl.test/c/windows10.0-kb5005039-x64_1.cab';"
        self.assertEqual(self.url([self.SERVER], dialog=only),
                         "https://catalog.sf.dl.test/c/windows10.0-kb5005039-x64_1.cab")

    def test_a_link_over_https_is_the_one_taken(self):
        both = ("url = 'http://download.test/c/windows10.0-kb5006699-x64_1.msu';\n"
                "url = 'https://catalog.sf.dl.test/c/windows10.0-kb5006699-x64_1.msu';")
        self.assertEqual(self.url([self.SERVER], dialog=both),
                         "https://catalog.sf.dl.test/c/windows10.0-kb5006699-x64_1.msu")

    def test_a_refusal_of_the_catalog_is_an_error_not_a_missing_package(self):
        refused = builders.Web(otherwise=builders.Reply("Too many requests", status=429))
        with self.assertRaises(requests.HTTPError):
            catalog.package_url(self.KB, ["server operating system"], refused)

    def test_a_package_is_the_file_the_catalog_names_or_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp) / "KB1.msu"
            package.write_bytes(b"the package")
            sha1 = hashlib.sha1(b"the package").hexdigest()
            address = "http://download.test/c/windows10.0-kb1-x64_{}.msu"
            self.assertEqual(catalog.named_sha1(address.format(sha1.upper())), sha1)
            catalog.check(package, address.format(sha1))  # that file: however it came
            with self.assertRaisesRegex(OSError, "not the file the Update Catalog names"):
                catalog.check(package, address.format("0" * 40))  # cut short, or another one
            # Without a checksum in its name, https is all that vouches for it.
            catalog.check(package, "https://download.test/c/KB1.msu")
            with self.assertRaisesRegex(OSError, "without https and without a checksum"):
                catalog.check(package, "http://download.test/c/KB1.msu")


class DownloadTests(unittest.TestCase):
    URL = "https://download.test/KB1.msu"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dest = Path(self.tmp.name) / "KB1.msu"
        self.ranges: list[str | None] = []

    def web(self, *answers) -> builders.Web:
        """A server that gives *answers* one after the other, and notes the range asked."""
        left = list(answers)

        def answer(url, kwargs):
            self.ranges.append(kwargs["headers"].get("Range"))
            return left.pop(0)

        return builders.Web({self.URL: answer})

    def test_the_file_replaces_what_an_earlier_run_left(self):
        self.dest.write_bytes(b"left by a run that was stopped, longer than the package")
        catalog.download(self.URL, self.dest, self.web(b"package"))
        self.assertEqual(self.dest.read_bytes(), b"package")
        self.assertEqual(self.ranges, [None])

    def test_a_dropped_connection_is_resumed_where_it_stopped(self):
        web = self.web(builders.Cut(b"first "), builders.Reply(b"second", status=206))
        catalog.download(self.URL, self.dest, web)
        self.assertEqual(self.dest.read_bytes(), b"first second")
        self.assertEqual(self.ranges, [None, "bytes=6-"])

    def test_a_server_that_sends_the_whole_file_again_does_not_double_it(self):
        web = self.web(builders.Cut(b"first "), builders.Reply(b"first second", status=200))
        catalog.download(self.URL, self.dest, web)
        self.assertEqual(self.dest.read_bytes(), b"first second")

    def test_it_gives_up_after_the_attempts_allowed(self):
        web = builders.Web(otherwise=requests.ConnectionError("down"))
        with self.assertRaises(requests.ConnectionError):
            catalog.download(self.URL, self.dest, web, attempts=3)
        self.assertEqual(len(web.asked), 3)

    def test_it_tells_how_much_it_has_of_how_much(self):
        told: list[tuple[int, int]] = []
        sized = lambda body, **more: builders.Reply(  # noqa: E731
            body, headers={"Content-Length": str(len(body))}, **more)
        catalog.download(self.URL, self.dest, self.web(sized(b"package")),
                         progress=lambda *at: told.append(at))
        self.assertEqual(told, [(0, 7), (7, 7)])
        # Resumed, the size is still that of the whole file.
        told.clear()
        web = self.web(builders.Cut(b"first ", headers={"Content-Length": "12"}),
                       sized(b"second", status=206))
        catalog.download(self.URL, self.dest, web, progress=lambda *at: told.append(at))
        self.assertEqual(told, [(0, 12), (6, 12), (6, 12), (12, 12)])
        # A server that does not give the size: 0 stands for it.
        told.clear()
        catalog.download(self.URL, self.dest, self.web(b"package"),
                         progress=lambda *at: told.append(at))
        self.assertEqual(told, [(0, 0), (7, 0)])

    def test_what_is_said_of_a_download_is_its_size_then_how_far_it_is_now_and_then(self):
        def said_of(total: int) -> list[str]:
            said: list[str] = []
            clock = iter((0, 3, 12, 13, 30))  # seconds, at each piece that arrives
            with unittest.mock.patch.object(catalog.time, "monotonic", lambda: next(clock)):
                progress = catalog._downloading(said.append, "KB1 (20348.1)")
                for have in (0, 50_000_000, 200_000_000, 210_000_000, 334_000_000):
                    progress(have, total)
            return said

        self.assertEqual(said_of(334_000_000), [
            "  KB1 (20348.1): downloading the package (334 MB)...",
            "  KB1 (20348.1): 200 of 334 MB downloaded",  # ten seconds later, not at each piece
        ])  # the end is not said: the next step is
        self.assertEqual(said_of(0), [
            "  KB1 (20348.1): downloading the package...",
            "  KB1 (20348.1): 200 MB downloaded",
            "  KB1 (20348.1): 334 MB downloaded",
        ])


class PackageReadingTests(unittest.TestCase):
    """Packages as 7z sees them: archives inside archives."""

    COMPONENT = "amd64_microsoft-windows-demo_31bf3856ad364e35_{}_none_0123abcd"

    def read(self, files: dict[str, bytes], modules=("demo.dll", "other.sys")) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            package, work = Path(tmp) / "KB1.msu", Path(tmp) / "work"
            package.write_bytes(builders.wim(files))
            work.mkdir()
            found = msu.module_files(package, work, set(modules))
            self.assertEqual(list(work.iterdir()), [])  # nothing is left in the work folder
            return found

    def test_the_x64_copy_with_the_highest_version_is_taken_from_the_nested_archives(self):
        inner = builders.wim({
            self.COMPONENT.format("10.0.20348.261") + "/f/demo.dll": b"PA30 older",
            self.COMPONENT.format("10.0.20348.288") + "/f/demo.dll": b"PA30 newer",
            self.COMPONENT.format("10.0.20348.288") + "/r/demo.dll": b"PA30 back to the release",
            self.COMPONENT.format("10.0.20348.230") + "/other.sys": b"MZ whole file",
            "wow64_microsoft-windows-demo_31bf3856ad364e35_10.0.20348.300_none_0123abcd"
            "/f/demo.dll": b"PA30 32-bit",
            self.COMPONENT.format("10.0.20348.300") + "/f/untracked.dll": b"PA30 other",
        })
        stack = builders.wim({self.COMPONENT.format("10.0.20348.999") + "/f/demo.dll": b"PA30 no"})
        found = self.read({"Windows10.0-KB1-x64.wim": inner, "note.txt": b"read me",
                           "SSU-20348.999-x64.cab": stack, "WSUSSCAN.cab": stack})
        self.assertEqual(found, {"demo.dll": ("10.0.20348.288", b"PA30 newer"),
                                 "other.sys": ("10.0.20348.230", b"MZ whole file")})

    def test_a_file_under_n_is_whole_and_is_taken_as_it_is_or_reported_unreadable(self):
        image = builders.pe(version="10.0.26100.1150")
        found = self.read({
            self.COMPONENT.format("10.0.26100.1150") + "/n/demo.dll": image,
            self.COMPONENT.format("10.0.26100.1150") + "/n/other.sys": b"neither a file nor a delta",
        })
        self.assertEqual(found, {"demo.dll": ("10.0.26100.1150", image),
                                 "other.sys": ("10.0.26100.1150", msu.UNREADABLE)})

    def test_a_cabinet_of_numbered_files_is_read_through_its_manifest(self):
        manifest = (
            '<File id="1" name="' + self.COMPONENT.format("10.0.14393.8519") + '\\demo.dll" '
            'length="9"><Hash value="00"/><Delta><Source type="PA30" name="709"><Hash value="00"/>'
            '</Source><Basis file="1"/></Delta></File>')
        found = self.read({"_manifest_.cix.xml": manifest.encode(), "709": b"PA30 numbered",
                           "5": b"PA30 another file"})
        self.assertEqual(found, {"demo.dll": ("10.0.14393.8519", b"PA30 numbered")})

    def psf(self, kind: str) -> dict:
        index = (
            '<File id="1" name="' + self.COMPONENT.format("10.0.26100.1150") + '\\f\\demo.dll" '
            f'length="9"><Hash alg="SHA256" value="{"AB" * 32}" /><Delta><Source type="{kind}" '
            'offset="16" length="11"><Hash alg="SHA256" value="FF" /></Source></Delta></File>')
        return self.read({"express.psf": b"-" * 16 + b"PA30 in psf" + b"-" * 8,
                          "express.wim": builders.wim({"express.psf.cix.xml": index.encode()})})

    def test_a_single_payload_file_is_read_through_its_index(self):
        self.assertEqual(self.psf("RAW"), {"demo.dll": ("10.0.26100.1150", b"PA30 in psf")})

    def test_a_payload_compressed_once_more_is_unreadable_without_ms_delta(self):
        with unittest.mock.patch.object(msu, "_ms_delta", return_value=None):
            self.assertEqual(self.psf("PA30"), {"demo.dll": ("10.0.26100.1150", msu.UNREADABLE)})
        self.assertEqual(self.psf("XYZ"), {"demo.dll": ("10.0.26100.1150", msu.UNREADABLE)})

    def test_an_inner_archive_7z_cannot_read_is_an_error_too(self):
        with tempfile.TemporaryDirectory() as tmp:
            package, work = Path(tmp) / "KB1.msu", Path(tmp) / "work"
            package.write_bytes(builders.wim({"Windows10.0-KB1-x64.cab": b"cut short on the way"}))
            work.mkdir()
            with self.assertRaisesRegex(OSError, "7z could not read Windows10.0-KB1-x64.cab"):
                msu.module_files(package, work, {"demo.dll"})

    def test_a_file_a_component_installs_can_be_named_like_an_archive_without_being_one(self):
        # As in the Server 2022 packages of December 2026: the package is read all the same.
        guard = self.COMPONENT.format("10.0.20348.6016").replace("demo", "dynamic-image")
        found = self.read({
            self.COMPONENT.format("10.0.20348.6016") + "/demo.dll": b"PA30 the file looked for",
            guard + "/windowsdefenderapplicationguard.wim": b"PA30 not an image 7z can open",
        })
        self.assertEqual(found, {"demo.dll": ("10.0.20348.6016", b"PA30 the file looked for")})

    def test_a_payload_file_without_its_index_is_an_error_not_a_package_that_ships_nothing(self):
        with self.assertRaisesRegex(OSError, "express.wim does not list what express.psf holds"):
            self.read({"express.psf": b"-" * 40,
                       "express.wim": builders.wim({"another.xml": b"<x/>"})})

    def test_a_name_from_inside_a_package_is_neither_a_switch_nor_a_way_out(self):
        for reader in (msu, media):
            asked: list[list[str]] = []
            done = subprocess.CompletedProcess([], 0, "", "")
            with unittest.mock.patch.object(reader.subprocess, "run",
                                            lambda args, **more: (asked.append(args), done)[1]):
                reader._extract(Path("/work/KB1.cab"), Path("/work/out"), ["-oelsewhere", "@list"])
            (args,) = asked
            self.assertEqual(args[args.index("--") + 1:], ["/work/KB1.cab", "-oelsewhere", "@list"])
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(msu._extracted(Path(tmp), "a\\b.dll"), Path(tmp).resolve() / "a/b.dll")
            for name in ("../outside", "/etc/passwd", "a/../../outside"):
                with self.assertRaisesRegex(OSError, "outside of itself"):
                    msu._extracted(Path(tmp), name)

    @unittest.skipUnless(HAVE_7Z, "7z is not installed")
    def test_a_package_7z_cannot_read_is_an_error_not_a_package_that_ships_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp) / "KB1.msu"
            package.write_bytes(b"<html>an error page saved as a package</html>")
            with self.assertRaisesRegex(OSError, "7z could not read KB1.msu"):
                msu.module_files(package, Path(tmp), {"demo.dll"})


class Media(Server):
    """The installation image: an archive holding sources/install.wim."""

    NAME = "media.bin"

    def media(self, files: dict[str, bytes]) -> Path:
        path = self.cfg.root / "iso" / self.NAME
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(builders.wim({"sources/install.wim": builders.wim(files),
                                       "setup.exe": b"MZ setup"}))
        return path

    def sync(self, **more) -> list[str]:
        said: list[str] = []
        media.sync(self.cfg, self.db, log=said.append, **more)
        return said

    def base(self):
        return next(u for u in self.db.updates() if u["kb"] == "BASE")



class MediaTests(Media):
    def test_the_release_files_are_recorded_as_the_base_of_the_version(self):
        image, driver = self.image("10.0.20348.1"), self.image("10.0.20348.1", self.STAMP + 1)
        self.media({"Windows/System32/demo.dll": image,
                    "Windows/System32/drivers/other.sys": driver,
                    "Windows/SysWOW64/demo.dll": b"MZ the 32-bit copy",
                    "Windows/System32/untracked.dll": b"MZ"})
        said = self.sync()
        self.assertEqual(said[0], "  Windows Server 2022: reading 2 module(s) from media.bin")
        base = self.base()
        self.assertEqual((base["line"], base["ubr"], base["label"]), (20348, None, "server-2022"))
        files = self.files_of(base["id"])
        self.assertEqual({m: (r["sha256"], r["version"], r["exact"]) for m, r in files.items()}, {
            "demo.dll": (hashlib.sha256(image).hexdigest(), "10.0.20348.1", 1),
            "other.sys": (hashlib.sha256(driver).hexdigest(), "10.0.20348.1", 1),
        })
        # The file itself is kept where the resolver looks for it: no twin can take its place.
        cached = self.cfg.cache_dir / "demo.dll" / f"{self.STAMP:08X}9000" / "demo.dll"
        self.assertEqual(cached.read_bytes(), image)
        self.assertEqual(sorted(p.name for p in self.cfg.cache_dir.iterdir()),
                         ["demo.dll", "other.sys"])  # the work folders are gone
        self.assertEqual(self.sync(), [])  # read once per module
        self.assertEqual(self.web.asked, [])

    def test_a_file_that_says_nothing_about_the_release_is_skipped_and_named(self):
        self.db.upsert_update(20348, 230, "KB5005575", "server-2022", "2021-09-14")
        self.media({"Windows/System32/demo.dll": self.image("10.0.19041.1"),
                    "Windows/System32/drivers/other.sys": self.image("10.0.20348.300")})
        said = self.sync()
        self.assertIn("  demo.dll 10.0.19041.1: not a 20348 file, skipped", said)
        self.assertIn("  other.sys 10.0.20348.300: newer than the first update, skipped", said)
        self.assertEqual(self.files_of(self.base()["id"]), {})

    def test_an_image_without_any_tracked_file_is_not_unpacked_whole(self):
        self.media({"Windows/System32/untracked.dll": b"MZ", "Windows/notepad.exe": b"MZ notepad"})
        taken: list[list[str]] = []
        real = media._extract
        with unittest.mock.patch.object(media, "_extract", lambda archive, dest, names: (
                taken.append(list(names)), real(archive, dest, names))[1]):
            self.sync()
        # The image out of the media. Asked for no name, 7z would unpack the whole image.
        self.assertEqual(taken, [["sources/install.wim"]])
        self.assertEqual(self.files_of(self.base()["id"]), {})
        self.assertEqual(self.read_modules(self.base()["id"]), {"demo.dll", "other.sys"})

    def test_a_file_without_a_version_is_skipped(self):
        self.media({"Windows/System32/demo.dll": self.image(None)})
        self.assertIn("  demo.dll: not an x64 file with a version, skipped", self.sync())

    def test_only_the_versions_asked_for(self):
        self.media({"Windows/System32/demo.dll": self.image("10.0.20348.1")})
        self.assertEqual(self.sync(labels={"server-2025"}), [])
        self.assertEqual([u["kb"] for u in self.db.updates()], [])

    def test_a_missing_image_is_reported_and_looked_for_again_next_time(self):
        builders.seven_zip(self)
        said = self.sync()
        self.assertEqual(said,
                         ["  Windows Server 2022: iso/media.bin not found, release files not read"])
        self.assertEqual(self.read_modules(self.base()["id"]), set())

    def test_without_7z_the_image_is_not_looked_for(self):
        builders.seven_zip(self, installed=False)
        said = self.sync()
        self.assertEqual(said, ["  Windows Server 2022: 7z is not installed, release files not read"])
        self.assertEqual(self.read_modules(self.base()["id"]), set())

    def test_an_image_without_install_wim_is_reported(self):
        path = self.cfg.root / "iso" / "media.bin"
        path.parent.mkdir()
        path.write_bytes(builders.wim({"readme.txt": b"not an installation image"}))
        said = self.sync()
        self.assertEqual(said[-1], "  Windows Server 2022: release files not read "
                                   "(ValueError: media.bin: no sources/install.wim)")
        self.assertEqual(self.read_modules(self.base()["id"]), set())


class DownloadedMediaTests(Media):
    """The same image, named by an address instead of a path."""

    ADDRESS = "https://media.test/eval/SERVER_EVAL.iso"
    CONFIG = CONFIG.replace('"iso/media.bin"', f'"{ADDRESS}"')
    NAME = "SERVER_EVAL.iso"

    def test_a_copy_in_the_iso_folder_is_used_without_any_request(self):
        self.media({"Windows/System32/demo.dll": self.image("10.0.20348.1")})
        said = self.sync()
        self.assertEqual(said[0], "  Windows Server 2022: reading 2 module(s) from SERVER_EVAL.iso")
        self.assertIn("demo.dll", self.files_of(self.base()["id"]))
        self.assertEqual(self.web.asked, [])

    def test_it_is_not_downloaded_without_room_for_it(self):
        self.web.pages[self.ADDRESS] = builders.Reply(headers={"Content-Length": str(10**15)})
        builders.seven_zip(self)
        said = self.sync()
        self.assertEqual(len(said), 1)
        self.assertIn("the installation ISO is 1000000.0 GB and needs 2200000 GB free", said[0])
        self.assertEqual(self.web.asked, [("HEAD", self.ADDRESS)])

    def test_it_is_downloaded_read_and_deleted(self):
        image = self.image("10.0.20348.1")
        made = self.media({"Windows/System32/demo.dll": image})
        content = made.read_bytes()
        made.unlink()
        self.web.pages[self.ADDRESS] = builders.Reply(
            content, headers={"Content-Length": str(len(content))})
        said = self.sync()
        self.assertIn("downloading the installation ISO", said[0])
        self.assertIn("save it as iso/SERVER_EVAL.iso", said[0])
        self.assertIn("demo.dll", self.files_of(self.base()["id"]))
        self.assertEqual([method for method, _ in self.web.asked], ["HEAD", "GET"])
        self.assertFalse((self.cfg.cache_dir / ".iso").exists())


class IndexTests(Server):
    ENTRY = {"fileInfo": {"machineType": 0x8664, "version": "10.0.20348.1 (WinBuild.160101.0800)",
                          "timestamp": 7, "virtualSize": 0x9000, "size": 100},
             "windowsVersions": {
                 "server-2022": {"BASE": {"windowsVersionInfo": {"releaseDate": "2021-08-18"}},
                                 "KB5005575": {"updateInfo": {"releaseVersion": "20348.230",
                                                              "releaseDate": "2021-09-14"}},
                                 "KB1": {"updateInfo": {"releaseDate": "2021-09-01"}}},
                 "unknown-version": {"KB2": {"updateInfo": {"releaseVersion": "12345.6",
                                                            "releaseDate": "2022-01-01"}}}}}

    def serve_index(self, module: str, content: dict) -> None:
        self.web.pages[index.INDEX_URL.format(name=module)] = gzip.compress(
            json.dumps(content).encode())

    def test_the_index_of_a_module_is_fetched_and_stored(self):
        self.serve_index("demo.dll", {"a" * 64: self.ENTRY})
        said: list[str] = []
        index.sync(self.cfg, self.db, log=said.append)
        self.assertEqual(said, [
            # The totals of the list, the first release of a version not being an update...
            "  demo.dll        1 binary in      2 updates  (1 binary is new)",
            "  other.sys: other.sys is not in the Winbindex index",
            # ...then what the database did not have, the newest first.
            "  New since the last run: 2 updates, 1 binary.\n"
            "    2022-01-01  12345.6    KB2\n"
            "    2021-09-14  20348.230  KB5005575",
        ])
        said.clear()
        with unittest.mock.patch.object(index, "SHOWN", 1):  # too many to name them all
            self.db.conn.execute("DELETE FROM updates")
            index.sync(self.cfg, self.db, log=said.append)
            self.assertEqual(said[-1], "  New since the last run: 2 updates, 0 binaries.\n"
                                       "    2022-01-01  12345.6  KB2\n"
                                       "    ... and 1 older one")
        said.clear()
        index.sync(self.cfg, self.db, log=said.append)  # the same list again
        self.assertEqual(said, ["  demo.dll        1 binary in      2 updates",
                                "  other.sys: other.sys is not in the Winbindex index",
                                "  Nothing new since the last run."])
        binary = self.db.binary("a" * 64)
        self.assertEqual((binary["version"], binary["timestamp"], binary["image_size"]),
                         ("10.0.20348.1", 7, 0x9000))
        listed = {(u["line"], u["ubr"], u["kb"], u["label"], u["released"])
                  for u in self.db.updates()}
        self.assertEqual(listed, {
            (20348, None, "BASE", "server-2022", "2021-08-18"),
            (20348, 230, "KB5005575", "server-2022", "2021-09-14"),
            (12345, 6, "KB2", "unknown-version", "2022-01-01"),  # a version offsets.toml lacks
        })  # KB1 has no build number: it is left out

    def test_what_cannot_be_read_of_one_module_is_said_and_the_others_go_on(self):
        address = index.INDEX_URL.format(name="demo.dll")
        self.web.pages[address] = b"<html>Service unavailable</html>"
        self.serve_index("other.sys", {"b" * 64: self.ENTRY})
        said: list[str] = []
        index.sync(self.cfg, self.db, log=said.append)
        self.assertTrue(said[0].startswith(
            "  demo.dll: what Winbindex sent could not be read (Not a gzipped file"), said[0])
        self.assertEqual(said[1], "  other.sys       1 binary in      2 updates  (1 binary is new)")
        # A list in another form than the one known: it is said, and nothing of it is kept.
        self.serve_index("demo.dll", {"a" * 64: {"fileInfo": {"machineType": 0x8664},
                                                 "windowsVersions": {"server-2022": ["KB1"]}}})
        self.serve_index("other.sys", ["not", "a", "list", "of", "files"])
        said.clear()
        index.sync(self.cfg, self.db, log=said.append)
        self.assertTrue(said[0].startswith("  demo.dll: the list of Winbindex is not in the form "
                                           "this tool reads (AttributeError"), said[0])
        self.assertEqual(said[1], "  other.sys: what Winbindex sent is not a list of files")
        self.assertIsNone(self.db.binary("a" * 64))
        self.assertIsNotNone(self.db.binary("b" * 64))  # what was known stays

    def test_two_files_of_one_name_that_nothing_tells_apart_are_said(self):
        def one(version, stamp, component):
            return {"fileInfo": {"machineType": 0x8664, "version": version, "timestamp": stamp,
                                 "virtualSize": 0x9000, "size": 100},
                    "windowsVersions": {"server-2022": {"KB5005575": {
                        "updateInfo": {"releaseVersion": "20348.230", "releaseDate": "2021-09-14"},
                        "assemblies": {component: {"assemblyIdentity": {"name": component}}}}}}}

        self.serve_index("demo.dll", {"a" * 64: one("10.0.20348.230", 7, "One"),
                                      "b" * 64: one("10.0.20348.200", 8, "Other")})
        said: list[str] = []
        index.sync(self.cfg, self.db, log=said.append)
        self.assertEqual(said[0], "  demo.dll        2 binaries in      1 update  "
                                  "(2 binaries are new)")
        self.assertEqual(said[1].strip(), "1 update lists several files of this name, and "
                                          "nothing says which one is installed: the newer is kept")
        (update,) = self.db.updates()
        self.assertEqual(self.files_of(update["id"])["demo.dll"]["sha256"], "a" * 64)

    def test_only_the_modules_asked_for_and_a_failure_does_not_stop_the_others(self):
        self.web.pages[index.INDEX_URL.format(name="demo.dll")] = requests.ConnectionError("reset")
        self.serve_index("other.sys", {"b" * 64: self.ENTRY})
        said: list[str] = []
        index.sync(self.cfg, self.db, log=said.append)
        self.assertEqual(said[:2], [
            "  demo.dll: reset",
            "  other.sys       1 binary in      2 updates  (1 binary is new)"])
        self.assertEqual(said[2].splitlines()[0], "  New since the last run: 2 updates, 1 binary.")
        # With no list at all, nothing is concluded: what went wrong was said.
        self.web.pages[index.INDEX_URL.format(name="other.sys")] = requests.ConnectionError("reset")
        said.clear()
        index.sync(self.cfg, self.db, log=said.append)
        self.assertEqual(said, ["  demo.dll: reset", "  other.sys: reset"])
        self.serve_index("other.sys", {"b" * 64: self.ENTRY})
        self.web.asked.clear()
        index.sync(self.cfg, self.db, log=said.append, modules=["other.sys"])
        self.assertEqual(self.web.asked, [("GET", index.INDEX_URL.format(name="other.sys"))])


class SyncTests(Server):
    """What is fetched for a few updates, and in which order for all of them."""

    def setUp(self):
        super().setUp()
        self.calls: list[tuple] = []
        for target, name, result in ((index, "sync", None), (catalog, "listing", {"listed": []}),
                                     (catalog, "sync", None),
                                     (media, "sync", None), (resolve, "fill_versions", None),
                                     (resolve, "resolve_all", {"ok": 1})):
            def stand_in(*args, _name=f"{target.__name__.split('.')[-1]}.{name}",
                         _result=result, **kwargs):
                kwargs.pop("log", None)
                self.calls.append((_name, kwargs))
                return _result

            patch = unittest.mock.patch.object(target, name, stand_in)
            patch.start()
            self.addCleanup(patch.stop)

    def test_everything_is_the_index_the_packages_the_media_then_the_files(self):
        tally = sync.everything(self.cfg, self.db, retry=True, workers=3, log=lambda _: None)
        self.assertEqual(tally, {"ok": 1})
        self.assertEqual(self.calls, [
            ("index.sync", {}), ("catalog.sync", {"retry": True}), ("media.sync", {}),
            ("resolve.resolve_all", {"retry": True, "workers": 3}),
            ("resolve.fill_versions", {}),
        ])
        self.calls.clear()
        self.assertEqual(sync.everything(self.cfg, self.db, resolve_offsets=False,
                                         log=lambda _: None), {})
        self.assertEqual([name for name, _ in self.calls],
                         ["index.sync", "catalog.sync", "media.sync"])

    def test_a_few_updates_fetch_what_they_need_and_nothing_else(self):
        self.db.upsert_binary("a" * 64, "demo.dll", "10.0.20348.230", 1, 1, 1)
        first = self.db.upsert_update(20348, 230, "KB5005575", "server-2022", "2021-09-14")
        self.db.link(first, "demo.dll", "a" * 64)
        self.db.upsert_update(20348, 288, "KB5006699", "server-2022", "2021-10-12")
        self.db.conn.commit()
        chosen, tally = sync.some(self.cfg, self.db, lambda ups: [u for u in ups if u.ubr == 230],
                                  refresh_index=False, log=lambda _: None)
        self.assertEqual(([u.kb for u in chosen], tally), (["KB5005575"], {"ok": 1}))
        self.assertEqual(self.calls, [
            ("index.sync", {"modules": ["other.sys"]}),  # never indexed: just added to the file
            ("catalog.sync", {"only": {20348: {"KB5005575"}}, "listed": None, "retry": False}),
            ("media.sync", {"labels": {"server-2022"}}),  # other.sys has no file in that update
            ("resolve.resolve_all", {"retry": False, "workers": 6, "only": {"a" * 64}}),
            # The index lists the newest files without a version: read here too, for these.
            ("resolve.fill_versions", {"only": {"a" * 64}}),
        ])
        self.calls.clear()
        sync.some(self.cfg, self.db, lambda ups: [], log=lambda _: None)
        # The Server versions are listed before anything is chosen, and from that listing.
        self.assertEqual(self.calls[:3], [
            ("index.sync", {}), ("catalog.listing", {}),
            ("catalog.sync", {"only": {}, "listed": {"listed": []}, "retry": False}),
        ])
        # Told to leave the offsets, the updates are listed with their files and no more.
        self.calls.clear()
        chosen, tally = sync.some(self.cfg, self.db, lambda ups: [u for u in ups if u.ubr == 230],
                                  refresh_index=False, resolve_offsets=False, log=lambda _: None)
        self.assertEqual(([u.kb for u in chosen], tally), (["KB5005575"], {}))
        self.assertEqual([name for name, _ in self.calls],
                         ["index.sync", "catalog.sync", "media.sync"])

    def test_the_number_the_files_give_an_update_is_settled_last_and_said(self):
        # Listed as 20348.230 with a file stamped 233. It is looked at once the files were
        # read: the newest ones are listed without their version.
        self.db.upsert_binary("a" * 64, "demo.dll", "10.0.20348.233", 1, 1, 1)
        self.db.link(self.db.upsert_update(20348, 230, "KB5005575", "server-2022", "2021-09-14"),
                     "demo.dll", "a" * 64)
        self.db.conn.commit()
        said: list[str] = []
        chosen, _ = sync.some(self.cfg, self.db, lambda ups: ups, refresh_index=False,
                              log=said.append)
        self.assertEqual(self.calls[-1][0], "resolve.fill_versions")
        self.assertEqual(said, [
            "1 update takes the number of its files, higher than the one it was listed under:\n"
            "  20348.233  KB5005575  (listed as 20348.230)\n"
            "  No update ships a file newer than itself: a file stamped with the higher\n"
            "  number makes it the update's. The update is still found by the lower one."])
        # What was chosen is returned as it is listed from now on.
        self.assertEqual([u.build for u in chosen], ["20348.233"])
        self.assertEqual(browse.listed_as(self.cfg, chosen[0], "20348.233"),
                         "Microsoft's list has this update as 20348.230. It ships files stamped "
                         "10.0.20348.233, and no update ships a file newer than itself.")
        # Said once: the next update finds nothing to renumber, offsets read or not.
        for run in (lambda: sync.everything(self.cfg, self.db, log=said.append),
                    lambda: sync.everything(self.cfg, self.db, resolve_offsets=False,
                                            log=said.append)):
            said.clear()
            run()
            self.assertEqual([text.splitlines()[0] for text in said], [
                "Windows 10 and 11: reading which updates exist and which files they install...",
                "Windows Server: reading which updates exist..."])

    def test_an_update_says_what_it_reads_from_where_and_what_its_numbers_are(self):
        # The lines of a step are numbers: what they count and where they come from is
        # said above them, for nobody to have to look it up.
        for run in (lambda log: sync.everything(self.cfg, self.db, log=log),
                    lambda log: sync.some(self.cfg, self.db, lambda ups: [], log=log)):
            said: list[str] = []
            run(said.append)
            windows, servers = said
            self.assertEqual(windows.splitlines()[0], "Windows 10 and 11: reading which updates "
                                                      "exist and which files they install...")
            for words in ("Source: Winbindex (winbindex.m417z.com)", "the 2 files tracked in",
                          'a "binary" is one', "how many updates install one of them",
                          "Windows Server is not in Winbindex"):
                self.assertIn(words, windows)
            self.assertEqual(servers.splitlines()[0],
                             "Windows Server: reading which updates exist...")
            for words in ("the list Microsoft publishes", '"shared with Windows 10/11" counts',
                          "from the Microsoft Update Catalog", '"new" is an update'):
                self.assertIn(words, servers)
            self.assertTrue(all(line.startswith("  ") for text in said
                                for line in text.splitlines()[1:]))  # under their title
        # Without a Server version in offsets.toml, nothing is said of them.
        clients = replace(self.cfg, editions=tuple(
            replace(e, catalog_title=None) for e in self.cfg.editions))
        said = []
        sync.everything(clients, self.db, log=said.append)
        self.assertEqual((len(said), "Server" in said[0]), (1, False))
        # One update completed when it is asked for is not an update of the database.
        said = []
        sync.some(self.cfg, self.db, lambda ups: [], refresh_index=False, log=said.append)
        self.assertEqual(said, [])


if __name__ == "__main__":
    unittest.main()
