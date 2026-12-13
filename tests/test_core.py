"""Offline tests of the configuration, the lookups, the commands and the TUI.
Run with: python -m unittest discover tests -v"""

import contextlib
import hashlib
import io
import json
import os
import shutil
import sqlite3
import struct
from dataclasses import replace
import tempfile
import unittest
import unittest.mock
import zipfile
from pathlib import Path

from rich.text import Text

import builders
from winoffsets import browse, catalog, cli, edr, index, media, msu, sync, tui
from winoffsets.config import ConfigError, Edition, Scan, load, parse_pattern, parse_symbol
from winoffsets.db import DB, version_key
from winoffsets.pdb import plain_name
from winoffsets.pe import PE
from winoffsets.resolve import scan_target

CONFIG = """
[[editions]]
label = "22H2"
name = "Windows 10 22H2"
build = 19045
line = 19041
released = "2021-01-01"
[[editions]]
label = "2004"
name = "Windows 10 2004"
build = 19041
[modules."Demo.dll"]
symbols = ["Plain", "Stored = First | Second"]
fields = ["_S.Member"]
"""


def setUpModule():
    builders.offline()


def entry(version, timestamp, releases):
    return {
        "fileInfo": {"machineType": 0x8664, "version": version + " (WinBuild)",
                     "timestamp": timestamp, "virtualSize": 0x1000, "size": 10},
        "windowsVersions": releases,
    }


def kb(build, date):
    return {"updateInfo": {"releaseVersion": build, "releaseDate": date}}


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        path = Path(self.tmp.name) / "offsets.toml"
        path.write_text(CONFIG)
        self.cfg = load(path)
        self.db = DB(self.cfg.db_path)
        index.ingest(self.cfg, self.db, "demo.dll", {
            "a" * 64: entry("10.0.19041.1", 1, {"2004": {"BASE": {}}}),
            "b" * 64: entry("10.0.19041.500", 2, {"2004": {"KB1": kb("19041.500", "2020-09-08")}}),
            "c" * 64: entry("10.0.19041.900", 3, {"22H2": {"KB3": kb("19045.900", "2021-03-09")}}),
            "d" * 64: {"fileInfo": {"machineType": 0xAA64}, "windowsVersions": {}},
        })
        # KB2 ships another module only, so demo.dll must be carried over.
        self.db.upsert_binary("e" * 64, "other.dll", "10.0.19041.700", 4, 1, 1)
        self.db.link(self.db.upsert_update(19041, 700, "KB2", "2004", "2020-12-08"),
                     "other.dll", "e" * 64)
        self.db.conn.commit()

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()


class ConfigTests(Fixture):
    def test_modules_are_lowercased_and_symbols_parsed(self):
        module = self.cfg.modules["demo.dll"]
        self.assertEqual(module.symbols[1], parse_symbol("Stored=First|Second"))
        self.assertEqual(module.symbols[1].candidates, ("First", "Second"))
        self.assertEqual(module.symbols[0].candidates, ("Plain",))

    def test_digest_changes_with_wanted_offsets(self):
        path = Path(self.tmp.name) / "offsets.toml"
        path.write_text(CONFIG.replace('"_S.Member"', '"_S.Member", "_S.Other"'))
        self.assertNotEqual(load(path).modules["demo.dll"].digest,
                            self.cfg.modules["demo.dll"].digest)


    def mistake(self, text: str) -> str:
        """What is said of a file with this content, after the name of the file."""
        path = Path(self.tmp.name) / "mistake.toml"
        path.write_text(text)
        with self.assertRaises(ConfigError) as refused:
            load(path)
        start = f"{path.resolve()}: "
        self.assertTrue(str(refused.exception).startswith(start))
        return str(refused.exception)[len(start):]

    def test_a_mistake_in_the_file_is_named_with_its_place(self):
        module, scan = '[modules."Demo.dll"]', '\n[[modules."Demo.dll".scan]]\n'
        for change, said in (
            (('symbols =', 'symbol ='),  # would be ignored: nothing tracked, nothing said
             f"{module}: unknown key 'symbol'. Known: symbols, fields, scan"),
            (('["Plain", "Stored = First | Second"]', '"Plain"'),  # would be read letter by letter
             f"{module}: symbols must be a list in [ ]"),
            (('["Plain", ', '[7, '), f'{module}: symbols must be a list of names in quotes, '
                                     'like ["A", "B"]'),
            (('"_S.Member"', '"Member"'), f"{module}: field 'Member' must be written Struct.Member"),
            (('build = 19045', 'build = "19045"'), "[[editions]] 22H2: build must be a whole number"),
            (('build = 19041\n[modules', 'bild = 19041\n[modules'),
             "[[editions]] 2004: unknown key 'bild'. Known: label, name, build, line, "
             "catalog_title, history_url, released, media"),
            (('label = "2004"\n', ''), "[[editions]]: label is missing"),
        ):
            self.assertEqual(self.mistake(CONFIG.replace(*change)), said)
        for more, said in (
            (scan + 'pattern = "48 8D"', f"a scan of {module}: name is missing"),
            (scan + 'name = "x"\npattern = "48 8D ZZ"',
             f"scan x of {module}: 'ZZ' in a pattern is neither a byte in hex (48, 8D) nor ??"),
            (scan + 'name = "x"\npattern = "?? ??"',
             f"scan x of {module}: the pattern has no byte to look for"),
            (scan + 'name = "x"\npattern = "48"\ndisp = 1', f"a scan of {module}: unknown key 'disp'. "
             "Known: name, pattern, disp_offset, min_build, max_build"),
            ('\n[settings]\ncache_limit = 5', "[settings]: unknown key 'cache_limit'. "
                                              "Known: database, cache_dir, cache_limit_gb"),
            ('\n[extra]\nx = 1', "the file: unknown key 'extra'. Known: settings, editions, modules"),
        ):
            self.assertEqual(self.mistake(CONFIG + more), said)
        self.assertIn("line 13", self.mistake(CONFIG.replace('"Plain", ', '"Plain, ')))  # TOML itself

    def test_the_command_reports_such_a_mistake_without_a_traceback(self):
        path = Path(self.tmp.name) / "offsets.toml"
        path.write_text(CONFIG.replace("symbols =", "symbol ="))
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as stop:
            cli.main(["-c", str(path), "status"])
        self.assertEqual(stop.exception.code, 2)
        self.assertEqual(err.getvalue(), f"winoffsets: {path.resolve()}: [modules.\"Demo.dll\"]: "
                                         "unknown key 'symbol'. Known: symbols, fields, scan\n")

    def test_an_entry_listed_twice_counts_once(self):
        path = Path(self.tmp.name) / "offsets.toml"
        path.write_text(CONFIG.replace('["_S.Member"]', '["_S.Member", "_S.Member"]')
                        .replace('"Plain", ', '"Plain", "Plain", '))
        module = load(path).modules["demo.dll"]
        self.assertEqual(module.fields, ("_S.Member",))
        self.assertEqual([s.name for s in module.symbols], ["Plain", "Stored"])


class IndexTests(Fixture):
    def test_only_x64_binaries_are_indexed(self):
        self.assertIsNone(self.db.binary("d" * 64))
        self.assertEqual(self.db.binary("b" * 64)["version"], "10.0.19041.500")

    def link(self, kb: str, module: str = "demo.dll") -> str:
        """The file an update is recorded with for a module."""
        return self.db.conn.execute(
            "SELECT f.sha256 FROM update_files f JOIN updates u ON u.id = f.update_id "
            "WHERE u.kb = ? AND f.module = ?", (kb, module)).fetchone()[0]

    def test_of_two_files_of_one_name_in_an_update_the_one_of_the_first_release_is_kept(self):
        # Windows 10 1709 has two win32k.sys, installed by two components. Each update
        # lists both, the first release one: that one is the module's.
        def by(component, build):
            return {**kb(build, "2020-10-13"), "assemblies": {
                f"amd64_{component}": {"assemblyIdentity": {"name": component}}}}

        def listed(component):
            return {"2004": {"KB7": by(component, "19041.550"), "KB8": by(component, "19041.600")}}

        own, other = "1" * 64, "2" * 64
        mine = entry("10.0.19041.1", 5, {"2004": {"BASE": {}, **listed("Desktop")["2004"]}})
        theirs = entry("10.0.19041.1", 6, listed("Mobile"))
        for module, files in (("first.sys", {own: mine, other: theirs}),
                              ("last.sys", {other: theirs, own: mine})):  # whichever is read last
            self.assertEqual(index.ingest(self.cfg, self.db, module, files), (2, 2, 0))
            self.assertEqual([self.link(k, module) for k in ("BASE", "KB7", "KB8")], [own] * 3)
        # With nothing to tell them apart it is counted, and the newer file is kept.
        counts = index.ingest(self.cfg, self.db, "unsure.sys", {
            "3" * 64: entry("10.0.19041.550", 7, {"2004": {"KB7": by("One", "19041.550")}}),
            "4" * 64: entry("10.0.19041.500", 8, {"2004": {"KB7": by("Other", "19041.550")}}),
        })
        self.assertEqual((counts, self.link("KB7", "unsure.sys")), ((2, 1, 1), "3" * 64))

    def test_a_file_the_index_could_not_get_is_recorded_with_what_is_known_of_it(self):
        def built_for(arch):
            return {**kb("19041.800", "2021-01-12"), "assemblies": {"x": {"assemblyIdentity": {
                "name": "Kernel", "processorArchitecture": arch}}}}

        index.ingest(self.cfg, self.db, "demo.dll", {
            "9" * 64: {"windowsVersions": {"2004": {"KB5": built_for("amd64")}}},
            "8" * 64: {"fileInfo": None, "windowsVersions": {"2004": {"KB5": built_for("wow64")}}},
            "7" * 64: {"windowsVersions": {"2004": {"BASE": {}}}},  # nothing says what it is for
        })
        self.assertEqual([self.db.binary(n * 64) for n in "87"], [None, None])
        row = self.db.binary("9" * 64)
        self.assertEqual((row["version"], row["timestamp"], row["state"]), (None, None, "new"))
        # The update replaces the file: the one of the update before is not shown in its place.
        (update,) = browse.search(browse.list_updates(self.cfg, self.db), "19041.800")
        (view,) = browse.details(self.cfg, self.db, update)
        self.assertEqual((view.sha256, view.carried_from), ("9" * 64, None))
        self.assertEqual(self.link("BASE"), "a" * 64)

    def test_a_version_or_a_number_that_is_not_one_does_not_stop_the_reading(self):
        index.ingest(self.cfg, self.db, "demo.dll", {"6" * 64: {
            "fileInfo": {"machineType": 0x8664, "version": "10.0.x.y (WinBuild)",
                         "timestamp": "soon", "virtualSize": None},
            "windowsVersions": {"2004": {"KB6": kb("19041.850", "2021-02-09")}}}})
        row = self.db.binary("6" * 64)
        self.assertEqual((row["version"], row["timestamp"], row["image_size"]),
                         ("10.0.x.y", None, None))
        self.assertEqual(self.link("KB6"), "6" * 64)

    def test_a_file_whose_timestamp_and_size_come_later_is_resolved_like_a_new_one(self):
        self.db.upsert_binary("9" * 64, "demo.dll", None, None, None, None)
        self.db.save_result("9" * 64, "unavailable", "index has no timestamp/image size", "x",
                            None, [])
        self.db.upsert_binary("9" * 64, "demo.dll", None, 5, None, None)  # one of the two
        self.assertEqual(self.db.binary("9" * 64)["state"], "unavailable")
        self.db.upsert_binary("9" * 64, "demo.dll", "10.0.19041.800", None, 0x1000, 10)
        row = self.db.binary("9" * 64)
        self.assertEqual((row["state"], row["detail"], row["timestamp"], row["image_size"]),
                         ("new", None, 5, 0x1000))
        # It waits to be resolved, though offsets.toml is what it was when it was recorded.
        self.assertIn("9" * 64, [r["sha256"] for r in self.db.pending({"demo.dll": "x"})])
        # A file the symbol server did not have stays so: nothing new is known of it.
        self.db.save_result("b" * 64, "unavailable", "not on the symbol server", "x", None, [])
        self.db.upsert_binary("b" * 64, "demo.dll", "10.0.19041.500", 2, 0x1000, 10)
        self.assertEqual(self.db.binary("b" * 64)["state"], "unavailable")

    def test_editions_sharing_a_line_are_merged(self):
        lines = {u["line"] for u in self.db.updates()}
        self.assertEqual(lines, {19041})

    def test_pending_tracks_config_digest(self):
        digest = {"demo.dll": "x"}
        self.assertEqual(len(self.db.pending(digest)), 3)
        self.db.save_result("a" * 64, "ok", None, "x", None, [("Plain", "symbol", 16, None, "pdb")])
        self.db.save_result("b" * 64, "unavailable", "gone", "x", None, [])
        self.db.save_result("c" * 64, "error", "timeout", "x", None, [])
        self.assertEqual([r["sha256"][0] for r in self.db.pending(digest)], ["c"])
        self.assertEqual(len(self.db.pending(digest, retry=True)), 2)
        self.assertEqual(len(self.db.pending({"demo.dll": "y"})), 2)


    def number(self, update):
        return tuple(self.db.conn.execute(
            "SELECT ubr, listed_ubr FROM updates WHERE kb = ?", (update,)).fetchone())

    def test_an_update_takes_the_number_of_its_files_when_its_list_gives_a_lower_one(self):
        # Released again with new files, under the number its article had the first time.
        listing = {"f" * 64: entry("10.0.19041.953", 5,
                                   {"2004": {"KB5": kb("19041.950", "2021-04-13")}})}
        index.ingest(self.cfg, self.db, "demo.dll", listing)
        self.assertEqual(self.number("KB5"), (950, None))
        self.assertEqual(self.db.renumber(), [(19041, 950, 953, "KB5")])
        self.assertEqual(self.number("KB5"), (953, 950))
        # The index is read again at every update: that does not take the number back,
        # and the update is not renumbered a second time.
        index.ingest(self.cfg, self.db, "demo.dll", listing)
        self.assertEqual((self.number("KB5"), self.db.renumber()), ((953, 950), []))
        # The day the index gives another number than it did, it is believed again.
        listing["f" * 64]["windowsVersions"]["2004"]["KB5"] = kb("19041.953", "2021-04-13")
        index.ingest(self.cfg, self.db, "demo.dll", listing)
        self.assertEqual((self.number("KB5"), self.db.renumber()), ((953, None), []))
        # An update whose files are older than itself keeps its number: most are.
        self.assertEqual((self.number("KB2"), self.number("KB3")), ((700, None), (900, None)))

    def test_a_file_that_would_carry_an_update_past_the_next_one_renumbers_nothing(self):
        first = {"2004": {"KB1": kb("19041.500", "2020-09-08")}}  # KB2 is 19041.700
        # A file stamped 700 under KB1 is a file listed under the wrong update, not the
        # proof that KB1 is 700. Nor does a file of another build line say anything.
        index.ingest(self.cfg, self.db, "other.dll", {"f" * 64: entry("10.0.19041.700", 5, first)})
        index.ingest(self.cfg, self.db, "third.dll", {"9" * 64: entry("10.0.22621.650", 6, first)})
        self.assertEqual((self.db.renumber(), self.number("KB1")), ([], (500, None)))
        # Such a file does not silence the others: one stamped 508 makes KB1 19041.508.
        index.ingest(self.cfg, self.db, "more.dll", {"8" * 64: entry("10.0.19041.508", 7, first)})
        self.assertEqual((self.db.renumber(), self.number("KB1")),
                         ([(19041, 500, 508, "KB1")], (508, 500)))

    def test_an_update_known_twice_takes_the_number_under_both_names(self):
        # KB1 through the index, and as a Server update read from its package, which
        # names the version of what it ships.
        self.db.upsert_binary("f" * 64, "other.dll", None, None, None, None)
        twice = self.db.upsert_update(19041, 500, "KB1", "server", "2020-09-08")
        self.db.link(twice, "other.dll", "f" * 64, exact=False, shipped_version="10.0.19041.503")
        self.assertEqual(self.db.renumber(), [(19041, 500, 503, "KB1")])
        self.assertEqual([tuple(row) for row in self.db.conn.execute(
            "SELECT label, ubr, listed_ubr FROM updates WHERE kb = 'KB1' ORDER BY label"
        )], [("2004", 503, 500), ("server", 503, 500)])


class BrowseTests(Fixture):
    def find(self, text):
        return browse.search(browse.list_updates(self.cfg, self.db), text)

    def test_a_renumbered_update_is_found_by_both_numbers_and_says_why_it_has_two(self):
        self.db.upsert_binary("f" * 64, "other.dll", "10.0.19041.903", 5, 1, 1)
        self.db.link(self.db.upsert_update(19041, 900, "KB3", "22H2", "2021-03-09"),
                     "other.dll", "f" * 64)
        self.db.renumber()
        for typed in ("19045.903", "19041.903", "19045.900", "19041.900", "kb3"):
            (found,) = browse.find(browse.list_updates(self.cfg, self.db), typed)
            self.assertEqual((found.kb, found.build, browse.builds(self.cfg, found)),
                             ("KB3", "19041.903", ["19041.903", "19045.903"]), typed)
        # The number of the list is given as the build that was asked for is written.
        self.assertEqual(browse.listed_as(self.cfg, found, "19045.903"),
                         "Winbindex has this update as 19045.900. It ships files stamped "
                         "10.0.19041.903, and no update ships a file newer than itself.")
        (other,) = self.find("kb1")
        self.assertEqual((other.listed_ubr, browse.listed_as(self.cfg, other, "19041.500")),
                         (None, ""))

    def test_search_by_kb_build_edition_and_date(self):
        self.assertEqual([u.kb for u in self.find("kb3")], ["KB3"])
        self.assertEqual([u.kb for u in self.find("19045.900")], ["KB3"])
        self.assertEqual([u.kb for u in self.find("19041.900")], ["KB3"])
        self.assertEqual([u.kb for u in self.find("2020-09")], ["KB1"])
        self.assertEqual([u.kb for u in self.find("22h2")], ["KB3", "KB2", "KB1"])  # the shared line
        self.assertEqual(self.find("19041 nothing-matches"), [])

    def test_the_release_of_a_version_is_found_by_its_own_number_and_name(self):
        later = self.db.upsert_update(19041, None, "BASE", "22H2", "2021-01-15")
        self.db.link(later, "demo.dll", "b" * 64)
        self.db.conn.commit()
        label = lambda text: [browse.label(self.cfg, u) for u in self.find(text)]  # noqa: E731
        self.assertEqual(label("rtm"), ["19045 (RTM)", "19041 (RTM)"])
        self.assertEqual(label("19045 rtm"), ["19045 (RTM)"])
        self.assertEqual(label("19041 rtm"), ["19041 (RTM)"])  # the release of 2004 alone
        self.assertEqual(label("22h2 rtm"), ["19045 (RTM)"])
        self.assertEqual(label("windows 10 2004 rtm"), ["19041 (RTM)"])

    def test_newest_first_and_media_last(self):
        self.assertEqual([u.kb for u in self.find("")], ["KB3", "KB2", "KB1", "BASE"])

    def test_a_version_typed_in_full_is_one_term_and_quotes_keep_words_together(self):
        updates = self.find("")
        self.assertEqual(browse.terms(updates, "Windows 10 2004"), ["windows 10 2004"])
        self.assertEqual(browse.terms(updates, '"2004 x" KB1'), ["2004 x", "kb1"])
        self.assertEqual(browse.terms(updates, '"kb1 2020'), ["kb1", "2020"])  # a quote left open
        # A name stays whole among other words: "2004" alone is also in a date or a KB.
        self.assertEqual(browse.terms(updates, "windows 10 2004 2020-09"),
                         ["windows 10 2004", "2020-09"])
        self.assertEqual(browse.terms(updates, "kb1 Windows 10 22H2 rtm"),
                         ["kb1", "windows 10 22h2", "rtm"])
        self.assertEqual([u.kb for u in self.find("windows 10 22h2 2021-03")], ["KB3"])
        self.assertEqual([u.kb for u in self.find("rtm")], ["BASE"])

    def test_a_build_or_a_kb_typed_in_full_is_not_the_ones_that_begin_the_same(self):
        for ubr, name in ((90, "KB30"), (9000, "KB31")):
            self.db.link(self.db.upsert_update(19041, ubr, name, "2004", "2021-05-11"),
                         "demo.dll", "c" * 64)
        self.db.conn.commit()
        updates = browse.list_updates(self.cfg, self.db)
        found = lambda text: [u.kb for u in browse.find(updates, text)]  # noqa: E731
        self.assertEqual([u.kb for u in self.find("19041.90")], ["KB31", "KB3", "KB30"])
        self.assertEqual(found("19041.90"), ["KB30"])
        self.assertEqual(found("19045.900"), ["KB3"])  # by the number of another version too
        self.assertEqual(found("kb3"), ["KB3"])
        self.assertEqual(found("kb3 2004"), ["KB3"])
        # Part of a number is still a search: every update that has it.
        self.assertEqual(found("19041.9"), ["KB31", "KB3", "KB30"])
        self.assertEqual(found("2021-05"), ["KB31", "KB30"])
        self.assertEqual(found("kb3 19041.9"), ["KB3"])  # each number for itself

    def test_two_kbs_for_one_build_with_the_same_files_are_one_row(self):
        for kb, date, sha in (("KB1b", "2020-09-15", "b"), ("KB0", "2020-09-01", "c")):
            self.db.link(self.db.upsert_update(19041, 500, kb, "2004", date), "demo.dll", sha * 64)
        self.db.conn.commit()
        rows = self.find("19041.500")
        self.assertEqual([u.kb for u in rows], ["KB1, KB1b", "KB0"])  # KB0 ships another file
        self.assertEqual(rows[0].released, "2020-09-08")  # the date of the first of the two
        self.assertEqual([u.kb for u in self.find("kb1b")], ["KB1, KB1b"])  # found by either

    def resolve_two(self):
        """Values for the files of KB1 and KB3; the release media stays without any."""
        digest = self.cfg.modules["demo.dll"].digest
        for sha, value in (("b", 0xE2640), ("c", 0xE2700)):
            self.db.save_result(sha * 64, "ok", None, digest, None,
                                [("Plain", "symbol", value, None, "pdb"),
                                 ("_S.Member", "field", 8, None, "pdb")])

    def test_part_of_a_name_a_module_or_a_value_keeps_an_offset(self):
        self.resolve_two()
        (view,) = browse.details(self.cfg, self.db, self.find("KB1")[0])

        def kept(text):
            rows = browse.kept(view, browse.filter_terms(text))
            return rows if rows is None else [o["name"] for o in rows]

        for text in ("0xE2640", "0xE2", "E264", "640", "pla", "demo 640", "plain 0xe"):
            self.assertEqual(kept(text), ["Plain"], text)
        self.assertEqual(kept("0x"), ["Plain", "_S.Member"])  # every value starts like this
        self.assertEqual(kept("demo"), ["Plain", "_S.Member"])
        for text in ("0x264", "member 640", "0xE2640 0x8", "19041"):  # 0x: from the first digit
            self.assertIsNone(kept(text), text)

    def test_updates_a_filter_keeps_are_those_with_something_to_show(self):
        self.resolve_two()
        updates = self.find("")
        *steps, found = browse.lookup(self.cfg, self.db, updates)
        self.assertEqual(set(steps), {None})  # read a little at a time, whole at the end
        self.assertGreater(len(steps), len(updates))

        def having(text):
            return [u.kb for u in browse.updates_with(found, updates, browse.filter_terms(text))]

        self.assertEqual(having("640"), ["KB2", "KB1"])  # KB2 does not ship the file of KB1
        self.assertEqual(having("0xE2"), ["KB3", "KB2", "KB1"])
        self.assertEqual(having("e27"), ["KB3"])
        self.assertEqual(having("member 0x8"), ["KB3", "KB2", "KB1"])
        self.assertEqual(having("demo 0xe27"), ["KB3"])  # a part may be in the module name
        self.assertEqual(having("plain 0x8"), [])  # 0x8 is the value of another name
        self.assertEqual(having("0x264"), [])
        # The media has a file without values: it is listed when the filter is its name.
        self.assertEqual(having("plain"), ["KB3", "KB2", "KB1"])
        self.assertEqual(having("demo"), ["KB3", "KB2", "KB1", "BASE"])
        self.assertEqual(having(""), ["KB3", "KB2", "KB1", "BASE"])
        # Listed means the same as shown, whatever is typed.
        for text in ("640", "0xe2", "e", "demo", "dll 8", "plain", "member 0x8", "x", "zz", "0"):
            terms = browse.filter_terms(text)
            shown = [u.kb for u in updates
                     if any(browse.kept(view, terms) is not None
                            for view in browse.details(self.cfg, self.db, u))]
            self.assertEqual(having(text), shown, text)

    def history(self, name, text=""):
        spans = browse.history(self.cfg, self.db, self.find(text), "demo.dll", [name])[name]
        rows = [browse.span_as_dict(self.cfg, span) for span in spans]
        return [(r["from"], r["to"], r["updates"], r["value"] or r["why"]) for r in rows]

    def test_history_is_one_row_for_each_run_of_updates_with_the_same_value(self):
        self.resolve_two()
        unresolved = ("19041 (RTM)", "19041 (RTM)", 1, "not resolved yet: run 'winoffsets update'")
        self.assertEqual(self.history("Plain"), [
            unresolved,
            ("19041.500", "19041.700", 2, "0xE2640"),  # KB2 does not replace the file of KB1
            ("19041.900", "19041.900", 1, "0xE2700"),
        ])
        self.assertEqual(self.history("_S.Member"), [
            unresolved, ("19041.500", "19041.900", 3, "0x8")])
        self.assertEqual(self.history("Plain", "kb2"), [("19041.700", "19041.700", 1, "0xE2640")])
        # Another Windows with the same value is another row: a row never spans two of them.
        other = self.db.upsert_update(20000, 1, "KB8", "none", "2021-04-01")
        self.db.link(other, "demo.dll", "c" * 64)
        self.assertEqual(self.history("_S.Member")[-2:], [
            ("19041.500", "19041.900", 3, "0x8"), ("20000.1", "20000.1", 1, "0x8")])
        self.db.conn.execute("DELETE FROM update_files WHERE update_id = ?", (other,))
        self.db.conn.execute("DELETE FROM updates WHERE id = ?", (other,))
        # What history says of an update is what the update itself shows.
        for update in self.find(""):
            (view,) = browse.details(self.cfg, self.db, update)
            shown = {o["name"]: f"0x{o['value']:X}" for o in view.offsets}
            for name in ("Plain", "_S.Member"):
                (row,) = self.history(name, update.kb)
                self.assertEqual(row[3] if row[3].startswith("0x") else None, shown.get(name))

    def test_history_says_why_a_stretch_has_no_value(self):
        digest = self.cfg.modules["demo.dll"].digest
        member = [("_S.Member", "field", 8, None, "pdb")]
        self.db.save_result("a" * 64, "unavailable", "not on the symbol server", digest, None, [])
        self.db.save_result("b" * 64, "ok", None, digest, None, member)
        self.db.save_result("c" * 64, "ok", None, "an older offsets.toml", None, member)
        self.db.upsert_update(22000, 100, "KB9", "none", "2021-10-12")  # ships nothing we track
        other = self.db.upsert_update(22621, 1, "KB8", "none", "2022-10-12")  # another Windows
        self.db.link(other, "demo.dll", "b" * 64)
        self.assertEqual(self.history("_S.Member")[-1], ("22621.1", "22621.1", 1, "0x8"))
        self.db.conn.execute("DELETE FROM update_files WHERE update_id = ?", (other,))
        self.db.conn.execute("DELETE FROM updates WHERE id = ?", (other,))
        self.assertEqual(self.history("Plain"), [
            ("19041 (RTM)", "19041 (RTM)", 1, "not on the symbol server"),
            ("19041.500", "19041.700", 2, "not in the PDB of these builds"),
            ("19041.900", "19041.900", 1,
             "resolved before offsets.toml last changed: run 'winoffsets update'"),
            ("22000.100", "22000.100", 1, "no file known for these builds"),
        ])
        self.assertEqual(self.history("_S.Member")[1], ("19041.500", "19041.900", 3, "0x8"))

    def test_history_does_not_blame_the_pdb_alone_for_a_name_a_pattern_locates(self):
        path = Path(self.tmp.name) / "offsets.toml"
        scans = "".join(f'\n[[modules."Demo.dll".scan]]\nname = "{name}"\npattern = "48 8D 0D"\n'
                        for name in ("Plain", "OnlyLocated"))
        path.write_text(CONFIG + scans)
        cfg = load(path)
        for sha in "bc":
            self.db.save_result(sha * 64, "ok", None, cfg.modules["demo.dll"].digest, None, [])
        why = lambda name: browse.history(  # noqa: E731
            cfg, self.db, self.find("kb3"), "demo.dll", [name])[name][0].why
        self.assertEqual(why("Plain"), "neither in the PDB nor located by a pattern in these builds")
        self.assertEqual(why("OnlyLocated"), "no pattern located it in these builds")
        self.assertEqual(why("_S.Member"), "not in the PDB of these builds")

    def test_history_of_a_file_without_its_pdb_is_what_a_pattern_found_or_that_it_is_missing(self):
        path = Path(self.tmp.name) / "offsets.toml"
        path.write_text(CONFIG + "".join(
            f'\n[[modules."Demo.dll".scan]]\nname = "{name}"\npattern = "48 8D 0D"\n'
            for name in ("Plain", "Stored")))
        cfg = load(path)
        self.db.save_result("c" * 64, "no_pdb", "PDB not on the symbol server",
                            cfg.modules["demo.dll"].digest, None,
                            [("Plain", "symbol", 0x30, None, "scan")])
        names = ["Plain", "Stored", "_S.Member"]
        spans = browse.history(cfg, self.db, self.find("kb3"), "demo.dll", names)
        rows = {name: browse.span_as_dict(cfg, spans[name][0]) for name in names}
        self.assertEqual((rows["Plain"]["value"], rows["Plain"]["source"]), ("0x30", "scan"))
        self.assertNotIn("why", rows["Plain"])  # it has a value: there is nothing to explain
        missing = "the PDB of these builds is not on the symbol server"
        self.assertEqual(rows["_S.Member"]["why"], missing)
        self.assertEqual(rows["Stored"]["why"], missing + ", and no pattern located it")
        # Read before offsets.toml last changed, it is to be read again like any other.
        (view,) = browse.details(self.cfg, self.db, self.find("kb3")[0])
        self.assertEqual((view.state, view.stale), ("no_pdb", True))

    def test_the_release_of_a_later_version_is_placed_at_its_date_among_the_updates(self):
        later = self.db.upsert_update(19041, None, "BASE", "22H2", "2021-01-15")
        self.db.link(later, "demo.dll", "b" * 64)
        self.db.conn.commit()
        (run,) = browse.timeline(self.cfg, self.find(""))
        self.assertEqual([browse.span_as_dict(self.cfg, browse.Span("", u, u, 1, 0))["from"]
                          for u in run],
                         ["19041 (RTM)", "19041.500", "19041.700", "19045 (RTM)", "19041.900"])
        self.resolve_two()
        self.assertEqual(self.history("Plain")[1], ("19041.500", "19045 (RTM)", 3, "0xE2640"))

    def test_a_name_typed_exactly_is_the_only_one_followed(self):
        self.assertEqual(browse.tracked(self.cfg, "plain"), [("demo.dll", "Plain")])
        self.assertEqual(browse.tracked(self.cfg, "s"),
                         [("demo.dll", "Stored"), ("demo.dll", "_S.Member")])
        self.assertEqual(browse.tracked(self.cfg, "nosuchname"), [])
        self.assertEqual(browse.tracked(self.cfg, "plain", ["demo"]), [("demo.dll", "Plain")])
        self.assertEqual(browse.tracked(self.cfg, "plain", ["lsasrv"]), [])
        path = Path(self.tmp.name) / "offsets.toml"
        path.write_text(CONFIG.replace('"Plain", ', '"Plain", "PlainList", '))
        more = load(path)
        self.assertEqual(browse.tracked(more, "PLAIN"), [("demo.dll", "Plain")])
        self.assertEqual(browse.tracked(more, "plai"),
                         [("demo.dll", "Plain"), ("demo.dll", "PlainList")])

    def test_file_not_reshipped_is_carried_and_flagged(self):
        (view,) = browse.details(self.cfg, self.db, self.find("KB2")[0])
        self.assertEqual(view.version, "10.0.19041.500")
        self.assertIn("KB1", view.carried_from)
        (direct,) = browse.details(self.cfg, self.db, self.find("KB3")[0])
        self.assertIsNone(direct.carried_from)

    def test_export_marks_carried_files(self):
        self.db.save_result("b" * 64, "ok", None, "x", None, [("Plain", "symbol", 255, None, "pdb")])
        rows = browse.export(self.cfg, self.db, self.find("KB"), "csv").splitlines()
        self.assertEqual(rows[0].split(",")[7], "shipped_by_this_update")
        by_kb = {r.split(",")[1]: r.split(",") for r in rows[1:]}
        self.assertEqual(by_kb["KB1"][7], "1")
        self.assertEqual(by_kb["KB2"][7], "0")
        self.assertEqual(by_kb["KB2"][11], "0xFF")

    def test_edrsandblast_rows_are_per_file_version_in_bare_hex(self):
        self.db.save_result("b" * 64, "ok", None, "x", None, [("Plain", "symbol", 255, None, "pdb")])
        files = (("Demo.csv", "demo.dll", "demoVersion", (("Plain", "Plain"), ("_S_Member", "_S.Member"))),)
        with unittest.mock.patch.object(edr, "FILES", files):
            built, clashes = edr.tables(self.cfg, self.db, self.find(""))
        header, rows = built["Demo.csv"]
        self.assertEqual(header, ["demoVersion", "Plain", "_S_Member"])
        self.assertEqual(rows, [["demo_19041-500.dll", "ff", "0"]])  # KB1 and KB2: one row
        self.assertEqual(clashes, [])

    def test_edrsandblast_has_a_row_for_a_file_without_its_pdb_only_when_it_is_whole(self):
        self.db.save_result("b" * 64, "no_pdb", "PDB not on the symbol server", "x", None,
                            [("Plain", "symbol", 255, None, "scan")])
        files = (("Demo.csv", "demo.dll", "demoVersion", (("Plain", "Plain"), ("_S_Member", "_S.Member"))),)
        with unittest.mock.patch.object(edr, "FILES", files):
            built, _ = edr.tables(self.cfg, self.db, self.find(""))
        # A 0 in that file says that the name does not exist in the build, not "unknown".
        self.assertEqual(built["Demo.csv"][1], [])
        # When the patterns located every column, nothing of the row is a guess.
        with unittest.mock.patch.object(edr, "FILES", (files[0][:3] + ((("Plain", "Plain"),),),)):
            built, _ = edr.tables(self.cfg, self.db, self.find(""))
        self.assertEqual(built["Demo.csv"][1], [["demo_19041-500.dll", "ff"]])

    def test_builds_of_a_shared_line(self):
        cfg = replace(self.cfg, editions=(
            Edition("2004", "Windows 10 2004", 19041, 19041),
            Edition("22H2", "Windows 10 22H2", 19045, 19041, released="2022-10-18"),
        ))
        mk = lambda ubr, date, label="2004": browse.Update(1, 19041, ubr, "KB", label, date, "", "")
        self.assertEqual(browse.builds(cfg, mk(264, "2020-05-12")), ["19041.264"])
        self.assertEqual(browse.builds(cfg, mk(5965, "2025-06-10")), ["19041.5965", "19045.5965"])
        self.assertEqual(browse.builds(cfg, mk(None, "", "22H2")), ["19045 (RTM)"])


    def test_latest_is_the_newest_update_of_each_version(self):
        mk = lambda i, ubr, date, *versions: browse.Update(
            i, 19041, ubr, f"KB{i}", "x", date, "", "", versions)
        ups = [mk(1, 100, "2024-01-01", "A"), mk(2, 200, "2024-02-01", "A"),
               mk(3, 50, "2023-01-01", "B"), mk(4, None, "", "A")]
        self.assertEqual(sorted(u.id for u in browse.latest(ups)), [2, 3])
        # An update that two versions get is the newest of both, and is given once.
        ups.append(mk(5, 300, "2024-03-01", "A", "B"))
        self.assertEqual([u.id for u in browse.latest(ups)], [5])

    def test_resolving_only_the_binaries_of_one_update(self):
        shas = browse.binaries_of(self.cfg, self.db, self.find("KB3"))
        self.assertEqual(len(shas), 1)
        pending = self.db.pending({m.name: m.digest for m in self.cfg.modules.values()})
        self.assertTrue(shas <= {r["sha256"] for r in pending} | shas)

    def test_a_failure_is_incomplete_and_a_file_that_is_not_there_is_not(self):
        digest = self.cfg.modules["demo.dll"].digest
        kb1 = self.find("KB1")[0]
        self.db.save_result("b" * 64, "error", "timed out", digest, None, [])
        self.assertTrue(sync.incomplete(self.cfg, self.db, kb1))  # tried again by a plain update
        self.db.save_result("b" * 64, "unavailable", "not on the symbol server", digest, None, [])
        self.assertFalse(sync.incomplete(self.cfg, self.db, kb1))  # only --retry asks again

    def test_incomplete_only_when_resolving_could_add_something(self):
        digests = {m.name: m.digest for m in self.cfg.modules.values()}
        kb1 = self.find("KB1")[0]
        self.assertTrue(sync.incomplete(self.cfg, self.db, kb1))  # never resolved
        self.db.save_result("b" * 64, "ok", None, digests["demo.dll"], None, [])
        self.assertFalse(sync.incomplete(self.cfg, self.db, kb1))
        self.db.save_result("b" * 64, "ok", None, "older config", None, [])
        self.assertTrue(sync.incomplete(self.cfg, self.db, kb1))

    def test_media_is_read_once_per_module(self):
        cfg = replace(self.cfg, editions=(
            Edition("srv", "Server", 20348, 20348, catalog_title="x", media="iso/none.iso"),))
        builders.seven_zip(self)  # nothing is read here: the file is looked for, and is not there
        said = []
        media.sync(cfg, self.db, log=said.append)
        self.assertIn("not found", said[0])  # a missing file is reported, not fatal
        base = self.db.upsert_update(20348, None, "BASE", "srv", None)
        self.db.conn.execute("INSERT INTO package_scans VALUES (?, 'demo.dll')", (base,))
        said.clear()
        media.sync(cfg, self.db, log=said.append)
        self.assertEqual(said, [])  # nothing left to read


class CommandLineTests(Fixture):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["-c", str(Path(self.tmp.name) / "offsets.toml"), *argv])
        return code, out.getvalue(), err.getvalue()

    def setUp(self):
        super().setUp()
        digest = self.cfg.modules["demo.dll"].digest
        for sha, value in (("a", 1), ("b", 2), ("c", 3)):
            self.db.save_result(sha * 64, "ok", None, digest, None,
                                [("Plain", "symbol", value, None, "pdb"),
                                 ("_S.Member", "field", 8, None, "pdb")])
        self.db.close()  # the command opens the database itself

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_build_alone_shows_its_offsets(self):
        code, out, _ = self.run_cli("19045.900")
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("19045.900 "))  # the build asked for comes first
        self.assertIn("Same update and files as 19041.900. The files are stamped 10.0.19041, "
                      "not 19045.\n", out)
        # Asked by the number the files carry, there is no other number to set it against.
        self.assertIn("Same update and files as 19045.900. The files are stamped 10.0.19041.\n",
                      self.run_cli("19041.900")[1])
        self.assertIn("Plain", out)

    def test_a_name_that_is_not_tracked_says_where_to_add_it(self):
        code, out, err = self.run_cli("19045.900", "-n", "nosuchname")
        self.assertEqual(code, 1)
        self.assertNotIn("demo.dll", out)
        self.assertIn("offsets.toml", err)

    def test_name_filter_and_latest(self):
        _, out, _ = self.run_cli("19041", "latest", "-n", "member")
        self.assertIn("KB3", out)
        self.assertIn("_S.Member", out)
        self.assertNotIn("Plain", out)

    def test_a_missing_config_file_is_reported_without_a_traceback(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as stop:
            cli.main(["-c", str(Path(self.tmp.name) / "nowhere.toml"), "19045.900"])
        self.assertEqual(stop.exception.code, 2)
        self.assertIn("not found", err.getvalue())

    def test_a_build_typed_in_full_is_shown_though_longer_ones_begin_the_same(self):
        db = cli.DB(self.cfg.db_path)
        db.link(db.upsert_update(19041, 9000, "KB31", "2004", "2021-05-11"), "demo.dll", "c" * 64)
        db.conn.commit()
        db.close()
        code, out, err = self.run_cli("19041.900", "--offline")
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith("19041.900 "))
        code, _, err = self.run_cli("19041.9", "--offline")  # part of a number: a search
        self.assertEqual(code, 1)
        self.assertIn("'19041.9' matches 2 updates.", err)

    def test_json_names_the_release_of_a_version_as_the_text_does(self):
        db = cli.DB(self.cfg.db_path)
        db.link(db.upsert_update(19041, None, "BASE", "22H2", "2021-01-15"), "demo.dll", "b" * 64)
        db.conn.commit()
        db.close()
        self.assertTrue(self.run_cli("19045", "rtm", "--offline")[1].startswith("19045 (RTM)"))
        data = json.loads(self.run_cli("19045", "rtm", "--offline", "--json")[1])
        self.assertEqual((data["build"], data["builds"]), ("19045 (RTM)", ["19045 (RTM)"]))

    def test_a_file_without_its_pdb_says_so_and_shows_what_a_pattern_found(self):
        db = cli.DB(self.cfg.db_path)
        db.save_result("c" * 64, "no_pdb", "PDB not on the symbol server",
                       self.cfg.modules["demo.dll"].digest, None,
                       [("Plain", "symbol", 0x30, None, "scan")])
        db.close()
        code, out, err = self.run_cli("19045.900", "-n", "plain", "-n", "member", "--offline")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.splitlines()[-3:], [
            f"demo.dll  10.0.19041.900  [{browse.NO_PDB}]",
            f"  {'Plain':<44} 0x{0x30:<10X} pattern",
            f"  {'_S.Member':<44} {'-':<12} not known without the PDB"])
        shown = json.loads(self.run_cli("19045.900", "--offline", "--json")[1])
        module = shown["modules"]["demo.dll"]
        self.assertEqual((module["state"], module["offsets"]["Plain"]["source"]),
                         ("no_pdb", "scan"))
        self.assertIn("the PDB of these builds is not on the symbol server",
                      self.run_cli("history", "_S.Member", "kb3")[1])
        # It is not one of the resolved files, and the way to ask for it again is said.
        status = self.run_cli("status")[1].splitlines()
        self.assertEqual(status[1:5], [
            "binaries: 1 no pdb, 2 ok",
            "  1 not ok (-v lists the reasons by file name):",
            "    1 not on Microsoft's symbol server, the file or its PDB "
            "('winoffsets update --retry' asks again)",
            "demo.dll: 2 binaries resolved, 2/3 offsets found in all of them"])

    def test_status_counts_the_files_without_values_by_what_asks_for_them_again(self):
        db = cli.DB(self.cfg.db_path)
        digest = self.cfg.modules["demo.dll"].digest
        db.save_result("c" * 64, "unavailable", "not on the symbol server", digest, None, [])
        for key in ("1" * 64, "2" * 64):  # the index names them, and no more
            db.upsert_binary(key, "demo.dll", None, None, None, None)
            db.save_result(key, "unavailable", "index has no timestamp/image size", digest,
                           None, [])
        for key, why in (("unlocated:demo.dll:0000002a:100", "not on the symbol server"),
                         ("unreadable:demo.dll:10.0.1.1", catalog.UNREADABLE),
                         ("unreadable:demo.dll:10.0.1.2", catalog.NEEDS_MS_DELTA),
                         ("3" * 64, None)):
            db.upsert_binary(key, "demo.dll", None, 42 if key[0] in "u3" else None, None, 100)
            db.save_result(key, "unavailable" if why else "error", why or "timed out", digest,
                           None, [])
        db.close()
        status = self.run_cli("status")[1].splitlines()
        self.assertEqual(status[1:8], [
            "binaries: 1 error, 2 ok, 6 unavailable",
            "  7 not ok (-v lists the reasons by file name):",  # 1 + 2 + 2 + 1 + 1
            "    1 failed (the next update tries again)",
            "    2 not on Microsoft's symbol server, the file or its PDB "
            "('winoffsets update --retry' asks again)",
            "    2 listed by Winbindex without the timestamp and the size a file is asked for "
            "with (every update reads that list again)",
            "    1 in an update package in a form read with the ms-delta program, which was not "
            "installed (with it, 'winoffsets update --retry' reads the package again)",
            "    1 in an update package in a form this tool could not read"])

    def test_a_database_in_a_folder_that_cannot_be_written_is_read_and_not_updated(self):
        folder = Path(self.tmp.name)
        os.chmod(folder, 0o555)
        try:
            if os.access(folder, os.W_OK):
                self.skipTest("this user writes everywhere")
            code, out, err = self.run_cli("19045.900")
            self.assertEqual((code, err), (0, ""))
            self.assertIn("Plain", out)
            code, _, err = self.run_cli("update")
            self.assertEqual(code, 1)
            self.assertIn("cannot be written here", err)
        finally:
            os.chmod(folder, 0o755)

    def test_a_run_that_is_stopped_says_so_without_a_traceback(self):
        with unittest.mock.patch.object(cli.sync, "everything", side_effect=KeyboardInterrupt):
            code, _, err = self.run_cli("update")
        self.assertEqual(code, 130)
        self.assertTrue(err.strip().startswith("Stopped."))

    def test_update_of_a_few_builds_counts_what_was_resolved_and_can_leave_the_offsets(self):
        asked: dict = {}

        def some(cfg, db, pick, **kwargs):
            asked.update(kwargs)
            return pick(browse.list_updates(cfg, db)), {"ok": 1, "error": 1, "no_pdb": 2}

        with unittest.mock.patch.object(cli.sync, "some", some):
            _, out, _ = self.run_cli("update", "kb3")
            self.assertEqual(out.splitlines()[-1], "1 update(s), 1 binary resolved, 3 not "
                                                   "(1 failed, 2 without a PDB).")
            _, out, _ = self.run_cli("update", "kb3", "--index-only")
            self.assertFalse(asked["resolve_offsets"])
            self.assertEqual(out.splitlines()[-1], "1 update(s) listed with their files; "
                                                   "offsets not read (--index-only).")

    def test_ambiguous_query_lists_the_candidates(self):
        code, _, err = self.run_cli("19041")
        self.assertEqual(code, 1)
        self.assertIn("KB1", err)

    def test_history_prints_where_a_value_changes(self):
        code, out, _ = self.run_cli("history", "plain")
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines(), [
            "demo.dll  Plain",
            "",
            "Windows 10 2004 - 22H2",
            f"  {'19041 (RTM)':<30} 0x1",
            f"  {'19041.500 to 19041.700':<30} {'0x2':<12} 2020-09-08 to 2020-12-08",
            f"  {'19041.900':<30} {'0x3':<12} 2021-03-09",
        ])
        _, out, _ = self.run_cli("history", "member", "-m", "demo", "2021")  # words after an option
        self.assertEqual(out.splitlines()[3:], [f"  {'19041.900':<30} {'0x8':<12} 2021-03-09"])

    def test_history_names_a_pattern_the_bits_and_a_stretch_without_a_value(self):
        db = cli.DB(self.cfg.db_path)
        digest = self.cfg.modules["demo.dll"].digest
        db.save_result("b" * 64, "ok", None, digest, None, [("Plain", "symbol", 2, None, "pdb")])
        db.save_result("c" * 64, "ok", None, digest, None,
                       [("_S.Member", "field", 8, "3:2", "scan")])
        db.close()
        _, out, _ = self.run_cli("history", "_S.Member")
        self.assertEqual(out.splitlines()[3:], [
            f"  {'19041 (RTM)':<30} 0x8",
            f"  {'19041.500 to 19041.700':<30} {'-':<12} not in the PDB of these builds",
            f"  {'19041.900':<30} {'0x8':<12} 2021-03-09  pattern  bits 3:2",
        ])

    def test_history_of_several_names_and_as_json(self):
        _, out, _ = self.run_cli("history", "s")  # Stored and _S.Member
        self.assertEqual([line for line in out.splitlines() if line.startswith("demo.dll")],
                         ["demo.dll  Stored", "demo.dll  _S.Member"])
        _, out, _ = self.run_cli("history", "plain", "--json")
        (only,) = json.loads(out)
        self.assertEqual((only["module"], only["name"], len(only["history"])),
                         ("demo.dll", "Plain", 3))
        self.assertEqual(only["history"][1], {
            "edition": "Windows 10 2004 - 22H2", "from": "19041.500", "to": "19041.700",
            "released_from": "2020-09-08", "released_to": "2020-12-08", "updates": 2,
            "value": "0x2", "source": "pdb"})

    def test_history_of_a_name_or_of_updates_that_do_not_exist_says_so(self):
        code, out, err = self.run_cli("history", "nosuchname")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("No tracked name contains nosuchname.", err)
        code, _, err = self.run_cli("history", "plain", "-m", "typo")  # the name is tracked
        self.assertEqual(code, 1)
        self.assertIn("No tracked module matches typo.", err)
        self.assertEqual(self.run_cli("history", "plain", "kb999"),
                         (1, "", "No update matches 'kb999'.\n"))

    def test_options_and_words_are_taken_in_any_order(self):
        expected = self.run_cli("19041", "latest", "-n", "member")
        self.assertEqual(self.run_cli("19041", "-n", "member", "latest"), expected)
        self.assertEqual(self.run_cli("-n", "member", "19041", "latest"), expected)
        self.assertEqual(self.run_cli("show", "-n", "member", "19041", "latest"), expected)
        self.assertIn("incomplete", self.run_cli("-v", "status")[1])
        # An option with its value before the command does not hide the command.
        self.assertEqual(self.run_cli("-m", "demo", "history", "plain"),
                         self.run_cli("history", "plain", "-m", "demo"))

    def test_nothing_matching_says_so(self):
        self.assertEqual(self.run_cli("kb999"), (1, "", "No update matches 'kb999'.\n"))
        self.assertEqual(self.run_cli("pull", "kb999")[0], 1)

    def test_a_file_never_resolved_and_a_twin_are_flagged(self):
        db = cli.DB(self.cfg.db_path)
        db.conn.execute("UPDATE binaries SET state = 'new' WHERE sha256 = ?", ("a" * 64,))
        db.conn.execute("UPDATE binaries SET verified = 0 WHERE sha256 = ?", ("c" * 64,))
        db.conn.commit()
        db.close()
        _, out, _ = self.run_cli("19041", "rtm", "--offline")
        self.assertEqual(out.splitlines()[0], "19041 (RTM)  BASE  Windows 10 2004")  # it has no date
        # What it says to run resolves that release, not every update of 19041.
        self.assertIn("demo.dll  10.0.19041.1  [not resolved yet: run 'update 19041 rtm']", out)
        self.assertEqual(self.run_cli("search", "19041", "rtm")[1].split()[:3],
                         ["19041", "(RTM)", "BASE"])
        _, out, _ = self.run_cli("19045.900")
        self.assertIn("demo.dll  10.0.19041.900  [read from a twin: same timestamp and size as "
                      "this file]", out)

    def test_offsets_toml_is_looked_for_in_the_current_folder_then_next_to_the_code(self):
        with contextlib.chdir(self.tmp.name):
            self.assertEqual(cli._config_path(None), Path("offsets.toml"))
            self.assertEqual(cli._config_path("other.toml"), Path("other.toml"))
        with tempfile.TemporaryDirectory() as empty, contextlib.chdir(empty):
            self.assertEqual(cli._config_path(None),
                             Path(cli.__file__).resolve().parent.parent / "offsets.toml")

    def test_a_kb_number_shows_the_highest_build_number_it_has(self):
        _, out, _ = self.run_cli("KB3", "-n", "plain")
        self.assertEqual(out.splitlines()[:2], [
            "19045.900  KB3  2021-03-09  Windows 10 2004 - 22H2",
            "Same update and files as 19041.900. The files are stamped 10.0.19041, not 19045.",
        ])
        self.assertIn("  Plain                                        0x3          pdb", out)

    def test_a_renumbered_update_is_shown_under_the_number_of_its_files_and_says_so(self):
        db = DB(self.cfg.db_path)
        db.upsert_binary("f" * 64, "other.dll", "10.0.19041.903", 5, 1, 1)
        db.link(db.upsert_update(19041, 900, "KB3", "22H2", "2021-03-09"), "other.dll", "f" * 64)
        db.renumber()
        db.close()
        for typed in ("19045.903", "19045.900", "KB3"):  # the number of the list finds it too
            _, out, _ = self.run_cli(typed, "-n", "plain")
            self.assertEqual(out.splitlines()[:3], [
                "19045.903  KB3  2021-03-09  Windows 10 2004 - 22H2",
                "Same update and files as 19041.903. The files are stamped 10.0.19041, not 19045.",
                "Winbindex has this update as 19045.900. It ships files stamped 10.0.19041.903, "
                "and no update ships a file newer than itself.",
            ], typed)
        self.assertNotIn("Winbindex has", self.run_cli("19041.500")[1])

    def test_json_keeps_what_was_asked_for(self):
        _, out, _ = self.run_cli("19045.900", "-n", "member", "--json")
        data = json.loads(out)
        self.assertEqual((data["build"], data["builds"], data["kb"]),
                         ("19041.900", ["19041.900", "19045.900"], "KB3"))
        module = data["modules"]["demo.dll"]
        self.assertEqual(module["offsets"], {
            "_S.Member": {"value": "0x8", "kind": "field", "source": "pdb"}})
        self.assertEqual((module["version"], module["shipped_by_this_update"], module["sha256"]),
                         ("10.0.19041.900", True, "c" * 64))

    def test_a_tracked_name_without_a_value_in_this_build_is_shown_as_absent(self):
        code, out, err = self.run_cli("19045.900", "-n", "stored")  # tracked, in no PDB so far
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.splitlines()[-2:], [
            "demo.dll  10.0.19041.900", f"  {'Stored':<44} {'-':<12} not in this file"])
        _, out, _ = self.run_cli("19045.900", "-n", "stored", "--json")
        self.assertEqual(json.loads(out)["modules"]["demo.dll"]["offsets"], {})

    def test_a_tracked_name_in_a_file_that_could_not_be_had_shows_the_reason(self):
        db = cli.DB(self.cfg.db_path)
        db.conn.execute("DELETE FROM offsets WHERE sha256 = ?", ("c" * 64,))  # never resolved
        db.save_result("c" * 64, "unavailable", "not on the symbol server",
                       self.cfg.modules["demo.dll"].digest, None, [])
        db.close()
        code, out, err = self.run_cli("19045.900", "-n", "plain", "--offline")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.splitlines()[-1],
                         "demo.dll  10.0.19041.900  [unavailable: not on the symbol server]")
        code, out, _ = self.run_cli("19045.900", "-n", "plain", "--offline", "--json")
        self.assertEqual((code, json.loads(out)["modules"]["demo.dll"]["state"]),
                         (0, "unavailable"))

    def test_a_module_without_any_file_gives_its_reason_and_nothing_else(self):
        db = cli.DB(self.cfg.db_path)
        db.upsert_update(22000, 100, "KB9", "none", "2021-10-12")  # ships nothing we track
        db.conn.commit()
        db.close()
        _, out, _ = self.run_cli("22000.100", "--offline")
        self.assertEqual(out.splitlines()[-1], "demo.dll  [no file known: not shipped by this or "
                         "an earlier update, and the release media is not indexed]")

    def test_a_name_that_is_not_tracked_is_an_error_in_json_too(self):
        for more in (["-n", "nosuchname"], ["-m", "nosuchmodule"]):
            code, out, err = self.run_cli("19045.900", "--json", *more)
            self.assertEqual((code, out), (1, ""), more)
            self.assertIn("What is tracked is listed in offsets.toml", err)

    def test_an_empty_database_is_said_to_be_empty(self):
        empty = Path(self.tmp.name) / "elsewhere"
        empty.mkdir()
        (empty / "offsets.toml").write_text(CONFIG)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["-c", str(empty / "offsets.toml"), "19045.900"])
        self.assertEqual((code, out.getvalue()), (1, ""))
        self.assertIn(f"The database {empty / 'winoffsets.db'} holds no update.", err.getvalue())

    def test_a_file_from_an_earlier_update_says_where_it_comes_from(self):
        _, out, _ = self.run_cli("19041.700")
        self.assertIn("demo.dll  10.0.19041.500  [this update does not replace it; "
                      "file from KB1 (.500)]", out)

    def stale(self) -> None:
        """Make the file of KB1 one that was resolved with an older offsets.toml."""
        db = cli.DB(self.cfg.db_path)
        db.save_result("b" * 64, "ok", None, "an older offsets.toml", None,
                       [("Plain", "symbol", 2, None, "pdb")])
        db.close()

    def test_what_is_missing_for_a_build_is_fetched_before_it_is_shown(self):
        self.stale()
        with unittest.mock.patch.object(cli.sync, "some", return_value=([], {})) as some:
            code, out, err = self.run_cli("19041.500")
        self.assertEqual(code, 0)
        self.assertIn("Resolving what is missing for this update...", err)
        self.assertEqual(some.call_args.kwargs["refresh_index"], False)
        self.assertEqual([u.kb for u in some.call_args.args[2](
            browse.list_updates(self.cfg, cli.DB(self.cfg.db_path)))], ["KB1"])  # that update only

    def test_without_a_network_what_is_stored_is_shown_with_a_note(self):
        self.stale()
        with unittest.mock.patch.object(cli.sync, "some", side_effect=OSError("no route to host")):
            code, out, err = self.run_cli("19041.500")
        self.assertEqual(code, 0)
        self.assertIn("Could not resolve (no route to host); showing what is stored.", err)
        self.assertIn("[offsets.toml changed since these were resolved: run 'update 19041.500']",
                      out)
        self.assertIn("Plain", out)

    def test_offline_never_fetches(self):
        self.stale()
        with unittest.mock.patch.object(cli.sync, "some") as some:
            code, out, err = self.run_cli("19041.500", "--offline")
        self.assertEqual((code, err), (0, ""))
        some.assert_not_called()

    def test_status_counts_what_is_resolved_and_names_what_is_not_found_everywhere(self):
        code, out, _ = self.run_cli("status", "-v")
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines(), [
            "3 builds (UBRs) | 3 KBs | 1 Windows families, 2 versions | 2020-09 to 2021-03 | "
            "1 modules, 3 offsets tracked | 3/3 binaries resolved | 6 values",
            "binaries: 3 ok",
            "demo.dll: 3 binaries resolved, 2/3 offsets found in all of them",
            "   incomplete: Stored 0/3",
        ])
        self.assertNotIn("incomplete", self.run_cli("status")[1])

    def test_search_lists_the_updates_matching_every_word(self):
        code, out, _ = self.run_cli("search", "2004", "2020")
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines(), [
            "19041.700          2020-12-08  KB2        Windows 10 2004 - 22H2",
            "19041.500          2020-09-08  KB1        Windows 10 2004 - 22H2",
        ])

    def test_export_writes_csv_json_or_the_edrsandblast_files(self):
        _, out, _ = self.run_cli("export", "kb3")
        rows = [row.split(",") for row in out.splitlines()]
        self.assertEqual(rows[0], list(browse.EXPORT_COLUMNS))
        self.assertEqual([(r[0], r[9], r[11]) for r in rows[1:]], [
            ("19041.900", "Plain", "0x3"), ("19041.900", "_S.Member", "0x8"),
            ("19045.900", "Plain", "0x3"), ("19045.900", "_S.Member", "0x8"),
        ])  # one row per build number, the symbols before the structure members
        target = Path(self.tmp.name) / "out.json"
        _, out, _ = self.run_cli("export", "-f", "json", "-o", str(target))
        self.assertEqual(out, f"Wrote 4 updates to {target}\n")
        self.assertEqual([u["kb"] for u in json.loads(target.read_text())],
                         ["KB3", "KB2", "KB1", "BASE"])
        folder = Path(self.tmp.name) / "Offsets"
        _, out, _ = self.run_cli("export", "-f", "edrsandblast", "-o", str(folder))
        self.assertIn("NtoskrnlOffsets.csv: 0 file versions", out)  # the kernel is not tracked here
        self.assertEqual(sorted(p.name for p in folder.iterdir()),
                         ["CiOffsets.csv", "FltmgrOffsets.csv", "NtoskrnlOffsets.csv",
                          "WdigestOffsets.csv"])

    GUID = "0123456789ABCDEF0123456789ABCDEF"

    def cached(self) -> tuple[bytes, bytes]:
        """Put the file of KB3 and its PDB in the cache; nothing else can be downloaded."""
        image = builders.pe(timestamp=3, image_size=0x1000, pdb=("demo.pdb", self.GUID, 1))
        symbols = builders.pdb([("Plain", 1, 0)])
        for name, key, data in (("demo.dll", "000000031000", image),
                                ("demo.pdb", self.GUID + "1", symbols)):
            path = self.cfg.cache_dir / name / key / name
            path.parent.mkdir(parents=True)
            path.write_bytes(data)
        return image, symbols

    def test_pull_copies_the_file_and_its_pdb_under_the_version_of_the_file(self):
        image, symbols = self.cached()
        out_dir = Path(self.tmp.name) / "pulled"
        code, out, _ = self.run_cli("pull", "KB3", "--pdb", "-o", str(out_dir))
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines(), [str(out_dir / "demo_10.0.19041.900.dll"),
                                            str(out_dir / "demo_10.0.19041.900.pdb")])
        self.assertEqual((out_dir / "demo_10.0.19041.900.dll").read_bytes(), image)
        self.assertEqual((out_dir / "demo_10.0.19041.900.pdb").read_bytes(), symbols)

    def test_pull_of_a_module_that_is_not_tracked_says_so(self):
        code, out, err = self.run_cli("pull", "KB3", "-m", "nosuch",
                                      "-o", str(Path(self.tmp.name) / "pulled"))
        self.assertEqual((code, out), (1, ""))  # and no cache folder was needed for that
        self.assertEqual(err, "Nothing to download: no tracked module matches.\n")

    def test_pull_names_a_module_the_update_has_no_file_for(self):
        db = cli.DB(self.cfg.db_path)
        db.upsert_update(22000, 100, "KB9", "none", "2021-10-12")  # ships nothing we track
        db.conn.commit()
        db.close()
        code, out, err = self.run_cli("pull", "KB9", "-o", str(Path(self.tmp.name) / "pulled"))
        self.assertEqual((code, out), (1, ""))
        self.assertTrue(err.startswith("Not downloaded: demo.dll: no file known"))

    def test_pull_writes_what_it_can_and_names_what_it_could_not_get(self):
        image, _ = self.cached()
        (self.cfg.cache_dir / "demo.pdb" / (self.GUID + "1") / "demo.pdb").unlink()
        out_dir = Path(self.tmp.name) / "pulled"
        gone = unittest.mock.patch.object(
            tui.browse.Store, "_download",
            side_effect=browse.NotAvailable("not on the symbol server"))
        with gone:
            code, out, err = self.run_cli("pull", "KB3", "--pdb", "-o", str(out_dir))
            # The file is written, and the status says that not everything asked for is there.
            self.assertEqual((code, out), (1, f"{out_dir / 'demo_10.0.19041.900.dll'}\n"))
            self.assertEqual(err, "Not downloaded: the PDB of demo.dll: not on the symbol server\n")
            code, out, err = self.run_cli("pull", "KB1", "-o", str(out_dir))  # not in the cache
            self.assertEqual((code, out), (1, ""))
            self.assertEqual(err, "Not downloaded: demo.dll: not on the symbol server\n")

    def test_update_alone_does_everything_then_prints_the_status(self):
        def steps(cfg, db, log, **kwargs):  # what the update says as it goes
            for line in ("First step...", "  a line of it", "Second step...", "  one of its own"):
                log(line)

        with unittest.mock.patch.object(cli.sync, "everything", side_effect=steps) as everything:
            code, out, _ = self.run_cli("update", "--retry", "--workers", "2")
        self.assertEqual(code, 0)
        said = everything.call_args.kwargs.pop("log")
        self.assertEqual(everything.call_args.kwargs,
                         {"retry": True, "workers": 2, "resolve_offsets": True})
        # Each step stands apart from the one before, and the status from them all.
        self.assertEqual(out.splitlines()[:6], [
            "First step...", "  a line of it", "", "Second step...", "  one of its own", ""])
        self.assertTrue(said.said)
        self.assertIn("demo.dll: 3 binaries resolved", out)
        with unittest.mock.patch.object(cli.sync, "everything") as everything:
            self.run_cli("update", "--index-only")
        self.assertFalse(everything.call_args.kwargs["resolve_offsets"])

    def test_update_of_a_few_builds_lists_them_and_says_what_was_done(self):
        def some(cfg, db, pick, **kwargs):
            return pick(browse.list_updates(cfg, db)), {"ok": 2}

        with unittest.mock.patch.object(cli.sync, "some", some):
            code, out, _ = self.run_cli("update", "19041", "--latest")
            self.assertEqual(code, 0)
            self.assertEqual(out.splitlines(), [
                "Latest update per Windows version:",
                "19041.900          2021-03-09  KB3        Windows 10 2004 - 22H2",
                "1 version(s), 2 binaries resolved.",
            ])
            _, out, _ = self.run_cli("update", "kb3")  # without --latest these are updates
            self.assertEqual(out.splitlines(), [
                "19041.900          2021-03-09  KB3        Windows 10 2004 - 22H2",
                "1 update(s), 2 binaries resolved.",
            ])
            # An update that is listed and could not be read is not passed off as done.
            with unittest.mock.patch.object(cli.sync, "incomplete", return_value=True):
                _, out, _ = self.run_cli("update", "kb3")
            self.assertEqual(out.splitlines()[-1], "Not complete: 19041.900. The lines above "
                                                   "say why; run the command again to retry.")
            code, _, err = self.run_cli("update", "kb999")
            self.assertEqual((code, err), (1, "No update matches 'kb999'.\n"))

    def test_scans_passes_when_no_pattern_disagrees_with_a_pdb(self):
        self.assertEqual(self.run_cli("scans"), (0, "", ""))  # no pattern in this configuration

    def test_publish_writes_the_files_and_a_manifest_that_describes_them(self):
        out_dir = Path(self.tmp.name) / "export"
        answer = unittest.mock.Mock(stdout="abc1234\n")
        with unittest.mock.patch("subprocess.run", return_value=answer):
            code, out, _ = self.run_cli("publish", "-o", str(out_dir))
        self.assertEqual((code, out), (
            0, f"Wrote offsets.csv, offsets.json, edrsandblast/ and MANIFEST.txt to {out_dir}/\n"
               "For a release: offsets.csv, offsets.json, MANIFEST.txt and edrsandblast.zip, "
               "which is the edrsandblast folder as one file.\n"))
        manifest = (out_dir / "MANIFEST.txt").read_text()
        self.assertIn(", code abc1234\n", manifest)
        csv_bytes = (out_dir / "offsets.csv").read_bytes()
        rows = csv_bytes.decode().splitlines()[1:]
        self.assertEqual(len(rows), 10)  # 2 values for each of the 5 build numbers listed
        self.assertRegex(manifest, r"updates +4\n")
        self.assertRegex(manifest, r"rows in offsets.csv +10\n")
        self.assertRegex(manifest, r"source pdb / scan +10 / 0\n")
        self.assertRegex(manifest, r"shipped_by_this_update 0 +2\n")  # KB2 carries the file of KB1
        if os.linesep == "\n":  # the checksums are those of the files as written here
            self.assertIn(hashlib.sha256(csv_bytes).hexdigest(), manifest)
            self.assertIn(hashlib.sha256((out_dir / "offsets.json").read_bytes()).hexdigest(),
                          manifest)
        self.assertTrue((out_dir / "edrsandblast" / "NtoskrnlOffsets.csv").is_file())
        # The four files are also one file to attach to a release: the same bytes, under
        # the names EDRSandblast looks for.
        zipped = (out_dir / "edrsandblast.zip").read_bytes()
        with zipfile.ZipFile(io.BytesIO(zipped)) as archive:
            self.assertEqual(sorted(archive.namelist()), [
                f"edrsandblast/{module}Offsets.csv"
                for module in ("Ci", "Fltmgr", "Ntoskrnl", "Wdigest")])
            for name in archive.namelist():
                self.assertEqual(archive.read(name), (out_dir / name).read_bytes())
            # Dated by the newest update they cover (KB3), not by the day they were written.
            self.assertEqual({entry.date_time for entry in archive.infolist()},
                             {(2021, 3, 9, 0, 0, 0)})
        self.assertIn(hashlib.sha256(zipped).hexdigest(), manifest)
        with unittest.mock.patch("subprocess.run", side_effect=FileNotFoundError("git")):
            self.run_cli("publish", "-o", str(out_dir))  # no git on this machine
        self.assertIn(", code unknown\n", (out_dir / "MANIFEST.txt").read_text())
        # Written again from the same data, the archive is the same file.
        self.assertEqual((out_dir / "edrsandblast.zip").read_bytes(), zipped)


class TuiTests(Fixture, unittest.IsolatedAsyncioTestCase):
    @contextlib.asynccontextmanager
    async def opened(self, width=100, values=(2, 3), height=30):
        digest = self.cfg.modules["demo.dll"].digest
        for sha, value in zip("bc", values):  # the release media ("a") stays unresolved
            self.db.save_result(sha * 64, "ok", None, digest, None,
                                [("Plain", "symbol", value, None, "pdb"),
                                 ("_S.Member", "field", 8, None, "scan")])
        app = tui.Tui(self.cfg, self.db)
        async with app.run_test(size=(width, height)) as pilot:
            await self.settled(app, pilot)
            yield app, pilot

    @staticmethod
    async def settled(app, pilot):
        """Wait for what the TUI reads off the screen: the filter needs it to limit the updates."""
        for _ in range(400):
            await pilot.pause(0.005)
            if app.lookup is not None or app.told[1] == "error":
                break
        await pilot.pause()

    @staticmethod
    def title(app, pane):
        return Text.from_markup(app.query_one(pane).border_title).plain

    @staticmethod
    def kbs(app):
        table = app.query_one("#updates")
        return [str(table.get_row_at(i)[2]) for i in range(table.row_count)]

    @staticmethod
    def offsets(app):
        table = app.query_one("#offsets")
        return [[str(cell).strip() for cell in table.get_row_at(i)] for i in range(table.row_count)]

    @staticmethod
    def keys(app):
        """The lines of the bar at the bottom: the keys and what each one does."""
        return [line.strip() for line in str(app.query_one("#keys").render()).split("\n")]

    async def test_lists_are_stacked_on_a_narrow_terminal(self):
        async with self.opened(100) as (app, _):
            self.assertTrue(app.query_one("#panes").has_class("stacked"))
            self.assertEqual([str(c.label) for c in app.query_one("#offsets").columns.values()],
                             ["Offset", "Value", "Source"])
            self.assertEqual(self.offsets(app), [["demo.dll  10.0.19041.900", "", ""],
                                                 ["Plain", "0x3", "pdb"],
                                                 ["_S.Member", "0x8", "pattern"]])

    async def test_the_selected_update_stays_in_view_when_the_stacked_list_scrolls(self):
        # A screen short enough for the list of four updates to scroll in its pane.
        async with self.opened(100, height=20) as (app, pilot):
            table, pane = app.query_one("#updates"), app.query_one("#updates-pane")
            self.assertTrue(app.query_one("#panes").has_class("stacked"))
            # The list ends where its pane ends, and does not show all four at once.
            self.assertLessEqual(table.region.bottom, pane.region.bottom)
            self.assertLess(table.size.height - 1, table.row_count)
            for kb in ("KB2", "KB1", "BASE"):
                await pilot.press("down")
                await pilot.pause()
                self.assertEqual(app.current.kb, kb)
                # The header, then the rows from the one the list is scrolled to.
                line = table.region.y + 1 + table.cursor_row - round(table.scroll_y)
                self.assertTrue(table.region.y < line < pane.region.bottom, (kb, line))

    async def test_lists_are_side_by_side_on_a_wide_terminal(self):
        async with self.opened(200) as (app, _):
            self.assertFalse(app.query_one("#panes").has_class("stacked"))
            self.assertEqual(len(self.offsets(app)), 3)

    async def test_the_layout_is_the_one_of_the_size_the_terminal_has_now(self):
        # As a zoom in then out: the lists were arranged for the size of one resize before.
        async with self.opened(200) as (app, pilot):
            panes, bar = app.query_one("#panes"), app.query_one("#keys")
            for width, stacked in ((100, True), (200, False), (100, True), (100, True)):
                await pilot.resize_terminal(width, 30)
                await pilot.pause()
                self.assertEqual(panes.has_class("stacked"), stacked, width)
                # The keys are laid out for that width too.
                self.assertLessEqual(max(map(len, str(bar.render()).split("\n"))), width - 2)
                self.assertEqual(len(self.keys(app)), 4 if stacked else 2)

    async def test_a_build_typed_in_the_search_is_the_one_listed(self):
        async with self.opened() as (app, pilot):
            await pilot.press("/", *"19045.900")
            await pilot.pause()
            self.assertEqual(str(app.query_one("#updates").get_row_at(0)[0]), "19045.900")
            self.assertIn("19045.900  KB3", app.query_one("#offsets-pane").border_title)
            self.assertEqual(str(app.query_one("#same").render()),
                             "Same update and files as 19041.900. The files are stamped "
                             "10.0.19041, not 19045.")

    async def test_a_renumbered_update_says_under_its_title_the_number_its_list_gives(self):
        self.db.upsert_binary("f" * 64, "other.dll", "10.0.19041.903", 5, 1, 1)
        self.db.link(self.db.upsert_update(19041, 900, "KB3", "22H2", "2021-03-09"),
                     "other.dll", "f" * 64)
        self.db.renumber()
        async with self.opened() as (app, pilot):
            await pilot.press("/", *"19045.900")  # as its article calls it
            await pilot.pause()
            self.assertEqual(str(app.query_one("#updates").get_row_at(0)[0]), "19041.903")
            self.assertEqual(str(app.query_one("#same").render()),
                             "Same update and files as 19045.903. The files are stamped "
                             "10.0.19041. Winbindex has this update as 19041.900. It ships "
                             "files stamped 10.0.19041.903, and no update ships a file newer "
                             "than itself.")

    async def test_the_line_on_equal_builds_is_wrapped_not_cut_on_a_narrow_terminal(self):
        async with self.opened(60) as (app, pilot):
            await pilot.press("/", *"19045.900")
            await pilot.pause()
            self.assertEqual(app.query_one("#same").size.height, 2)

    async def test_a_twin_is_said_under_the_file_name(self):
        self.db.conn.execute("UPDATE binaries SET verified = 0 WHERE sha256 = ?", ("c" * 64,))
        async with self.opened() as (app, _):
            self.assertEqual([row[0] for row in self.offsets(app)][:2], [
                "demo.dll  10.0.19041.900",
                "read from a twin: same timestamp and size as this file"])

    async def test_the_filter_stays_from_one_update_to_the_next(self):
        async with self.opened() as (app, pilot):
            await pilot.press("f", *"member", "enter")
            await pilot.pause()
            self.assertEqual([row[0] for row in self.offsets(app)],
                             ["demo.dll  10.0.19041.900", "_S.Member"])
            self.assertIn("1 of 2 values", app.query_one("#offsets-pane").border_title)
            # The media has no value yet: it is not listed while the filter is a name.
            self.assertEqual(self.kbs(app), ["KB3", "KB2", "KB1"])
            self.assertIn('3 of 4  with "member"', self.title(app, "#updates-pane"))
            await pilot.press("down")  # KB2, which carries the file of KB1
            await pilot.pause()
            # One build number names it: there is no line on equal builds.
            self.assertFalse(app.query_one("#same").has_class("shown"))
            names = [row[0] for row in self.offsets(app)]
            self.assertEqual((names[0], names[-1]), ("demo.dll  10.0.19041.500", "_S.Member"))
            self.assertNotIn("Plain", names)

    async def test_list_keys_are_letters_in_a_box_and_escape_empties_it(self):
        async with self.opened() as (app, pilot):
            self.assertTrue(app.check_action("export", ()))
            await pilot.press("/", "r", "e")
            await pilot.pause()
            box = app.query_one("#search")
            self.assertEqual((box.value, app.focused), ("re", box))
            self.assertFalse(app.check_action("export", ()))  # the bar does not offer it here
            self.assertEqual(self.keys(app),
                             ["Enter Back to the list   Esc Empty the box   Ctrl+P Themes"])
            await pilot.press("escape")
            await pilot.pause()
            self.assertEqual((box.value, app.focused), ("", box))
            await pilot.press("escape")
            await pilot.pause()
            self.assertEqual(app.focused.id, "updates")

    async def test_inks_tell_a_pattern_and_an_unresolved_file_from_a_pdb_value(self):
        async with self.opened() as (app, pilot):
            table = app.query_one("#offsets")
            self.assertEqual(table.get_row_at(1)[1].style, app.ink["value"])
            self.assertEqual(table.get_row_at(2)[1].style, app.ink["warn"])
            app.query_one("#search").value = "base"
            await pilot.pause()
            note = table.get_row_at(1)[0]
            self.assertEqual(note.plain.strip(), "not resolved yet (press r)")
            self.assertEqual(note.style.color, app.ink["warn"].color)

    async def test_the_bottom_line_shows_what_an_update_is_doing_not_the_explanation_of_it(self):
        def everything(cfg, db, log):
            # A step explains itself over several lines, for the command line.
            log("Step one: reading...\n  Source: somewhere.\n  What its numbers are.")
            log("  demo.dll   3 binaries in 2 updates")
            return {"ok": 1}

        async with self.opened() as (app, pilot):
            shown, say = [], app.say
            with unittest.mock.patch.object(tui.sync, "everything", everything), \
                    unittest.mock.patch.object(app, "say", lambda *told: (shown.append(told),
                                                                         say(*told))[1]):
                await pilot.press("U")
                await app.workers.wait_for_complete()
                await pilot.pause()
            self.assertEqual([told for told in shown if told], [
                ("Asking for the Windows updates released since 2021-03-09...", "busy"),
                ("Step one: reading...", "busy"),
                ("demo.dll   3 binaries in 2 updates", "busy"),
                ("No Windows update newer than 2021-03-09 yet (1 binary resolved)", "ok"),
            ])

    async def test_an_update_that_lists_new_windows_updates_says_how_many(self):
        def everything(cfg, db, log):
            db.upsert_update(19041, 950, "KB4", "2004", "2021-04-13")
            db.conn.commit()
            return {"ok": 2}

        async with self.opened(122) as (app, pilot):
            with unittest.mock.patch.object(tui.sync, "everything", everything):
                await pilot.press("U")
                await app.workers.wait_for_complete()
                await pilot.pause()
            self.assertEqual(app.told, ("1 new Windows update listed (2 binaries resolved)", "ok"))
            # The key now names the day of the newest update there is.
            self.assertIn("Shift+U Fetch Windows updates after 2021-04-13 (slow)",
                          self.keys(app)[0])
            with unittest.mock.patch.object(tui.sync, "everything", lambda cfg, db, log: {}):
                await pilot.press("U")
                await app.workers.wait_for_complete()
                await pilot.pause()
            self.assertEqual(app.told, (
                "No Windows update newer than 2021-04-13 yet (no new file to read)", "ok"))

    async def test_the_bottom_line_reports_a_result_then_an_error_as_written(self):
        async with self.opened() as (app, pilot):
            line = app.query_one("#status")
            app.query_one("#search").value = "base"  # the release: its file was never read
            await pilot.pause()
            tally = {"ok": 1, "error": 1}  # one failed: it is not counted as resolved
            with unittest.mock.patch.object(tui.sync, "some", return_value=([], tally)):
                await pilot.press("r")
                await app.workers.wait_for_complete()
                await pilot.pause()
            self.assertEqual(app.told,
                             ("19041 (RTM): 1 binary resolved, 1 not (1 failed)", "ok"))
            self.assertTrue(line.has_class("ok"))
            with unittest.mock.patch.object(tui.sync, "some", side_effect=OSError("cannot read cache/[/]x")):
                await pilot.press("r")
                await app.workers.wait_for_complete()
                await pilot.pause()
            self.assertTrue(line.has_class("error"))
            self.assertEqual(str(line.render()), "Resolve failed: cannot read cache/[/]x")  # not markup

    async def test_another_theme_recolours_the_values(self):
        async with self.opened() as (app, pilot):
            before = app.ink["value"]
            app.theme = "textual-light"
            await pilot.pause()
            self.assertNotEqual(app.ink["value"], before)
            self.assertEqual(app.query_one("#offsets").get_row_at(1)[1].style, app.ink["value"])

    async def test_part_of_a_value_in_the_filter_lists_the_updates_that_have_it(self):
        async with self.opened(values=(0xE2640, 0xE2700)) as (app, pilot):
            updates, pane = app.query_one("#updates"), app.query_one("#updates-pane")
            box = app.query_one("#filter")
            await pilot.press("down", "down")  # KB1
            await pilot.press("f", *"640", "enter")
            await pilot.pause()
            self.assertEqual(self.kbs(app), ["KB2", "KB1"])  # KB2 carries the file of KB1
            self.assertIn('2 of 4  with "640"', self.title(app, "#updates-pane"))
            self.assertEqual(updates.cursor_row, 1)  # still on KB1
            self.assertIn("KB1", self.title(app, "#offsets-pane"))
            self.assertEqual(self.offsets(app)[1:], [["Plain", "0xE2640", "pdb"]])
            value = app.query_one("#offsets").get_row_at(1)[1]
            self.assertEqual([value.plain[span.start:span.end] for span in value.spans], ["640"])
            box.value = "0"  # in the value, and in the version of the file, which is not searched
            await pilot.pause()
            head = app.query_one("#offsets").get_row_at(0)[0]
            self.assertEqual(head.plain, "demo.dll  10.0.19041.500")
            self.assertNotIn(tui.MATCH, [span.style for span in head.spans])
            for typed, listed in (("0xE2", ["KB3", "KB2", "KB1"]), ("E264", ["KB2", "KB1"]),
                                  ("e27", ["KB3"]), ("0x264", []), ("plain 0x8", [])):
                box.value = typed
                await pilot.pause()
                self.assertEqual(self.kbs(app), listed, typed)
            self.assertEqual(" ".join(row[0] for row in self.offsets(app)),
                             'No update has an offset matching "plain 0x8". '
                             "What is tracked is listed in offsets.toml.")
            app.query_one("#search").value = "kb"
            await pilot.pause()
            self.assertEqual(" ".join(row[0] for row in self.offsets(app)),
                             'No update has an offset matching "plain 0x8" among those the search keeps.')
            box.value = ""
            await pilot.pause()
            self.assertEqual(updates.row_count, 3)  # what the search keeps

    async def test_the_filter_works_on_the_offsets_before_and_without_the_list_of_updates(self):
        def unreadable(*_):
            raise OSError("disk [/] gone")
            yield

        with unittest.mock.patch.object(tui.browse, "lookup", unreadable):
            async with self.opened() as (app, pilot):
                self.assertEqual(app.told, ("The filter cannot limit the list of updates: "
                                            "disk [/] gone", "error"))
                await pilot.press("f", *"member", "enter", "down", "down", "down")  # the media
                await pilot.pause()
                self.assertEqual(self.kbs(app), ["KB3", "KB2", "KB1", "BASE"])
                self.assertEqual(self.title(app, "#updates-pane"), " Updates  4 ")
                self.assertEqual(" ".join(row[0] for row in self.offsets(app)),
                                 'Nothing matches "member" in this update.')
                await pilot.press("up")
                await pilot.pause()
                self.assertEqual(self.offsets(app)[-1][0], "_S.Member")

    async def test_a_click_or_enter_copies_the_value_and_says_what_happened(self):
        async with self.opened() as (app, pilot):
            hint = app.query_one("#hint")
            app.HINT_SECONDS = {True: 600, False: 600}  # still there when a slow machine looks
            with unittest.mock.patch.object(tui, "to_clipboard", return_value=True) as program:
                await pilot.click("#offsets", offset=(5, 1))  # the file name: nothing to copy
                await pilot.pause()
                self.assertFalse(hint.display)
                await pilot.click("#offsets", offset=(5, 2))
                await pilot.pause()
            program.assert_called_once_with("0x3")
            self.assertEqual((str(hint.render()), hint.display, app.clipboard),
                             ("copied 0x3", True, "0x3"))
            with unittest.mock.patch.object(tui, "to_clipboard", return_value=False):
                await pilot.press("down", "enter")  # the list has the focus since the click
                await pilot.pause()
            self.assertEqual(str(hint.render()),
                             "0x8 may not be copied: install wl-clipboard or xclip")
            self.assertTrue(hint.has_class("unsure"))

    async def test_a_reload_drops_what_was_being_read_from_the_list_of_before(self):
        async with self.opened() as (app, pilot):
            stale = iter([None, None, "what the list held before"])
            app.reading = stale
            app.reload()
            self.assertIsNone(app.reading)
            app.read_on(stale)  # its timer fires after the reload: it must change nothing
            self.assertIsNone(app.lookup)
            await self.settled(app, pilot)
            self.assertIsInstance(app.lookup, browse.Lookup)

    async def test_export_names_the_file_after_the_build_and_reports_a_failure(self):
        async with self.opened() as (app, pilot):
            with contextlib.chdir(self.tmp.name):
                await pilot.press("e")
                await pilot.pause()
                self.assertEqual(app.told, (
                    "Wrote the offsets of 19041.900 to "
                    f"{Path('offsets_19041.900_KB3.json').resolve()}", "ok"))
                written = json.loads(Path("offsets_19041.900_KB3.json").read_text())
                self.assertEqual(written["kb"], "KB3")
                refused = PermissionError(13, "Permission denied")
                with unittest.mock.patch.object(Path, "write_text", side_effect=refused):
                    await pilot.press("e")
                    await pilot.pause()
            self.assertEqual(app.told, ("Export failed: [Errno 13] Permission denied", "error"))
            self.assertTrue(app.is_running)
            self.assertEqual(app.stem(browse.search(app.all_updates, "rtm")[0]), "19041_BASE")

    async def test_the_keys_say_in_full_what_they_do_on_two_lines(self):
        async with self.opened(122) as (app, _):
            self.assertEqual(self.keys(app), [
                "/ Search updates   f Filter offsets   "
                "Shift+U Fetch Windows updates after 2021-03-09 (slow)   q Quit   Ctrl+P Themes",
                "For 19041.900:   e Export JSON   p Download tracked binaries   "
                "Shift+P Download binaries and PDBs   Click Copy a value",
            ])
            bar = app.query_one("#keys")
            self.assertEqual(bar.size.height, 2)
            # Nothing after the last key of a line: a line as wide as the screen is not cut.
            self.assertLessEqual(max(map(len, str(bar.render()).split("\n"))), bar.size.width - 2)

    async def test_no_key_is_cut_on_a_narrow_terminal(self):
        async with self.opened(80) as (app, _):
            lines = self.keys(app)
            # A long one is on a line of its own, and the short ones that follow it are not.
            self.assertEqual(lines, [
                "/ Search updates   f Filter offsets   q Quit   Ctrl+P Themes",
                "Shift+U Fetch Windows updates after 2021-03-09 (slow)",
                "For 19041.900:   e Export JSON   p Download tracked binaries",
                "Shift+P Download binaries and PDBs   Click Copy a value",
            ])
            self.assertEqual(app.query_one("#keys").size.height, len(lines))
            self.assertLessEqual(max(map(len, lines)), 78)

    async def test_the_keys_of_an_update_follow_what_is_selected_and_what_has_the_focus(self):
        async with self.opened(122) as (app, pilot):
            self.assertFalse(app.check_action("resolve", ()))  # KB3 lacks nothing
            self.assertNotIn("r Fetch", self.keys(app)[1])
            app.query_one("#search").value = "base"  # the release: its file was never read
            await pilot.pause()
            self.assertTrue(app.check_action("resolve", ()))
            self.assertTrue(self.keys(app)[1].startswith(
                "For 19041 (RTM):   r Fetch its missing offsets   e Export JSON"))
            app.query_one("#search").value = "no such update"
            await pilot.pause()
            self.assertEqual(len(self.keys(app)), 1)  # nothing is selected: no line for it
            self.assertFalse(app.check_action("export", ()))
            app.query_one("#search").value = ""
            app.set_focus(app.query_one("#offsets"))
            await pilot.pause()
            self.assertTrue(
                self.keys(app)[1].startswith("For 19041.900:   Enter Copy a value   e "))
            self.assertNotIn("Click", self.keys(app)[1])

    async def test_a_click_on_a_key_presses_it_and_the_pointer_is_told_more(self):
        async with self.opened(122) as (app, pilot):
            bar = app.query_one("#keys")
            where = {key: (start, number) for number, line in enumerate(bar.spots)
                     for start, _, key, _ in line}
            await pilot.hover("#keys", offset=where["f"])
            self.assertIn("name, module or value", bar.tooltip)
            await pilot.click("#keys", offset=where["f"])
            await pilot.pause()
            self.assertEqual(app.focused.id, "filter")
            await pilot.press("enter")
            with contextlib.chdir(self.tmp.name):
                await pilot.click("#keys", offset=where["e"])
                await pilot.pause()
                self.assertTrue(Path("offsets_19041.900_KB3.json").exists())
            await pilot.hover("#keys", offset=(0, 0))  # the margin: no key, nothing to tell
            self.assertIsNone(bar.tooltip)

    async def test_the_keys_that_download_are_dimmed_while_a_download_goes_on(self):
        async with self.opened(122) as (app, pilot):
            app.work_on(True)
            await pilot.pause()
            self.assertIsNone(app.check_action("pull", (False,)))  # shown, and not to be pressed
            self.assertTrue(app.check_action("export", ()))
            dimmed = {key for line in app.query_one("#keys").spots for _, _, key, _ in line}
            self.assertEqual(dimmed & {"p", "P", "U", "e"}, {"e"})  # a click does nothing there
            self.assertIn("p Download tracked binaries", self.keys(app)[1])
            app.work_on(False)
            await pilot.pause()
            self.assertTrue(app.check_action("pull", (False,)))

    async def test_a_download_says_what_it_fetches_and_where_it_went(self):
        async with self.opened() as (app, pilot):
            shown, say = [], app.say
            with contextlib.chdir(self.tmp.name), \
                    unittest.mock.patch.object(tui.browse, "pull", return_value=["a", "b"]), \
                    unittest.mock.patch.object(app, "say", lambda *told: (shown.append(told),
                                                                         say(*told))[1]):
                await pilot.press("P")
                await app.workers.wait_for_complete()
                await pilot.pause()
                folder = Path("pulled/19041.900_KB3").resolve()
            self.assertEqual([told for told in shown if told], [
                ("Downloading the tracked binaries and their PDBs of 19041.900 into "
                 "pulled/19041.900_KB3/...", "busy"),
                (f"2 files downloaded into {folder}/", "ok"),
            ])


@unittest.skipIf(os.name == "nt", "the stand-in program is a shell script")
class NoteTests(unittest.TestCase):
    def test_a_file_without_its_pdb_says_so_under_its_name(self):
        view = browse.ModuleView("demo.dll", "10.0.19041.900", "c" * 64, "no_pdb",
                                 "PDB not on the symbol server", None, [])
        self.assertEqual(tui.Tui.note(None, view), (browse.NO_PDB, "gap"))
        self.assertEqual(tui.Tui.note(None, replace(view, stale=True))[1], "warn")
        gone = replace(view, state="unavailable", detail="not on the symbol server")
        self.assertEqual(tui.Tui.note(None, gone), ("not on the symbol server", "gap"))


class DatabaseTests(Fixture):
    def test_what_was_written_is_in_the_file_itself_once_closed_whoever_has_it_open(self):
        # self.db stays open, as the TUI of another terminal would.
        writer = DB(self.cfg.db_path)
        writer.upsert_update(19041, 950, "KB4", "2004", "2021-04-13")
        writer.conn.commit()
        writer.close()
        # The file alone, as a copy of it or a commit has it: without the -wal beside it.
        alone = Path(self.tmp.name) / "copy.db"
        shutil.copyfile(self.cfg.db_path, alone)
        copy = sqlite3.connect(alone)
        self.addCleanup(copy.close)
        self.assertEqual(
            copy.execute("SELECT COUNT(*) FROM updates WHERE kb = 'KB4'").fetchone()[0], 1)

    def test_a_database_that_cannot_be_written_is_still_read(self):
        self.db.close()
        folder = Path(self.tmp.name)
        os.chmod(folder, 0o555)
        try:
            if os.access(folder, os.W_OK):
                self.skipTest("this user writes everywhere")
            db = DB(self.cfg.db_path)
            self.assertTrue(db.readonly)
            self.assertEqual(len(browse.list_updates(self.cfg, db)), 4)
            db.close()
        finally:
            os.chmod(folder, 0o755)
        self.assertFalse(DB(self.cfg.db_path).readonly)

    def test_a_file_an_earlier_version_stored_as_resolved_without_its_pdb_is_no_longer(self):
        self.db.save_result("b" * 64, "ok", "no PDB (not on the symbol server)", "x", None,
                            [("Plain", "symbol", 1, None, "scan")])
        self.db.save_result("c" * 64, "ok", "Query matches 2 decorated symbols", "x", None, [])
        # And one that stayed "not available" after the index learnt where to ask for it.
        self.db.save_result("a" * 64, "unavailable", "index has no timestamp/image size", "x",
                            None, [])
        self.db.conn.execute("PRAGMA user_version = 0")
        self.db.close()
        self.db = DB(self.cfg.db_path)
        self.assertEqual([(self.db.binary(n * 64)["state"], self.db.binary(n * 64)["detail"])
                          for n in "bca"],
                         [("no_pdb", "PDB not on the symbol server"),
                          ("ok", "Query matches 2 decorated symbols"), ("new", None)])
        self.assertEqual([r["sha256"] for r in self.db.pending({"demo.dll": "x"})], ["a" * 64])
        self.assertEqual(len(self.db.offsets("b" * 64)), 1)  # what the pattern found is kept
        self.assertEqual(self.db.conn.execute("PRAGMA user_version").fetchone()[0], 1)


class ClipboardTests(unittest.TestCase):
    def test_copied_means_a_program_took_the_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            program = Path(tmp) / "xclip"
            program.write_text(f'#!/bin/sh\n/bin/cat > "{tmp}/got"\n')
            program.chmod(0o755)
            with unittest.mock.patch.dict("os.environ", {"PATH": tmp, "DISPLAY": ":0"}, clear=True):
                self.assertTrue(tui.to_clipboard("0x4B8"))
            self.assertEqual((Path(tmp) / "got").read_text(), "0x4B8")
            with unittest.mock.patch.dict("os.environ", {"PATH": tmp}, clear=True):
                self.assertFalse(tui.to_clipboard("0x4B8"))  # no display: it is not even tried
            program.write_text("#!/bin/sh\nexit 1\n")
            with unittest.mock.patch.dict("os.environ", {"PATH": tmp, "DISPLAY": ":0"}, clear=True):
                self.assertFalse(tui.to_clipboard("0x4B8"))  # it refused


class PackageTests(unittest.TestCase):
    INDEX = """<File id="1" name="amd64_microsoft-windows-x_31bf3856ad364e35_10.0.26100.1150_none_ab12\\f\\demo.dll" length="9">
      <Hash alg="SHA256" value="%s" /><Delta><Source type="%s" offset="16" length="4">
      <Hash alg="SHA256" value="FF" /></Source></Delta></File>"""

    def test_index_keeps_the_storage_type_and_the_file_hash(self):
        entry = msu.psf_entries(self.INDEX % ("AB" * 32, "PA30"), {"demo.dll"})["demo.dll"]
        self.assertEqual(entry, ("10.0.26100.1150", 16, 4, "PA30", "ab" * 32, False))

    def test_a_file_under_n_is_marked_whole(self):
        index = (self.INDEX % ("AB" * 32, "RAW")).replace("\\f\\", "\\n\\")
        self.assertTrue(msu.psf_entries(index, {"demo.dll"})["demo.dll"][5])
        self.assertEqual(msu.expand(b"MZ...", Path(".")), b"MZ...")  # already a file
        self.assertEqual(msu.expand(b"not a delta", Path(".")), msu.UNREADABLE)

    def test_unwrapped_data_must_have_the_announced_hash(self):
        with tempfile.TemporaryDirectory() as tmp:  # not a delta: nothing valid comes out
            self.assertEqual(msu.unwrap(b"junk", "00" * 32, Path(tmp)), msu.UNREADABLE)


class ParsingTests(unittest.TestCase):
    def test_plain_name(self):
        self.assertEqual(plain_name("?LogonSessionList@@3PAU_LIST_ENTRY@@A"), "LogonSessionList")
        self.assertEqual(plain_name("?g_x@Ns@@3HA"), "g_x")
        self.assertIsNone(plain_name("??0Foo@@QEAA@XZ"))
        self.assertIsNone(plain_name("PsActiveProcessHead"))

    def test_version_key(self):
        self.assertGreater(version_key("10.0.19041.1000"), version_key("10.0.19041.999"))
        self.assertEqual(version_key(None), ())

    def _pe(self, code: bytes) -> PE:
        dos = b"MZ" + b"\0" * 58 + struct.pack("<I", 64)
        coff = b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 1, 7, 0, 0, 240, 0)
        optional = struct.pack("<H", 0x20B) + b"\0" * 238
        section = b".text\0\0\0" + struct.pack("<IIII", len(code), 0x1000, len(code), 0x200)
        header = (dos + coff + optional + section + b"\0" * 12 + struct.pack("<I", 0x60000020)).ljust(0x200, b"\0")
        return PE(header + code)

    def test_scan_requires_a_single_target(self):
        pattern, mask = parse_pattern("48 8D 0D")
        scan = Scan("x", pattern, mask, 3, 0, 999999)
        one = b"\x90" * 4 + b"\x48\x8D\x0D" + struct.pack("<i", 0x100) + b"\x90" * 8
        self.assertEqual(scan_target(self._pe(one), scan), 0x1000 + 4 + 7 + 0x100)
        two = one + b"\x48\x8D\x0D" + struct.pack("<i", 0x500) + b"\x90" * 8
        self.assertIsNone(scan_target(self._pe(two), scan))


if __name__ == "__main__":
    unittest.main()
