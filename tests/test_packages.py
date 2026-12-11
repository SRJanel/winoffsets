"""Offline tests for reading the update packages: delta headers, package indexes, release pages."""

import hashlib
import os
import tempfile
import unittest
import unittest.mock
from pathlib import Path

import requests

import builders
from builders import pa30 as _pa30
from winoffsets import catalog, delta, media, msu


def setUpModule():
    builders.offline()


class DeltaTests(unittest.TestCase):
    def test_timestamp_and_size_are_read_from_the_header(self):
        self.assertEqual(delta.target_of(_pa30(0xD23298DE, 634880)), (0xD23298DE, 634880))

    def test_crc_prefix_is_skipped(self):
        self.assertEqual(delta.target_of(b"\xAA" * 4 + _pa30(0x5A820AF0, 4096)), (0x5A820AF0, 4096))

    def test_target_hash_identifies_the_file(self):
        import hashlib

        data = b"shipped file"
        patch = _pa30(0x5A820AF0, len(data), hashlib.md5(data).digest())
        self.assertTrue(delta.produces(patch, data))
        self.assertFalse(delta.produces(patch, b"look-alike!!"))
        self.assertIsNone(delta.produces(b"MZ" + b"\0" * 64, data))

    def test_other_data_is_rejected(self):
        self.assertIsNone(delta.target_of(b"MZ" + b"\0" * 64))
        self.assertIsNone(delta.target_of(b"PA30"))
        self.assertIsNone(delta.produces(b"PA31", b"anything"))

    def test_the_newer_form_of_delta_is_read_the_same_way(self):
        data = b"shipped file"
        patch = builders.pa31(0xD23298DE, len(data), hashlib.md5(data).digest())
        self.assertEqual(delta.target_of(patch), (0xD23298DE, len(data)))
        self.assertEqual(delta.target_of(b"\xAA" * 4 + patch), (0xD23298DE, len(data)))
        self.assertTrue(delta.produces(patch, data))
        self.assertFalse(delta.produces(patch, b"look-alike!!"))
        # A delta for something that is not an executable image names no timestamp.
        self.assertIsNone(delta.target_of(builders.pa31(0xD23298DE, 12, file_types=0x10F)))

    def test_a_hash_in_an_algorithm_that_is_not_known_proves_nothing(self):
        self.assertIsNone(delta.produces(_pa30(1, 12, b"\x11" * 16, algorithm=0x1234), b"shipped file"))


@unittest.skipIf(os.name == "nt", "the stand-in program is a shell script")
class DeltaProgramTests(unittest.TestCase):
    """Files compressed as a delta against nothing are undone by an external program."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name) / "work"

    def program(self, writes: str) -> None:
        """Stand in for ms-delta: it notes its arguments and writes *writes* as the result."""
        script = Path(self.tmp.name) / "ms-delta"
        script.write_text(
            '#!/bin/sh\necho "$*" > "$(dirname "$0")/called"\n'
            'while [ $# -gt 0 ]; do [ "$1" = --output ] && out=$2; shift; done\n'
            f"printf '%s' '{writes}' > \"$out\"\n")
        script.chmod(0o755)
        patch = unittest.mock.patch.object(msu, "_ms_delta", return_value=str(script))
        patch.start()
        self.addCleanup(patch.stop)

    def called(self) -> str:
        return (Path(self.tmp.name) / "called").read_text()

    def test_what_it_gives_is_kept_only_with_the_hash_the_package_announces(self):
        self.program("MZ the file")
        right = hashlib.sha256(b"MZ the file").hexdigest()
        self.assertEqual(msu.unwrap(b"PA30 wrapped", right, self.work), b"MZ the file")
        self.assertIn("apply --format pa30 --delta", self.called())
        self.assertEqual(msu.unwrap(b"PA30 wrapped", "00" * 32, self.work), msu.UNREADABLE)
        self.assertEqual(list(self.work.iterdir()), [])  # neither the delta nor the result is left

    def test_a_whole_file_is_expanded_with_or_without_a_checksum_in_front(self):
        self.program("MZ the file")
        self.assertEqual(msu.expand(b"PA31 delta against nothing", self.work), b"MZ the file")
        self.assertIn("apply --format pa31 --delta", self.called())
        self.assertEqual(msu.expand(b"\xAA" * 4 + b"PA30 the same", self.work), b"MZ the file")
        self.assertIn("apply --format pa30 --delta", self.called())
        self.assertEqual(list(self.work.iterdir()), [])

    def test_a_result_that_is_not_a_file_is_refused(self):
        self.program("not an executable")
        self.assertEqual(msu.expand(b"PA30 delta", self.work), msu.UNREADABLE)


class PackageTests(unittest.TestCase):
    def test_component_paths(self):
        match = msu._COMPONENT.match(
            "amd64_microsoft-windows-lsa_31bf3856ad364e35_10.0.20348.261_none_0123abcd/f/lsasrv.dll"
        )
        self.assertEqual(match.groups(), ("10.0.20348.261", "lsasrv.dll"))
        self.assertIsNone(msu._COMPONENT.match(
            "wow64_microsoft-windows-lsa_31bf3856ad364e35_10.0.20348.261_none_0123abcd/f/lsasrv.dll"
        ))
        self.assertIsNone(msu._COMPONENT.match(
            "amd64_microsoft-windows-lsa_31bf3856ad364e35_10.0.20348.261_none_0123abcd/r/x/lsasrv.dll"
        ))

    def test_psf_index(self):
        component = "amd64_microsoft-windows-lsa_31bf3856ad364e35_10.0.25398.{}_none_0123abcd"
        entry = (
            '<File id="{}" name="{}\\f\\{}" length="9"><Hash alg="SHA256" value="00" />'
            '<Delta><Source type="{}" offset="{}" length="{}"><Hash value="00" /></Source>'
            "</Delta></File>"
        )
        xml = (
            entry.format(1, component.format(469), "lsasrv.dll", "RAW", 100, 24)
            + entry.format(2, component.format(531), "lsasrv.dll", "RAW", 200, 30)
            + entry.format(3, component.format(531), "wdigest.dll", "PA30", 300, 5)
            + entry.format(4, component.format(531), "other.dll", "RAW", 400, 5)
        )
        self.assertEqual(
            msu.psf_entries(xml, {"lsasrv.dll", "wdigest.dll"}),
            {"lsasrv.dll": ("10.0.25398.531", 200, 30, "RAW", "", False),
             # compressed once more: listed, so that it is unwrapped or reported
             "wdigest.dll": ("10.0.25398.531", 300, 5, "PA30", "", False)},
        )

    def test_numbered_cabinet_index(self):
        xml = (
            '<File id="1" name="amd64_microsoft-windows-lsa_31bf3856ad364e35_10.0.14393.8519'
            '_none_0123abcd\\lsasrv.dll" length="9"><Hash value="00"/><Delta>'
            '<Source type="PA30" name="709"><Hash value="00"/></Source><Basis file="1"/>'
            "</Delta></File>"
            '<File id="2" name="wow64_microsoft-windows-lsa_31bf3856ad364e35_10.0.14393.8519'
            '_none_0123abcd\\lsasrv.dll" length="9"><Delta><Source type="PA30" name="5"/>'
            "</Delta></File>"
        )
        self.assertEqual(
            msu.cab_index_entries(xml, {"lsasrv.dll"}), {"lsasrv.dll": ("10.0.14393.8519", "709", False)}
        )

    def test_label_comes_from_the_package_when_the_copy_is_a_later_sibling(self):
        self.assertEqual(
            catalog.shipped_version("10.0.20348.261", "10.0.20348.288"), ("10.0.20348.261", True)
        )

    def test_older_stamp_is_an_unchanged_file(self):
        self.assertEqual(
            catalog.shipped_version("10.0.20348.261", "10.0.20348.230"), ("10.0.20348.230", False)
        )

    def test_earliest_known_label_is_kept(self):
        self.assertEqual(
            catalog.shipped_version("10.0.20348.320", "10.0.20348.400", "10.0.20348.261"),
            ("10.0.20348.261", True),
        )

    def test_release_table_is_parsed(self):
        page = builders.Web(otherwise=builders.Reply(
            "<table><tr><td>2021-09-14</td><td>20348.230</td><td>KB5005575</td></tr>"
            "<tr><td>2021-09-14</td><td>20348.231</td><td>KB1 hotpatch</td></tr>"
            "<tr><td>2024-01-09</td><td>26100.5</td><td>KB2</td></tr></table>"))
        self.assertEqual(
            catalog.releases(20348, page),
            [catalog.Release("KB5005575", 230, "2021-09-14")],
        )

    def test_a_page_that_is_refused_is_an_error_not_a_page_that_lists_nothing(self):
        refused = builders.Web(otherwise=builders.Reply("Too many requests", status=429))
        for read in (lambda: catalog.releases(20348, refused),
                     lambda: catalog.listed_releases(25398, "https://support.test/x", refused),
                     lambda: catalog.package_url("KB1", ["server"], refused)):
            with self.assertRaises(requests.HTTPError):
                read()


class HistoryPageTests(unittest.TestCase):
    def test_support_page_entries(self):
        page = builders.Web(otherwise=builders.Reply(
            "<a>May 12, 2026&mdash;KB5087541 (OS Build 25398.2330)</a>"
            "<a>April 8, 2025\u2014 KB5055527 (OS Build 25398.1551)</a>"
            "<a>April 8, 2025\u2014KB5055526 (OS Builds 20348.3453 and 25398.1551) Out-of-band</a>"
            "<a>March 1, 2025\u2014KB1 (OS Build 20348.1)</a>"))
        self.assertEqual(
            catalog.listed_releases(25398, "url", page),
            [
                catalog.Release("KB5055527", 1551, "2025-04-08"),
                catalog.Release("KB5055526", 1551, "2025-04-08"),
                catalog.Release("KB5087541", 2330, "2026-05-12"),
            ],
        )


class MediaTests(unittest.TestCase):
    def test_wim_paths(self):
        pattern = media._WIM_PATH
        self.assertEqual(pattern.match("2/Windows/System32/cloudAP.dll").groups(), ("2", "cloudAP.dll"))
        self.assertEqual(
            pattern.match("Windows/System32/drivers/fltMgr.sys").groups(), (None, "fltMgr.sys")
        )
        self.assertIsNone(pattern.match("1/Windows/SysWOW64/wdigest.dll"))


if __name__ == "__main__":
    unittest.main()
