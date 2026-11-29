"""Offline tests for the update-package and media paths."""

import unittest

from winoffsets import catalog, delta, media, msu


class _BitWriter:
    """Inverse of delta._Bits, to build headers for the tests."""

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


def _pa30(timestamp, target_size, digest=b"\x11" * 16):
    pre = _BitWriter()
    pre.raw(0x180000000, 64)
    pre.raw(0, 32)
    pre.raw(timestamp, 32)
    pre.raw(0, 32)
    head = _BitWriter()
    for value in (0xF, 1, 0, target_size, 0x8003):
        head.number(value)
    head.buffer(digest)
    head.buffer(pre.bytes())
    return b"PA30" + b"\0" * 8 + head.bytes() + b"\0" * 16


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
        class Session:
            def get(self, *args, **kwargs):
                return type("R", (), {"text": (
                    "<table><tr><td>2021-09-14</td><td>20348.230</td><td>KB5005575</td></tr>"
                    "<tr><td>2021-09-14</td><td>20348.231</td><td>KB1 hotpatch</td></tr>"
                    "<tr><td>2024-01-09</td><td>26100.5</td><td>KB2</td></tr></table>"
                )})()

        self.assertEqual(
            catalog.releases(20348, Session()),
            [catalog.Release("KB5005575", 230, "2021-09-14")],
        )


class HistoryPageTests(unittest.TestCase):
    def test_support_page_entries(self):
        class Session:
            def get(self, *args, **kwargs):
                return type("R", (), {"text": (
                    "<a>May 12, 2026&mdash;KB5087541 (OS Build 25398.2330)</a>"
                    "<a>April 8, 2025\u2014 KB5055527 (OS Build 25398.1551)</a>"
                    "<a>April 8, 2025\u2014KB5055526 (OS Builds 20348.3453 and 25398.1551) Out-of-band</a>"
                    "<a>March 1, 2025\u2014KB1 (OS Build 20348.1)</a>"
                )})()

        self.assertEqual(
            catalog.listed_releases(25398, "url", Session()),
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
