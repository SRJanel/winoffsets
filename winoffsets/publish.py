"""Write the publishable export: offsets.csv, offsets.json, the EDRSandblast files and a
MANIFEST.txt that explains them."""

from __future__ import annotations

import csv
import datetime
import hashlib
import io
import zipfile
from collections import Counter
from pathlib import Path

from . import browse, edr
from .config import Config
from .db import DB

GUIDE = """\
winoffsets export
generated {date}, code {commit}

Symbol RVAs and structure member offsets for Windows x64 cumulative
updates, Windows 10 1507 and later, client and server.

  offsets.csv    one row per update / module / offset
  offsets.json   same data, one object per update
  edrsandblast/  NtoskrnlOffsets.csv, CiOffsets.csv, FltmgrOffsets.csv and
                 WdigestOffsets.csv in the format EDRSandblast reads: one
                 row per file version, hex without prefix, 0 when absent.
                 edrsandblast.zip is this folder as one file.

{numbers}


FINDING YOUR BUILD
------------------
Get the build and UBR of the machine: winver, or CurrentBuild and UBR in
HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion. Example: 19045.5965.
5965 is the UBR, it increases with each cumulative update.

  grep '^19045.5965,' offsets.csv

or search for the KB of the last installed cumulative update (here
KB5060533). Some of the rows you get:

  module        name                   kind    value
  ntoskrnl.exe  PsActiveProcessHead    symbol  0xC1E100
  ntoskrnl.exe  _EPROCESS.Token        field   0x4B8
  ntoskrnl.exe  _EPROCESS.Protection   field   0x87A
  wdigest.dll   l_LogSessList          symbol  0x45488

Some Windows versions are the same binaries under a different build number
and receive the same cumulative updates:

  19041, 19042, 19043, 19044, 19045   Windows 10 2004, 20H2, 21H1, 21H2, 22H2
  18362, 18363                        Windows 10 1903, 1909
  22621, 22631                        Windows 11 22H2, 23H2
  26100, 26200, 26300                 Windows 11 24H2, 25H2, 26H2

The rows of such an update are repeated under each build number, with the
same values: 19044.5965 and 19045.5965 are both in the file. A build number
is listed from the release date of its Windows version onwards. The end of
support of each version is not taken into account, so a few listed builds
never existed (19042.5965: 20H2 no longer received updates in 2025).


COLUMNS
-------
build
  <build>.<UBR>, as reported by the machine.
  "<build> (RTM)", e.g. "20348 (RTM)": the binaries of the original release
  of that Windows version, before any cumulative update. They are read from
  the installation media.

kb
  KB number of the cumulative update. Two numbers separated by a comma when
  Microsoft released the same build under two KBs. BASE for RTM rows.

released
  Release date of the update.

edition
  Windows versions the update applies to.

module
  The binary the offset belongs to (ntoskrnl.exe, lsasrv.dll, ...).

version
  File version of that binary. It is frequently lower than the build of the
  update, because an update only replaces the binaries that changed. Update
  19045.5965 comes with ntoskrnl.exe 10.0.19041.5965 but wdigest.dll
  10.0.19041.5915: wdigest was not rebuilt since .5915. (The file versions
  say 19041 on 19042 to 19045 as well, these versions share their binaries.)

sha256
  SHA-256 of the binary. If it matches the file on your machine you have the
  right row. With verified 0 it may not match, see verified.

shipped_by_this_update
  1 if the update package contains this binary, 0 if it does not.

  A cumulative update does not contain binaries that were never changed
  since the release of that Windows version. A machine on such a build
  still runs the binary that came with an earlier update or with the
  installation media. For those the row shows that older binary, with 0 in
  this column. The offsets apply to the build all the same; the column only
  says the binary was not delivered by this KB.

  Example: 20348.230 (Server 2022, KB5005575) does not contain wdigest.dll.
  The row for 20348.230 / wdigest.dll has version 10.0.20348.1 and
  shipped_by_this_update 0, i.e. the wdigest.dll from the installation
  media, which is what is on disk on a 20348.230 server.

verified
  1: the offsets were read from exactly the file this update installs.
  0: they were read from another build of that file which has the same code.

  How a row is produced. For each binary of an update we know its name, its
  PE timestamp and its size. We download the binary with that name,
  timestamp and size from the Microsoft symbol server, read in it which PDB
  it was built with, download that PDB and read the offsets from it.

  Where it goes wrong. Microsoft often builds the same DLL several times
  without changing its code; only the version number written in the file
  changes. These builds have the same timestamp and the same size. The
  symbol server identifies a file by timestamp and size only, so it keeps
  one of these builds and returns it for all of them. The file we download
  can therefore be a different build than the one in the update: same code,
  another version number inside, another SHA-256.

  What the column records. When the downloaded file is proven to be the one
  from the update (its hash equals the hash given by the update package or
  by the file index), verified is 1. Otherwise it is 0.

  Are verified 0 offsets right? They should be: offsets depend on the code
  and data of the binary, and the version number is stored apart, in the
  resource section. How far this was checked:

  Windows Server 2022, all 97 updates: the true file was rebuilt from the
  update package for 726 files of 8 modules (cloudap, dpapisrv, fltmgr,
  kerberos, lsasrv, msv1_0, tspkg, wdigest) and compared with the
  downloaded build. 151 were the same file. 575 were another build: in all
  575, every section other than the resources was identical and the file
  referenced the same PDB. None differed in code. ci.dll and ntoskrnl.exe
  (194 files) could not be rebuilt and are not part of this check.

  Outside that check only {pairs} files were compared, with the same result.
  The rest was not, because obtaining the true file means downloading the
  whole update package (up to 2 GB each) plus the installation media it is
  a patch against. Nothing known to us suggests other Windows versions
  behave differently from Server 2022, but that is an assumption.

  In practice: use verified 0 rows like the others. The sha256 column may
  not match the file on your machine, that is expected. If a wrong offset
  would crash the target, confirm one value in a debugger first.

  Example: in 19045.5965, ntoskrnl.exe is verified 1 and wdigest.dll is
  verified 0. The wdigest offsets were read from a build with the same
  timestamp and size as wdigest.dll 10.0.19041.5915 but another version
  number inside.

name
  Symbol name (PsActiveProcessHead), or Structure.Member for a member
  (_EPROCESS.Token).

kind
  symbol: value is an RVA, add it to the load address of the module.
    ntoskrnl.exe loaded at 0xFFFFF80312400000, PsActiveProcessHead 0xC1E100
    -> 0xFFFFF8031301E100.
  field: value is the offset of the member from the start of the structure.
    _EPROCESS.Token 0x4B8 -> the token pointer is at EPROCESS + 0x4B8.

value
  Hexadecimal.

bits
  Set for bitfields only, as position:length, bit 0 being the lowest bit.
  _HANDLE_TABLE_ENTRY.ObjectPointerBits has value 0x0 and bits 20:44: take
  the 64-bit value at offset 0x0 of the entry, the member is 44 bits
  starting at bit 20.

source
  pdb: read from the Microsoft PDB of that binary. Almost all rows.
  scan: no PDB was available for that binary (it happens on very recent
    builds), so the address was found by searching the code for a byte
    pattern that references the symbol. A pattern is only used if it gives
    the same result as the PDB on every build that has one. A scan value
    itself cannot be cross-checked, so it is less certain than a pdb value.


MISSING DATA
------------
Build not listed: released after this export was generated, or one of the
few updates without a downloadable x64 package.

Module or name missing for a build: the binary or its PDB could not be
downloaded from Microsoft, or the name does not exist in that version
(_EPROCESS.MitigationFlags starts with Windows 10 1709, for instance).
A binary whose PDB is not published has its scan rows only. It has a row
in edrsandblast/ when they give every column of the file, and none
otherwise: there a 0 says that the name does not exist, not that it is
unknown.

x64 only. Nothing before Windows 10.


CHECKSUMS
---------
SHA-256:
  offsets.csv       {csv_hash}
  offsets.json      {json_hash}
  edrsandblast.zip  {zip_hash}
"""


def _zipped(folder: Path, names: list[str], newest: str) -> bytes:
    """The files *names* of a folder as one archive: one file to attach to a release.

    They keep their names, the ones EDRSandblast looks for. The same files give
    the same archive: nothing is compressed (they are small), and nothing comes
    from the machine or the clock, they are dated by the newest update they
    cover.
    """
    try:
        year, month, day = (int(part) for part in newest.split("-"))
        date = (max(year, 1980), month, day, 0, 0, 0)  # the format has no year before 1980
    except ValueError:
        date = (1980, 1, 1, 0, 0, 0)
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_STORED) as archive:
        for name in sorted(names):
            entry = zipfile.ZipInfo(f"{folder.name}/{name}", date)
            entry.create_system = 3  # written as on Unix, wherever this runs
            entry.external_attr = 0o644 << 16
            archive.writestr(entry, (folder / name).read_bytes())
    return data.getvalue()


def publish(cfg: Config, db: DB, out_dir: Path, commit: str = "unknown") -> Path:
    """Write offsets.csv, offsets.json, edrsandblast/, its .zip and MANIFEST.txt into *out_dir*."""
    out_dir.mkdir(parents=True, exist_ok=True)
    updates = browse.list_updates(cfg, db)
    csv_text = browse.export(cfg, db, updates, "csv")
    json_text = browse.export(cfg, db, updates, "json")
    # Written as they are, on any system: the checksums below are those of these bytes.
    (out_dir / "offsets.csv").write_text(csv_text, encoding="utf-8", newline="")
    (out_dir / "offsets.json").write_text(json_text, encoding="utf-8", newline="")
    written, _ = edr.write(cfg, db, updates, out_dir / "edrsandblast")
    zipped = _zipped(out_dir / "edrsandblast", list(written),
                     max((u.released for u in updates if u.released), default=""))
    (out_dir / "edrsandblast.zip").write_bytes(zipped)

    rows = list(csv.DictReader(io.StringIO(csv_text)))
    source = Counter(r["source"] for r in rows)
    verified = Counter(r["verified"] for r in rows)
    carried = sum(r["shipped_by_this_update"] == "0" for r in rows)
    numbers = "\n".join([
        f"  updates                        {len(updates):>9,}",
        f"  rows in offsets.csv            {len(rows):>9,}",
        f"  source pdb / scan              {source['pdb']:>9,} / {source['scan']:,}",
        f"  verified 1 / 0                 {verified['1']:>9,} / {verified['0']:,}",
        f"  shipped_by_this_update 0       {carried:>9,}",
    ])
    manifest = GUIDE.format(
        date=datetime.date.today().isoformat(),
        commit=commit,
        numbers=numbers,
        pairs=18,
        csv_hash=hashlib.sha256(csv_text.encode("utf-8")).hexdigest(),
        json_hash=hashlib.sha256(json_text.encode("utf-8")).hexdigest(),
        zip_hash=hashlib.sha256(zipped).hexdigest(),
    )
    (out_dir / "MANIFEST.txt").write_text(manifest, encoding="utf-8")
    return out_dir
