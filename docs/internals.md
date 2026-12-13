# How it works, how it was checked, its limits

[Back to the README](../README.md)

[How it works](#how-it-works) |
[Twin files](#twin-files) |
[How the values were checked](#how-the-values-were-checked) |
[Limits](#limits) |
[Tests](#tests)

## How it works

1. Which file is in which update. For Windows 10 and 11 this comes from the
   [Winbindex](https://winbindex.m417z.com) index. Server 2022 and Server
   23H2 are not in it, nor are the server-only updates of Server 2016, 2019
   and 2025: for those the updates are listed from Microsoft's release
   history pages, and the content is read from the packages of the Update
   Catalog and from the installation ISO. Windows 10 1709 has two
   `win32k.sys`, installed by two components, and 72 of its updates list
   both: the one kept is the one of the component the first release of the
   version installs it with. An update has the build number its list gives
   it, unless a file it ships is stamped with a higher one: then it has that
   one.
2. The file and its PDB are downloaded from the Microsoft symbol server into
   `cache/`.
3. The offsets are read from the PDB that the file itself references. A name
   that is not in that PDB is left out. Nothing is copied over from a
   neighbouring build.
4. The result goes into `winoffsets.db` (SQLite), stored once per file and
   linked to every update that ships the file.

### Twin files

About a third of the files (2,370 of 7,420) carry the note "read from a twin",
which is `verified = 0` in the exports.

Microsoft rebuilds many binaries for an update without any change in their
code. The rebuilt file has the same timestamp and the same size as the
previous one, and another version number in its resources. The symbol server
stores a single file per timestamp and size. So for the file an update
ships, what can be downloaded may be one of its twins, and the offsets were
read from the twin.

That a twin has the same code was checked on Server 2022, where the file an
update really ships can be rebuilt from the update package. 726 files (8
modules, 97 updates) were rebuilt and compared with the downloads: 151 are
the same file, 575 differ in the resource section only and reference the
same PDB, none differs in code. `ci.dll` and `ntoskrnl.exe` (194 files) could
not be rebuilt and are not part of the check. The raw results are in
`evidence/`.

Outside Server 2022 only 18 files were compared, with the same result, so
for the other Windows versions it remains an assumption. The extraction
script of EDRSandblast has a comment describing the same thing, and it
treats the offsets of such files as identical.

## How the values were checked

For the 18 modules that are shipped:

| Compared with | What | Result |
|---|---|---|
| [ntoffsets](https://github.com/kernullist/ntoffsets) | 1,120 kernels, 95 names | 104,811 values equal, 0 different |
| [EDRSandblast](https://github.com/wavestone-cdt/EDRSandblast) offset files | `ntoskrnl` 672 file versions, `ci` 266, `fltmgr` 60, `wdigest` 57 | all rows identical (8,540 values) |
| [KernelArchive](https://kernelarchive.com) | kernel and `ci.dll` functions on 15 builds | 90 equal, 0 different |
| `llvm-pdbutil` on the same PDBs | every file of the 17 other modules, 100 kernels | 33,848 symbols equal, 0 different |
| `pdbparse` on the same PDBs | every `lsasrv.dll` and `termsrv.dll` (some crash `llvm-pdbutil`) | 8,237 symbols equal, 0 different |
| The update packages themselves | which tracked files 4 builds of Windows 10 and 11 ship, and their versions (17763.1012, 19041.5965, 26100.1150, 28000.1643) | as the database lists |

The first three rows are somebody else's data. They cover the kernel,
`ci.dll`, `fltmgr.sys` and two `wdigest.dll` names. The other user-mode
modules were not compared with outside data, only read again with two other
PDB parsers, which would catch a parsing bug but not a wrong PDB. Structure
members outside the kernel were compared for `fltmgr.sys` only.

The comparisons with EDRSandblast and with `llvm-pdbutil` can be run again on
a sample of files: see [Tests](#tests).

EDRSandblast has 148 file versions that are not in our files. 137 of them
are the version number of the twin on the symbol server: EDRSandblast names
a row after the file it downloaded, we name it after the file Winbindex says
the update ships. The values are identical. The other 11 are unexplained;
each has the same values as a file we have on the same build line.

What you add yourself goes through the same code, but nobody has compared
those values with anything. Check a few the first time. In WinDbg on a
machine of that build, `? samsrv!SampDefinedDomains - samsrv` gives the RVA
and `dt nt!_EPROCESS Token` a member offset. Without a machine:

```
winoffsets pull 26100.4351 -m samsrv --pdb
llvm-pdbutil dump -publics pulled/samsrv_*.pdb | grep -A1 SampDefinedDomains
```

`llvm-pdbutil` prints `section:offset`. Add the virtual address of that
section (`llvm-pdbutil dump -section-headers`) to get the RVA.

## Limits

- x64 only. Nothing before Windows 10. No hotpatch or Insider builds.
- Updates before July 2016 are not listed, apart from the RTM of each version.
- Not every name exists in every Windows version. `HalpLMStub` is found in
  541 of the 1,307 kernels, `_EPROCESS.MitigationFlags` in 912. A name that
  is not in the PDB of a build is absent for that build. `winoffsets status
  -v` gives the count for each name.
- 69 of 7,489 files have no values read from a PDB, and are listed with the
  reason. 19 are not on the symbol server, 13 of them kernels (those of
  20348.405 and 20348.2655 for instance). 35 are listed by Winbindex without the timestamp
  and the size a file is asked for with: 34 files of updates of 2026, and
  the kernel of 10240.18874. 13 are on the symbol server without their PDB,
  all of 28000.1896: only what a byte pattern locates is known of them. 2
  are in their package in a form the tool fails to read (below).
  `winoffsets status` gives these counts.
- Server 23H2 has no installation ISO configured, so a file is missing until
  an update replaces it: `fltmgr.sys` on its first 7 updates, `wevtsvc.dll`
  on 6, `termsrv.dll` on 3, `dpapisrv.dll` on 1, and `cryptdll.dll` on all 36.
  Windows 11 26H1 has the same hole for `fltmgr.sys` on its first three
  updates.
- KB5005104 (20348.202) has no x64 package in the Update Catalog. The build
  is listed without values: what it ships is not known.
- KB5071959 (19045.6466, November 2025) and KB5134134 (28000.3237, October
  2026), two out-of-band updates on Microsoft's release information pages,
  are not in Winbindex. Those builds are not listed.
- A build number is as good as its list. KB4457141 is 15063.1358 and
  KB4601331 is 10240.18842 here, as Winbindex and the titles of Microsoft's
  articles have them; Microsoft's release information page says 15063.1356
  and 10240.18841, and the files do not tell which is right.
- Six Server kernels (five on 23H2, one on 2022) have the version the update
  package announces and another hash, for a reason that is not known. They
  are flagged `verified = 0`.
- Server 2016 14393.8524: `ntdll.dll` and `win32k.sys` are in the package in
  a form the tool fails to read.
- A build that exists under several numbers is listed from the release date
  of each Windows version, not until its end of support. 19042.5965 is in the
  list although 20H2 was no longer updated in 2025.

## Tests

```
python -m unittest discover tests -v
```

`-v` prints the name of each test, which says what it checks. These tests
need no network (one that tried to use it would fail) and take about 20
seconds. The PDBs and binaries they read are built by `tests/builders.py`.
The update packages and installation images are small archives made with
`7z`, and the tests that need one are skipped when `7z` is not installed.

```
python -m unittest discover tests/live -v
```

These read real files from Microsoft's symbol server, about 120 MB on the
first run, kept in `cache/`. The newest file of each module is resolved again
and compared with the database. The files of build 19045.3570 are compared
with the rows EDRSandblast publishes for them, and symbol addresses with what
`llvm-pdbutil` reads in the same PDBs when it is installed. Run them after a
change to `pdb.py` or `resolve.py`, and after `winoffsets update`.

Use the Python that has the packages: `.venv/bin/python` after `install.sh`.

The first set also runs on GitHub at every push to `main` and on every pull
request, on Python 3.11 and on the newest Python
(`.github/workflows/tests.yml`).
