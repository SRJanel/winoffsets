# winoffsets

Symbol addresses and structure member offsets of Windows x64 binaries, for
each cumulative update of Windows 10, Windows 11 and Windows Server 2016 to
2025. Give it a build number and it prints the offsets for that build:

```
$ winoffsets 19045.5965 -n _EPROCESS.Token -n l_LogSessList
19041.5965 / 19042.5965 / 19043.5965 / 19044.5965 / 19045.5965  KB5060533  2025-06-10  Windows 10 2004 - 22H2

ntoskrnl.exe  10.0.19041.5965
  _EPROCESS.Token                              0x4B8        pdb

wdigest.dll  10.0.19041.5915  [resolved from a look-alike copy]
  l_LogSessList                                0x45488      pdb
```

The repo contains a database with 210 offsets from 18 binaries on 1,379
builds (July 2016 until now), read from Microsoft's public PDBs, and the tool
that built it. Any other binary or symbol can be added in `offsets.toml`. The
same data is in the [releases](../../releases) as CSV, JSON and EDRSandblast
offset files.

## Install

```
git clone https://github.com/SRJanel/winoffsets.git && cd winoffsets
pip install -r requirements.txt
python -m winoffsets 19045.5965
```

`pip install .` also gives you the `winoffsets` command used in the examples
below. Python 3.11 or later. The database is in the repo, so lookups work
offline.

Binaries tracked out of the box: `ntoskrnl.exe`, `ci.dll`, `fltmgr.sys`,
`netio.sys`, `win32k.sys`, `ntdll.dll`, `lsasrv.dll`, `msv1_0.dll`,
`wdigest.dll`, `tspkg.dll`, `kerberos.dll`, `cloudap.dll`, `dpapisrv.dll`,
`cryptdll.dll`, `rpcrt4.dll`, `combase.dll`, `termsrv.dll`, `wevtsvc.dll`.

## Commands

```
winoffsets                      terminal browser, type to search
winoffsets 19045.5965           offsets of a build
winoffsets KB5060533            same thing by KB
winoffsets 20348 latest         newest update of a Windows version
winoffsets update               fetch builds released since, resolve them
```

`-m` filters on the module and `-n` on the name. Both can be repeated, and
`--json` gives JSON:

```
winoffsets 26100.4351 -m lsasrv -m wdigest
winoffsets 26100.4351 -n callback --json
```

The rest:

```
winoffsets search server 2022 2025-06              list updates
winoffsets export -f csv -o out.csv [search terms]
winoffsets export -f edrsandblast -o Offsets/      NtoskrnlOffsets.csv and the three others
winoffsets pull KB5060533 -m ntoskrnl.exe --pdb    download the binaries, and their PDBs
winoffsets status -v                               coverage, names that did not resolve
```

Keys in the browser: `/` search, `r` resolve the selected update, `e` export
it as JSON, `p` / `P` download its binaries (with PDBs), `U` update everything.

Looking things up needs nothing but Python. Fetching new data calls two
external programs:

- `7z`, for Server update packages and a few compressed PDBs
- `ms-delta` (`cargo install ms-delta`), for Server 23H2 and Server 2025
  packages, where some files are compressed twice. Without it those files
  show up as unavailable.

## Tracking another binary or symbol

Everything tracked is listed in `offsets.toml`. To add something:

```toml
[modules."samsrv.dll"]
symbols = ["SampDefinedDomains"]
fields  = ["_SOME_STRUCT.Member"]
```

and ask for a build:

```
winoffsets 20348 latest -m samsrv
```

It notices nothing is stored for samsrv on that build, downloads what it
needs and prints the result. That takes a few seconds for a client build and
up to a minute for a Server build, where the whole update package has to be
downloaded. Other builds are not touched until you ask for them.
`winoffsets update` does all of them, one binary and one PDB per build, which
can take an hour. `winoffsets update 26100` or `winoffsets update --latest`
do a subset.

A few things to know:

- Symbol names are written undecorated. When a name matches several C++
  symbols, `status -v` says so and you give the decorated one:
  `"Stored::Name = ?Decorated@Name@@..."`.
- `"Stored = NameA | NameB"` handles a symbol that was renamed at some point:
  the first name found is used.
- Public PDBs of most user-mode DLLs have symbols and no structures.
  `ntoskrnl.exe`, `ntdll.dll`, `combase.dll` and `fltmgr.sys` have both.
- Removing a module only hides it. The data stays in the database.

## When the PDB is not out yet

Microsoft sometimes publishes a build before its PDB. For that case a symbol
can have byte patterns, taken around an instruction that references it:

```toml
[[modules."wdigest.dll".scan]]
name        = "l_LogSessList"
pattern     = "48 89 58 08 B8 01 00 00 00 48 89 1D ?? ?? ?? ??"
disp_offset = 12
```

A pattern is only tried when the PDB gives nothing, and only accepted when
all its matches in the binary point to the same address. The value is then
marked `pattern` instead of `pdb`. `winoffsets scans` runs every pattern on
the builds that do have a PDB and compares the two. The patterns in the repo
cover 12 symbols in 9 modules; none of them gives a wrong address there, and
one `kerberos.dll` out of 576 is matched by no pattern.

## Where the data comes from

Which file is in which update: for Windows 10 and 11, the
[Winbindex](https://winbindex.m417z.com) index. Server 2022 and Server 23H2
are not in Winbindex, and neither are the server-only updates of Server 2016,
2019 and 2025. For those the list of updates is read from Microsoft's release
history pages, and each update package is downloaded once from the Update
Catalog (0.1 to 2 GB, deleted after reading).

An update only contains the files that changed. Files Server 2022 never
serviced are read from the evaluation ISO named in `offsets.toml`. It is 5.6
GB and is downloaded only when a new module needs it; put a copy in `iso/`
to avoid the download.

Binaries and PDBs come from the Microsoft symbol server and are kept in
`cache/`, which is capped (`cache_limit_gb`).

Each offset is read from the PDB that the binary itself references. A name
is found there or it is left out. Nothing is guessed from neighbouring builds.

## Reading the output

**Several build numbers on one line.** Some Windows versions are the same
binaries under another build number: 19041 to 19045, 18362/18363,
22621/22631, 26100/26200/26300. Any of them finds the update. The files
inside say 19041 (or 18362, 22621, 26100) whichever one you run.

**File version lower than the build.** 19045.5965 runs `wdigest.dll`
10.0.19041.5915 because the update did not rebuild it. When an update does
not contain a file at all, the one delivered earlier is shown and flagged
(`shipped_by_this_update = 0` in the exports).

**`<build> (RTM)`** is a Windows version as first released, before any update.

**Look-alike copy** (`verified = 0`). Microsoft often rebuilds a DLL without
changing its code. The copies have the same timestamp and size and differ in
the version number stored in the resources. The symbol server keeps one file
per timestamp and size, so what we download can be a sibling of the file in
the update, and the offsets were read from that sibling.

I checked this on Server 2022, where the real files can be rebuilt from the
update packages: 726 files of 8 modules over 97 updates. 151 were the same
file as the download. 575 differed in the resource section only and point to
the same PDB. None differed in code. `ci.dll` and `ntoskrnl.exe` (194 files)
could not be rebuilt and are not part of that check. Raw results are in
`evidence/`. Elsewhere only 18 files were compared, same result. I have no
reason to think other Windows versions behave differently, but it is an
assumption.

## Limits

- x64 only, nothing before Windows 10, no hotpatch or Insider builds.
- Updates before July 2016 are not listed, apart from the RTM of each version.
- 56 of 7,384 binaries are not on the symbol server, 14 of them kernels
  (20348.405 and 20348.2652 among them). 4 have no PDB. They are listed with
  the reason.
- Server 23H2 has no installation media configured, so on its first updates
  the files that were never serviced are missing. Windows 11 26H1 has the
  same hole for `fltmgr.sys` on its first three updates.
- KB3176929 (14393.10) and KB5005104 (20348.202) have no x64 package in the
  Update Catalog.
- Six Server kernels (five on 23H2, one on 2022) have the version the update
  package announces but a different hash. They are flagged `verified = 0`. I
  do not know why.
- Server 2016 14393.8524: `ntdll.dll` and `win32k.sys` are in the package in
  a form the tool fails to read, with or without `ms-delta`.
- `MmUnloadedDrivers`, `MmLastUnloadedDriver`, `_EPROCESS.ImageFilePointer`
  and `_EPROCESS.WoW64Process` do not exist under those names in Windows 10
  1507. `status -v` lists every gap of that kind.

## Can the values be trusted

They were compared with what other projects publish, and the PDBs were read
again with two other parsers:

| Compared with | What | Result |
|---|---|---|
| [ntoffsets](https://github.com/kernullist/ntoffsets) | 1,120 kernels, 95 names | 104,811 values equal, 0 different |
| [EDRSandblast](https://github.com/wavestone-cdt/EDRSandblast) offset files | `ntoskrnl` 672 file versions, `ci` 266, `fltmgr` 60, `wdigest` 57 | every row identical |
| [KernelArchive](https://kernelarchive.com) | kernel and `ci.dll` functions on 15 builds | 90 equal, 0 different |
| `llvm-pdbutil` on our PDBs | all binaries of the 17 non-kernel modules, 100 kernels | 33,848 symbols equal, 0 different |
| `pdbparse` on our PDBs | all `lsasrv.dll` and `termsrv.dll` (some crash `llvm-pdbutil`) | 8,237 symbols equal, 0 different |

The first three are independent data, but they only exist for the kernel,
`ci.dll`, `fltmgr.sys` and two `wdigest.dll` names. I found no published
addresses for the other user-mode DLLs. For those the check is a second and
a third parser on the same PDB, which catches a parsing bug and would not
catch a wrong PDB.

Structure members outside the kernel were compared for `fltmgr.sys` only.

EDRSandblast lists 148 file versions that no monthly update in our index
ships, `wdigest.dll` 10.0.22621.1244 for one. Preview builds would explain
them, and those are not tracked, but I could not confirm it.

Update packages downloaded for four client builds (17763.1012, 19041.5965,
26100.1150, 28000.1643) contain the files the database says they ship.

## Tests

```
python -m unittest discover tests
```

## Credits

[Winbindex](https://winbindex.m417z.com) by m417z for the file index, and
Microsoft's symbol server for everything else. MIT licence.
