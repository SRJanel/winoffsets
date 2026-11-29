# winoffsets

Symbol addresses (RVAs) and structure member offsets of Windows x64 binaries,
for each cumulative update of Windows 10, Windows 11 and Windows Server 2016
to 2025. The values come from Microsoft's public PDBs.

It does not know every symbol of every binary. It tracks the list written in
`offsets.toml`: as shipped, 210 names in 18 binaries (ntoskrnl, ci, fltmgr,
ntdll, lsasrv, wdigest and others, see below). Those are already resolved for
1,379 builds, July 2016 to November 2026, and stored in `winoffsets.db`, so
looking one up is immediate and needs no network. For a symbol or a binary
that is not on the list, you add a line to `offsets.toml` and the tool
downloads the PDBs it needs.

```
$ pip install -r requirements.txt
$ python -m winoffsets 19045.5965 -n _EPROCESS.Token -n l_LogSessList
19045.5965  KB5060533  2025-06-10  Windows 10 2004 - 22H2
Same update and files: 19041.5965, 19042.5965, 19043.5965, 19044.5965 (file versions say 19041)

ntoskrnl.exe  10.0.19041.5965
  _EPROCESS.Token                              0x4B8        pdb

wdigest.dll  10.0.19041.5915  [read from a twin file with another version number]
  l_LogSessList                                0x45488      pdb
```

If you only need the data, the releases page has the whole database as CSV,
JSON, and as offset files in the format EDRSandblast reads.

## What is tracked

| Binary | Tracked | For instance |
|---|---|---|
| `ntoskrnl.exe` | 47 symbols, 52 structure members | `PspCreateProcessNotifyRoutine`, `SeCiCallbacks`, `PsLoadedModuleList`, `_EPROCESS.Token`, `_KTHREAD.PreviousMode` |
| `ci.dll` | 6 symbols | `g_CiOptions`, `CiValidateImageHeader` |
| `fltmgr.sys` | 1 symbol, 26 members | `FltGlobals`, `_FLT_FILTER.InstanceList`, `_CALLBACK_NODE.PreOperation` |
| `ntdll.dll` | 14 symbols, 5 members | `LdrpVectorHandlerList`, `LdrpDllNotificationList` |
| `lsasrv.dll` | 7 symbols | `LogonSessionList`, `hAesKey`, `h3DesKey`, `InitializationVector` |
| `wdigest.dll` | 5 symbols | `l_LogSessList`, `g_fParameter_UseLogonCredential` |
| `msv1_0.dll`, `tspkg.dll`, `kerberos.dll`, `cloudap.dll`, `dpapisrv.dll` | 1 symbol each | `NlpActiveLogonListAnchor`, `TSGlobalCredTable`, `KerbGlobalLogonSessionTable`, `g_LogonSessionList`, `g_MasterKeyCacheList` |
| `combase.dll` | 13 symbols, 7 members | `gSecDesc`, `g_pMTAEmptyCtx` |
| `termsrv.dll` | 13 symbols | `CDefPolicy::Query`, `CSLQuery::Initialize` |
| `win32k.sys` | 3 symbols | `W32pServiceTable` |
| `cryptdll.dll` | 3 symbols | `CDLocateCSystem` |
| `netio.sys`, `rpcrt4.dll`, `wevtsvc.dll` | 1 symbol each | `gWfpGlobal`, `GlobalRpcServer`, `Channel::ActualProcessEvent` |

The exact list is `offsets.toml`. Running a build without `-n` prints all of it.

## Install

```
git clone https://github.com/SRJanel/winoffsets.git
cd winoffsets
pip install -r requirements.txt
python -m winoffsets 19045.5965
```

Python 3.11 or later. `pip install .` adds a `winoffsets` command, which is
what the examples below use; `python -m winoffsets` is the same thing.

Two external programs are needed only when new data is fetched for Windows
Server: `7z`, and `ms-delta` (`cargo install ms-delta`) for Server 23H2 and
Server 2025. Lookups in the shipped database need neither.

## Usage

```
winoffsets                      terminal browser, type to search
winoffsets 19045.5965           everything tracked for that build
winoffsets KB5060533            same, by KB number
winoffsets 20348 latest         newest update of a Windows version
winoffsets update               fetch the updates released since, resolve them
```

Filters: `-m` on the binary, `-n` on the name. Part of the word is enough and
case does not matter. Both can be given several times. `--json` prints JSON.

```
winoffsets 26100.4351 -m lsasrv -m wdigest
winoffsets 26100.4351 -n callback --json
```

Less common:

```
winoffsets search server 2022 2025-06              list the updates matching
winoffsets export -f csv -o out.csv [search terms]
winoffsets export -f edrsandblast -o Offsets/      NtoskrnlOffsets.csv, CiOffsets.csv, ...
winoffsets pull KB5060533 -m ntoskrnl --pdb        download the binaries and their PDBs
winoffsets status -v                               coverage, and the names that did not resolve
```

In the browser: `/` search, `r` resolve the selected update, `e` export it as
JSON, `p` / `P` download its binaries (with PDBs), `U` update everything.

When the name you ask for is not tracked, the command says so and exits with
status 1.

## Adding your own offsets

Everything is driven by `offsets.toml`. Edit it, then ask for a build: the
tool sees that the build has nothing stored for what you added, downloads the
binary and its PDB, and prints the result. On a client build that takes a few
seconds. A Server build can take a minute or more the first time, when the
update package has to be downloaded to find out which file it ships.

Only the build you ask for is resolved. `winoffsets update` does every build
(one binary and one PDB each, so count an hour for a new binary), and
`winoffsets update 26100` or `winoffsets update --latest` do a part.

### A symbol in a binary that is already tracked

Add the name to the `symbols` list of that binary.

```toml
[modules."lsasrv.dll"]
symbols = [
    "LogonSessionList",
    "LsapCreateLsaLogonSession",     # added
]
```

```
$ winoffsets 26100.4351 -n LsapCreateLsaLogonSession
Resolving what is missing for this update...
26100.4351  KB5063060  2025-06-11  Windows 11 24H2 - 26H2 / Server 2025

lsasrv.dll  10.0.26100.4343
  LsapCreateLsaLogonSession                    0x10D24      pdb
```

### A binary that is not tracked yet

```toml
[modules."samsrv.dll"]
symbols = ["SampDefinedDomains", "SampDefinedDomainsCount"]
```

```
$ winoffsets 26100.4351 -m samsrv
...
samsrv.dll  10.0.26100.4202
  SampDefinedDomains                           0xDA5F0      pdb
  SampDefinedDomainsCount                      0xDA5E8      pdb
```

The file name is the one on disk in `System32` or `System32\drivers`. It has
to be a binary Microsoft publishes symbols for.

### Structure members

```toml
[modules."ntoskrnl.exe"]
fields = [
    "_EPROCESS.Token",
    "_KTHREAD.PreviousMode",
    "_HANDLE_TABLE_ENTRY.ObjectPointerBits",
]
```

Written `Struct.Member`. A member of an anonymous union is found by its own
name. For a bitfield the output gives the byte offset and the bits as
`position:length`:

```
_HANDLE_TABLE_ENTRY.ObjectPointerBits        0x0          pdb  bits 20:44
```

This only works where the public PDB contains types. That is the case for
`ntoskrnl.exe`, `ntdll.dll`, `combase.dll` and `fltmgr.sys`. The PDBs of most
other user-mode DLLs have symbols only, and a `fields` entry there finds
nothing.

### C++ names, overloads, renamed symbols

C++ names are written the way a debugger shows them, `Class::Method`. If the
plain name matches several decorated symbols (overloads), `status -v` reports
it, and you give the decorated one, with the name to store it under on the
left:

```toml
symbols = ["CDefPolicy::Query = ?Query@CDefPolicy@@UEAAJPEAH@Z"]
```

A symbol that was renamed between Windows versions can list its names. The
first one present in the PDB is used, and the value is stored under the name
on the left:

```toml
symbols = ["StoredName = NameInRecentBuilds | NameInOlderBuilds"]
```

### Builds whose PDB is not published yet

Microsoft sometimes releases an update before its PDBs. A symbol can have one
or more byte patterns as a fallback. A pattern is the bytes around an
instruction that references the symbol, with `??` over the 4-byte
displacement:

```toml
# mov [rax+8], rbx ; mov eax, 1 ; mov [l_LogSessList], rbx
[[modules."wdigest.dll".scan]]
name        = "l_LogSessList"
pattern     = "48 89 58 08 B8 01 00 00 00 48 89 1D ?? ?? ?? ??"
disp_offset = 12          # where the displacement starts in the pattern
min_build   = 17134       # optional: only for files of these builds
max_build   = 26100
```

A pattern is tried only when the PDB did not give the symbol. It is accepted
only when all the places it matches in the binary point to the same address,
otherwise nothing is stored. The value is then shown as `pattern` instead of
`pdb`.

`winoffsets scans` runs every pattern against the builds that do have a PDB
and compares. Run it after writing one. For the patterns shipped (12 symbols
in 9 binaries) no build gets a wrong address, and one `kerberos.dll` out of
576 is matched by none.

### A new Windows version

Windows versions are the `[[editions]]` blocks.

```toml
[[editions]]
label    = "11-25H2"            # the name Winbindex uses for this version
name     = "Windows 11 25H2"
build    = 26200                # what winver shows
line     = 26100                # build number inside the files, if it differs
released = "2025-09-30"         # with line: no update before that date is listed for 26200
```

`line` is for versions that are the same binaries as an earlier one (25H2 is
24H2 with another build number). Leave it out otherwise.

Server versions that Winbindex does not cover have three more keys:

```toml
[[editions]]
label         = "server-2022"
name          = "Windows Server 2022"
build         = 20348
catalog_title = "server operating system"   # text that picks the right package in the Update Catalog
history_url   = "https://..."               # update history page, when it is not Microsoft's main Server page
media         = "https://.../SERVER_EVAL_x64FRE_en-us.iso"   # or a local path
```

`media` is the installation ISO. Updates only contain the files that changed,
so a file Microsoft never serviced exists nowhere but on the ISO. It is read
once per binary. The Server 2022 one is 5.6 GB; a copy placed in `iso/` under
the same file name is used instead of downloading.

### Settings

```toml
[settings]
database       = "winoffsets.db"
cache_dir      = "cache"     # downloaded binaries and PDBs
cache_limit_gb = 10          # oldest files are deleted above this
```

Removing a binary from `offsets.toml` hides it. Its values stay in the
database and come back if you add it again.

## Where the data comes from

For Windows 10 and 11, the list of files in each update is the
[Winbindex](https://winbindex.m417z.com) index. Server 2022 and Server 23H2
are not in Winbindex, nor are the server-only updates of Server 2016, 2019
and 2025. For those the updates are listed from Microsoft's release history
pages and every update package is downloaded once from the Update Catalog
(0.1 to 2 GB each, deleted once read).

Binaries and PDBs are downloaded from the Microsoft symbol server into
`cache/`. An offset is read from the PDB that the binary itself references.
If a name is not in that PDB it is left out; nothing is copied over from a
neighbouring build.

## Twin files

About a third of the files (2,349 of 7,322) carry the note "read from a twin
file", or `verified = 0` in the exports.

Microsoft rebuilds many binaries for an update without any change in their
code. The rebuilt file has the same timestamp and the same size as the
previous one, and another version number in its resources. The symbol server
stores a single file per timestamp and size. So for the file an update ships,
the download can be one of its twins, and the offsets were read from the twin.

On Server 2022 the real files can be rebuilt from the update packages, and I
compared them with the downloads: 726 files of 8 binaries, over 97 updates.
151 were the same file. 575 differed in the resource section only and
reference the same PDB. None differed in code. `ci.dll` and `ntoskrnl.exe`
(194 files) could not be rebuilt and were left out. The raw results are in
`evidence/`. Outside Server 2022 I compared 18 files, with the same outcome.
The EDRSandblast extraction script has a comment describing the same thing.

So it holds wherever I looked, and I did not look everywhere.

## How the values were checked

For the 18 binaries that are shipped:

| Compared with | What | Result |
|---|---|---|
| [ntoffsets](https://github.com/kernullist/ntoffsets) | 1,120 kernels, 95 names | 104,811 values equal, 0 different |
| [EDRSandblast](https://github.com/wavestone-cdt/EDRSandblast) offset files | `ntoskrnl` 672 file versions, `ci` 266, `fltmgr` 60, `wdigest` 57 | all rows identical |
| [KernelArchive](https://kernelarchive.com) | kernel and `ci.dll` functions on 15 builds | 90 equal, 0 different |
| `llvm-pdbutil` on the same PDBs | every file of the 17 other binaries, 100 kernels | 33,848 symbols equal, 0 different |
| `pdbparse` on the same PDBs | every `lsasrv.dll` and `termsrv.dll` (some crash `llvm-pdbutil`) | 8,237 symbols equal, 0 different |

Only the first three are somebody else's data, and they cover the kernel,
`ci.dll`, `fltmgr.sys` and two `wdigest.dll` names. I found nothing published
for the other user-mode DLLs. Those were checked with a second and a third
PDB parser, which would catch a parsing bug but not a wrong PDB. Structure
members outside the kernel were compared for `fltmgr.sys` only.

EDRSandblast has 148 file versions that are not in our files. 137 of them are
the version number of the twin on the symbol server: EDRSandblast names a row
after the file it downloaded, we name it after the file Winbindex says the
update ships. The values are identical. I could not place the other 11; each
has the same values as a file we have on the same build line.

I also downloaded the update packages of four client builds (17763.1012,
19041.5965, 26100.1150, 28000.1643). They contain the files the database
says they ship.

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
- 56 of 7,384 files are not on the symbol server, 14 of them kernels
  (20348.405 and 20348.2652 for instance), and 4 have no PDB. They are listed
  with the reason.
- Server 23H2 has no installation ISO configured, so on its first updates the
  files that had never been serviced are missing. Windows 11 26H1 has the
  same hole for `fltmgr.sys` on its first three updates.
- KB3176929 (14393.10) and KB5005104 (20348.202) have no x64 package in the
  Update Catalog.
- Six Server kernels (five on 23H2, one on 2022) have the version the update
  package announces and another hash. They are flagged `verified = 0`. I do
  not know why.
- Server 2016 14393.8524: `ntdll.dll` and `win32k.sys` are in the package in
  a form the tool fails to read.
- `MmUnloadedDrivers`, `MmLastUnloadedDriver`, `_EPROCESS.ImageFilePointer`
  and `_EPROCESS.WoW64Process` do not exist under those names in Windows 10
  1507. `status -v` lists the gaps of that kind.
- A build that exists under several numbers is listed from the release date
  of each Windows version, not until its end of support. 19042.5965 is in the
  list although 20H2 was no longer updated in 2025.

## Tests

```
python -m unittest discover tests
```

## Credits

[Winbindex](https://winbindex.m417z.com) by m417z for the file index. MIT
licence.
