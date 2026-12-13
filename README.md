# winoffsets

A database of Windows offsets per build, and the tool that builds it. An offset is the address (RVA) of a
symbol such as `lsasrv!LogonSessionList`, or the position of a structure member such as `_EPROCESS.Token`.
The database currently holds 210 offsets from 18 modules, for 1,393 x64 builds: each cumulative update of Windows 10,
Windows 11 and Windows Server 2016 to 2025. They are read from Microsoft's PDBs; where a PDB is not published yet, byte patterns locate some of the symbols, and such a value is marked `pattern`. **The list is not fixed: name another module or symbol in `offsets.toml` and the tool resolves it.**

The kernel is already well served: [ntoffsets](https://github.com/kernullist/ntoffsets) has every symbol and
structure of `ntoskrnl.exe` per build, [KernelArchive](https://kernelarchive.com) the kernel and drivers of
25 builds, [EDRSandblast](https://github.com/wavestone-cdt/EDRSandblast) ships offsets for four files up to
late 2023. Where winoffsets overlaps with them the values are identical (113,141 compared). Winoffsets exists for
what other projects leave out:

- user-mode modules: lsasrv, kerberos, msv1_0, ntdll, combase, termsrv...
- Windows Server 2022 and Server 23H2, missing from Winbindex and from the projects built on it
- lookup by OS build or KB: it knows which file each update ships, and that file is often older than the build
- builds whose PDB is not out yet, through byte patterns verified against all the builds that have one

```
$ winoffsets 19045.5965 -n _EPROCESS.Token -n l_LogSessList
19045.5965  KB5060533  2025-06-10  Windows 10 2004 - 22H2
Same update and files as 19041.5965, 19042.5965, 19043.5965, 19044.5965. The files are stamped 10.0.19041, not 19045.

ntoskrnl.exe  10.0.19041.5965
  _EPROCESS.Token                              0x4B8        pdb

wdigest.dll  10.0.19041.5915  [read from a twin: same timestamp and size as this file]
  l_LogSessList                                0x45488      pdb
$ winoffsets KB5136487 -m lsasrv --json    # by KB, one module, as JSON
$ winoffsets history _EPROCESS.Token       # the builds where its value changes
$ winoffsets                               # the TUI: search and browse (below)
$ winoffsets update                        # fetch the updates released since
```

![The winoffsets TUI: the updates of Server 2022 on the left; on the right, the offsets of the selected one whose name contains "logon"](docs/tui.svg)

[Install](#install) |
[What is tracked right now](#what-is-tracked-right-now) |
[Usage](#usage) |
[Only the data](#only-the-data) |
[Tracking more](#tracking-more-modules-and-offsets) |
[Staying current](#staying-current) |
[How it works](#how-it-works) |
[How the values were checked](#how-the-values-were-checked) |
[Limits](#limits)

## Install

```
git clone https://github.com/SRJanel/winoffsets.git
cd winoffsets
./install.sh
winoffsets 19045.5965
```

`install.sh` needs Python 3.11 or later. It creates a virtual environment in
the folder (`.venv`) with the Python packages, and links the `winoffsets`
command into `~/.local/bin`. When that folder is not in your `PATH` yet, the
script says so and prints the full path of the command. That is enough to
look things up: the database comes with the repo and no network is used.

The script also installs a clipboard program when none is usable,
`wl-clipboard` on Wayland or `xclip` on X11: the TUI copies a value on a
click through it. This goes through the package manager of the system (`apt`,
`dnf`, `pacman`, `zypper` or `apk`) and `sudo`, which asks for your password.
On Debian and Ubuntu `python3-venv` is installed the same way when it is
missing. To remove winoffsets, delete the folder and the link
`~/.local/bin/winoffsets`.

Without the script, or on Windows, the same by hand:

```
python3 -m venv .venv
. .venv/bin/activate                  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m winoffsets 19045.5965
```

`pip install -e .` in place of the third line also gives the `winoffsets`
command, from any folder. Keep the `-e`: the tool looks for its database next
to the code.

Fetching new data for Windows Server needs two programs on top: `7z`, and
`ms-delta` (`cargo install ms-delta`) for Server 23H2 and Server 2025.

## What is tracked right now

This is the content of `offsets.toml` as of December 2026. Edit that file to
track more modules and offsets ([how](#tracking-more-modules-and-offsets)).

| Module | Tracked | For instance |
|---|---|---|
| `ntoskrnl.exe` | 47 symbols, 52 structure members | `PspCreateProcessNotifyRoutine`, `SeCiCallbacks`, `PsLoadedModuleList`, `_EPROCESS.Token`, `_KTHREAD.PreviousMode`, etc. |
| `ci.dll` | 6 symbols | `g_CiOptions`, `CiValidateImageHeader`, etc. |
| `fltmgr.sys` | 1 symbol, 26 members | `FltGlobals`, `_FLT_FILTER.InstanceList`, `_CALLBACK_NODE.PreOperation`, etc. |
| `ntdll.dll` | 14 symbols, 5 members | `LdrpVectorHandlerList`, `LdrpDllNotificationList`, etc. |
| `lsasrv.dll` | 7 symbols | `LogonSessionList`, `hAesKey`, `h3DesKey`, `InitializationVector`, etc. |
| `wdigest.dll` | 5 symbols | `l_LogSessList`, `g_fParameter_UseLogonCredential`, etc. |
| `msv1_0.dll`, `tspkg.dll`, `kerberos.dll`, `cloudap.dll`, `dpapisrv.dll` | 1 symbol each | `NlpActiveLogonListAnchor`, `TSGlobalCredTable`, `KerbGlobalLogonSessionTable`, `g_LogonSessionList`, `g_MasterKeyCacheList` |
| `combase.dll` | 13 symbols, 7 members | `gSecDesc`, `g_pMTAEmptyCtx`, etc. |
| `termsrv.dll` | 13 symbols | `CDefPolicy::Query`, `CSLQuery::Initialize`, etc. |
| `win32k.sys` | 3 symbols | `W32pServiceTable`, etc. |
| `cryptdll.dll` | 3 symbols | `CDLocateCSystem`, etc. |
| `netio.sys`, `rpcrt4.dll`, `wevtsvc.dll` | 1 symbol each | `gWfpGlobal`, `GlobalRpcServer`, `Channel::ActualProcessEvent` |

A build asked without `-n` prints all of it. `winoffsets status -v` gives the
coverage per module.

## Usage

```
winoffsets 19045.5965           everything tracked for that build
winoffsets KB5060533            same, by KB number
winoffsets 20348 latest         newest update of a Windows version
winoffsets 19045 rtm            a Windows version as first released
winoffsets                      the TUI
```

`-m` keeps a module and `-n` a name. Part of the word is enough, case does
not matter, and both can be repeated. `--json` prints JSON.

Windows 11 24H2 and Server 2025 have the same build number, 26100, and do not
get every update together. `26100 latest` gives the newest update of the
build, and says so when it is not the newest of both: `24h2 latest` and
`server 2025 latest` give each its own.

```
winoffsets 26100.4351 -m lsasrv -m wdigest
winoffsets 26100.4351 -n callback --json
```

What the output tells you besides the values:

| You see | It means |
|---|---|
| `Same update and files as ...` | Those build numbers are one and the same update. Windows 10 2004 to 22H2 share their binaries, and so do 1903/1909, 11 22H2/23H2 and 11 24H2/25H2/26H2. |
| `Windows 10 1809 / Server 2019` | Both versions get this update: it is on the list Microsoft publishes for the Server version. Server 2016, 2019 and 2025 have the build number of a client version, but they do not get all of its updates, and some are for them alone. An update is named after the versions that get it: 26100.10248 is `Windows 11 24H2 - 26H2`, 26100.34029 is `Windows Server 2025`. |
| `The files are stamped 10.0.19041, not 19045.` | The version number written in each file (Explorer: Properties, Details, File version) starts with 10.0.19041, while `winver` on that machine shows 19045. Tools that go by the file version need 19041: EDRSandblast's row for this kernel is `ntoskrnl_19041-5965.exe`. |
| A file version below the build | The update did not rebuild that file. 19045.5965 runs `wdigest.dll` 10.0.19041.5915. |
| `Winbindex has this update as 17763.2210. ...` | Winbindex lists the update under a lower build number than the one stamped in files the update ships, and no update ships a file newer than itself. It is listed here under the number of its files, 17763.2213, and is found by either. Six updates are in this case; for each, Microsoft's release information page gives the number of the files. |
| `[this update does not replace it; file from ...]` | The update does not contain the file. What is on disk is the one from the earlier update named, or from the installation media. |
| `[read from a twin: same timestamp and size as this file]` | The exact file this update installs is not on Microsoft's symbol server. The server keeps one file per timestamp and size and gave another build of it, and the values were read from that one. See [Twin files](#twin-files). |
| `pdb` or `pattern` | Read from the PDB, or located by a byte pattern because the PDB is not published. |
| `[its PDB is not on Microsoft's symbol server: ...]` | The file is known and its PDB is not published. The names a byte pattern locates have a value, the others say `not known without the PDB`. `winoffsets update --retry` asks for the PDB again. |
| `20348 (RTM)` | That Windows version as first released, before any update. |

If the name or the module you ask for is not tracked, it says so and exits
with status 1.

`winoffsets history` follows one offset through the updates of every Windows
version, with a row each time the value changes:

```
$ winoffsets history _EPROCESS.Token
ntoskrnl.exe  _EPROCESS.Token

...
Windows 10 1903 - 1909
  18362 (RTM) to 18362.145       0x360        2019-05-21 to 2019-05-29
  18362.175                      -            not on the symbol server
  18362.207 to 18362.2274        0x360        2019-06-27 to 2022-05-10

Windows 10 2004 - 22H2
  19041 (RTM) to 19041.7943      0x4B8        2020-05-27 to 2026-12-10
...
```

Builds are written with the number their files carry: 19041.7943 is also
19045.7943. A stretch without a value is listed with the reason. The name is
matched as with `-n`, except that a name typed in full is followed alone.
Words after it limit the updates, as in a search, and `-m` and `--json` work
as above:

```
winoffsets history LogonSessionList server 2022
winoffsets history token -m ntoskrnl 2025 --json
```

A structure member changes a few times in ten years. The address of a symbol
changes almost every time its file is rebuilt.

The TUI has the updates on the left and the offsets of the selected one on the
right (below them in a terminal of less than about 175 columns). `/` searches
the updates by build, KB, Windows version (`server 2022`) or date (`2025-06`).
`f` filters the offsets by offset name, module name or value: `token`,
`lsasrv`, `0x4B8`. Part of a name or of a value is enough: `0xE2`, `E264` and
`640` all find 0xE2640. The filter stays while you move through the updates,
so one offset can be followed from build to build. In a box, Enter goes back
to the list and Escape empties the box.

The filter also limits the list of updates to those in which it finds
something. `0x4B8` lists the updates that have a value starting with 4B8, and
`token 0x4B8` those in which a name containing "token" has one. Typed without
`0x`, `4B8` is looked for anywhere in a value.

The bar at the bottom says what each key does. The keys of the selected update
are on a line of their own, which starts with its build number.

In the list: arrows to move, `e` exports the selected update as JSON, `p`
downloads its binaries, those of the modules tracked in `offsets.toml`, and
`Shift+P` their PDBs with them, `q` quits. `r` is offered when a file of the
update was not read yet: it downloads the file and its PDB and reads the
offsets. `Shift+U` fetches the Windows updates released since the newest one
listed, as `winoffsets update` does: it reads the index of every module again
and downloads each new Server update package, so it can take time. Tab goes
to the next part of the screen.

A click on an offset copies its value, and so does Enter once the offsets
have the focus. The copy goes through `wl-copy`, `xclip`, `xsel`, `pbcopy` or
`clip.exe`, whichever is installed, and the TUI then says "copied".
`install.sh` installs one when none is there. Without any of them the TUI
asks the terminal, which not every terminal honours, and says that the value
may not have been copied.

Values are green when read from the PDB and amber when a byte pattern located
them. A file without values says why, in red, or in amber when pressing `r`
would get them. These are the colours of the default theme; `ctrl+p` has
others.

The other commands:

```
winoffsets search server 2022 2025-06              list the updates matching
winoffsets export -f csv -o out.csv [search terms]
winoffsets export -f edrsandblast -o Offsets/      NtoskrnlOffsets.csv, CiOffsets.csv, ...
winoffsets pull KB5060533 -m ntoskrnl --pdb        download the binaries and their PDBs
winoffsets status -v                               coverage, and the names not found everywhere
```

## Only the data

The releases page has the whole database as files, for people who do not
want the tool:

- `offsets.csv` (83 MB), one row per build, module and name
- `offsets.json` (39 MB), the same with one object per update
- `edrsandblast.zip`, four offset files in the format EDRSandblast reads
- `MANIFEST.txt`, which describes every column and gives the checksums

```
$ grep '^19045.5965,' offsets.csv | grep -E ',(_EPROCESS\.Token|l_LogSessList),' | cut -d, -f1,2,5,6,10,12
19045.5965,KB5060533,ntoskrnl.exe,10.0.19041.5965,_EPROCESS.Token,0x4B8
19045.5965,KB5060533,wdigest.dll,10.0.19041.5915,l_LogSessList,0x45488

$ jq -r '.[] | select(.builds | index("19045.5965")) | .modules["wdigest.dll"].offsets.l_LogSessList.value' offsets.json
0x45488
```

`NtoskrnlOffsets.csv`, `CiOffsets.csv`, `FltmgrOffsets.csv` and
`WdigestOffsets.csv` have the headers and the row format of the files in the
EDRSandblast repository; the rows we have in common are identical byte for
byte. Ours go further: 1,305 kernel versions against 672, `ci.dll` 632
against 359, `fltmgr.sys` 151 against 89, `wdigest.dll` 195 against 83.
EDRSandblast takes them with `--nt-offsets`, `--ci-offsets`,
`--fltmgr-offsets` and `--wdigest-offsets`.

`winoffsets export` writes the CSV, the JSON or the four EDRSandblast files again from
the database, and `winoffsets publish` all of the above into `export/`.

## Tracking more modules and offsets

Everything tracked is in `offsets.toml`. Edit it, then ask for a build. The
tool notices that the build has nothing stored for what you added, downloads
the file and its PDB, and prints the result. On a client build that takes a
few seconds. On a Server build it can take minutes the first time, when the
update package has to be downloaded to find out which file it ships.

Only the build you ask for is resolved. `winoffsets update` does all of them,
one file and one PDB per build, so count an hour for a new module.
`winoffsets update 26100` and `winoffsets update --latest` do a part.

A mistake in the file is reported with the place it is at: a misspelt key, a
name without its brackets, a pattern that is not hex.

### A symbol in a module that is already tracked

Add the name to the `symbols` list of the module.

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
  Windows Server 2025: 40 updates on Microsoft's list, 18 shared with Windows 10/11, none new
Resolving 1 binary (reading offsets from Microsoft's PDB files)...
  1 of 1 done (1 ok)
26100.4351  KB5063060  2025-06-11  Windows 11 24H2 - 26H2

lsasrv.dll  10.0.26100.4343
  LsapCreateLsaLogonSession                    0x10D24      pdb
```

### A module that is not tracked yet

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

The name is the file name in `System32` or `System32\drivers`. It works for
any file Microsoft publishes symbols for.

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
name. For a bitfield you get the byte offset and the bits as
`position:length`:

```
  _HANDLE_TABLE_ENTRY.ObjectPointerBits        0x0          pdb  bits 20:44
```

Members need a PDB that contains types. `ntoskrnl.exe`, `ntdll.dll`,
`combase.dll` and `fltmgr.sys` have one. The public PDBs of most other
user-mode DLLs only have symbols, and a `fields` entry there finds nothing.

### C++ names, overloads, renamed symbols

C++ names are written as a debugger shows them, `Class::Method`. When the
plain name matches several decorated symbols (overloads), `status -v` reports
it. Give the decorated one then, with the name to store it under on the left:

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

Microsoft sometimes releases an update before its PDBs. A symbol can have
byte patterns as a fallback. A pattern is the bytes around an instruction
that references the symbol, with `??` over the 4-byte displacement:

```toml
# mov [rax+8], rbx ; mov eax, 1 ; mov [l_LogSessList], rbx
[[modules."wdigest.dll".scan]]
name        = "l_LogSessList"
pattern     = "48 89 58 08 B8 01 00 00 00 48 89 1D ?? ?? ?? ??"
disp_offset = 12          # where the displacement starts in the pattern
min_build   = 17134       # optional: only for files of these builds
max_build   = 26100
```

A pattern is tried only when the PDB did not give the symbol, and accepted
only when every place it matches in the file points to the same address.
Otherwise nothing is stored. The value is then shown as `pattern` instead of
`pdb`.

`winoffsets scans` runs every pattern on the builds that do have a PDB and
compares. Run it after writing one. With the patterns shipped (12 symbols in
9 modules) no build gets a wrong address, and one `kerberos.dll` out of 583
is matched by none.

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

`line` is for a version made of the same binaries as an earlier one (25H2 is
24H2 under another build number). Leave it out otherwise.

Server versions that Winbindex does not cover take three more keys:

```toml
[[editions]]
label         = "server-2022"
name          = "Windows Server 2022"
build         = 20348
catalog_title = "server operating system"   # text that picks the right package in the Update Catalog
history_url   = "https://..."               # update history page, when it is not Microsoft's main Server page
media         = "https://.../SERVER_EVAL_x64FRE_en-us.iso"   # or a local path
```

`media` is the installation ISO. An update only contains the files that
changed, so a file Microsoft never serviced exists nowhere but on the ISO. It
is read once per module. The Server 2022 ISO is 5.6 GB; a copy placed in
`iso/` under the same file name is used instead of downloading it.

### Settings

```toml
[settings]
database       = "winoffsets.db"
cache_dir      = "cache"     # downloaded binaries and PDBs
cache_limit_gb = 10          # oldest files are deleted above this
```

Removing a module from `offsets.toml` hides it. Its values stay in the
database and come back when you add it again.

## Staying current

```
winoffsets update
```

Run it after Patch Tuesday. It reads the new entries of the Winbindex index,
downloads the files and PDBs it does not have yet, and stores the new values.
For the Server versions that Winbindex does not cover it downloads each new
update package (0.1 to 2 GB), reads it and deletes it, one at a time, which
is the slow part.

`winoffsets update --latest` only does the newest update of each Windows
version.

What could not be had is not asked for again at every update: a file or a PDB
that is not on the symbol server, a file of a Server package that needed
`ms-delta` on a machine without it. `winoffsets status` counts them, and
`winoffsets update --retry` asks for them again.

An update can be stopped with Ctrl+C. What was read until then is kept, and
the same command goes on from there.

`winoffsets update` writes to `winoffsets.db`, which is a file of the
repository, and `git pull` then refuses to replace it. To take the database
of the repository again, close the tool and run:

```
git restore winoffsets.db && rm -f winoffsets.db-wal winoffsets.db-shm
git pull
```

The values of modules you added yourself were in your copy only. They are
read again when you ask for a build, or all at once by `winoffsets update`.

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
| [EDRSandblast](https://github.com/wavestone-cdt/EDRSandblast) offset files | `ntoskrnl` 672 file versions, `ci` 266, `fltmgr` 60, `wdigest` 57 | all rows identical (8,240 values) |
| [KernelArchive](https://kernelarchive.com) | kernel and `ci.dll` functions on 15 builds | 90 equal, 0 different |
| `llvm-pdbutil` on the same PDBs | every file of the 17 other modules, 100 kernels | 33,848 symbols equal, 0 different |
| `pdbparse` on the same PDBs | every `lsasrv.dll` and `termsrv.dll` (some crash `llvm-pdbutil`) | 8,237 symbols equal, 0 different |
| The update packages themselves | which tracked files 4 client builds ship, and their versions (17763.1012, 19041.5965, 26100.1150, 28000.1643) | as the database lists |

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
  reason. 19 are not on the symbol server, 13 of them kernels (20348.405 and
  20348.2652 for instance). 35 are listed by Winbindex without the timestamp
  and the size a file is asked for with: 34 files of updates of 2026, and
  the kernel of 10240.18874. 13 are on the symbol server without their PDB,
  all of 28000.1896: only what a byte pattern locates is known of them. 2
  are in their package in a form the tool fails to read (below).
  `winoffsets status` gives these counts.
- Server 23H2 has no installation ISO configured, so on its first updates the
  files that had never been serviced are missing. Windows 11 26H1 has the
  same hole for `fltmgr.sys` on its first three updates.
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

The first set also runs on GitHub at every push, on Python 3.11 and on the
newest Python (`.github/workflows/tests.yml`).

## Credits and licence

The file index is [Winbindex](https://winbindex.m417z.com) by m417z, without
which the client side of this would not exist. The values were compared with
the data of [ntoffsets](https://github.com/kernullist/ntoffsets),
[EDRSandblast](https://github.com/wavestone-cdt/EDRSandblast) and
[KernelArchive](https://kernelarchive.com). Binaries and symbols belong to
Microsoft and are not redistributed here, only the numbers read from them.

MIT, see `LICENSE`.
