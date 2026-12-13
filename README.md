<h1 align="center">winoffsets</h1>

<p align="center"><b>Windows offsets per build, from the modules you choose.</b></p>

<p align="center">
  <a href="https://github.com/SRJanel/winoffsets/actions/workflows/tests.yml"><img alt="tests" src="https://github.com/SRJanel/winoffsets/actions/workflows/tests.yml/badge.svg"></a>
  <img alt="Python 3.11 or later" src="https://img.shields.io/badge/python-3.11%2B-blue">
  <img alt="MIT licence" src="https://img.shields.io/badge/licence-MIT-green">
</p>

<p align="center">
  <a href="#examples">Examples</a> |
  <a href="#track-offsets-from-another-module">Add your own module</a> |
  <a href="#install">Install</a> |
  <a href="#currently-tracked">Currently tracked</a> |
  <a href="#limits">Limits</a> |
  <a href="#more">More</a>
</p>

A database of Windows offsets per build, and the tool that builds it. An
offset is the address (RVA) of a symbol such as `lsasrv!LogonSessionList`, or
the position of a structure member such as `_EPROCESS.Token`. Offsets change
from one Windows update to the next, and a tool that relies on them needs
those of the exact build it runs on.

The kernel is already well served:
[ntoffsets](https://github.com/kernullist/ntoffsets) has every symbol and
structure of `ntoskrnl.exe` per build,
[KernelArchive](https://kernelarchive.com) the kernel and drivers of 25
builds, [EDRSandblast](https://github.com/wavestone-cdt/EDRSandblast) ships
offsets for four files up to late 2023. Where winoffsets overlaps with them
the values are identical (113,441 compared). Winoffsets exists for what other
projects leave out:

- **User-mode modules**, the ones that run outside the kernel: lsasrv, kerberos, msv1_0, ntdll, combase, termsrv...
- **Windows Server 2022 and Server 23H2**, missing from [Winbindex](https://winbindex.m417z.com), the public index of the files in Windows updates, and from the projects built on it.
- **Lookup by build or KB**: it knows which file each update ships, and that file is often older than the build (Microsoft does not rebuild every file for every update: a machine on 19045.5965 runs `wdigest.dll` version 10.0.19041.5915).
- **Builds whose PDB is not out yet** (the PDB is the debug symbols Microsoft publishes for a file), resolved through byte patterns verified against all the builds that have one.

The database currently holds 210 offsets for 1,393 x64 builds: each
cumulative update of Windows 10, Windows 11 and Windows Server 2016 to 2025.
**[18 modules](#currently-tracked) are tracked right now, but you can
[add your own](#track-offsets-from-another-module): name a module and its
symbols in `offsets.toml` and the tool resolves them.**

## Examples

Everything below is what the tool prints. The database comes with the
repository, so looking up what it already holds needs no network. The
network is needed for what it does not hold yet: a module or a name you add,
or the updates released since, after a Patch Tuesday for instance.

### Browse it all: the TUI

Without arguments, winoffsets opens its TUI: a full-screen interface in the
terminal.

```
winoffsets
```

![The winoffsets TUI: the updates of Server 2022 on the left; on the right, the offsets of the selected one whose name contains "logon"](docs/tui.svg)

- `/` searches the updates: a build, a KB, a Windows version (`server 2022`), a date (`2025-06`).
- `f` filters the offsets by name, module or value: `token`, `lsasrv`, `0x4B8`. The filter stays while you move, so one offset can be followed from update to update.
- A click on a value copies it.
- The bar at the bottom says what every other key does: export the selected update, download its binaries (the files of the modules tracked in `offsets.toml`, with their PDBs if you want), fetch the new updates.

### Look up a build

The build is the number `winver` shows on a machine.

```
$ winoffsets 19045.5965 -n _EPROCESS.Token -n l_LogSessList
19045.5965  KB5060533  2025-06-10  Windows 10 2004 - 22H2
Same update and files as 19041.5965, 19042.5965, 19043.5965, 19044.5965. The files are stamped 10.0.19041, not 19045.

ntoskrnl.exe  10.0.19041.5965
  _EPROCESS.Token                              0x4B8        pdb

wdigest.dll  10.0.19041.5915  [read from a twin: same timestamp and size as this file]
  l_LogSessList                                0x45488      pdb
```

| In the output | What it is |
|---|---|
| `19045.5965` | The build. `19045` is the Windows version (Windows 10 22H2), `5965` goes up with each update. |
| `KB5060533` | The update that brings a machine to that build. KB plus a number is how Microsoft names its updates. |
| `Same update and files as ...` | One update under five build numbers: Windows 10 2004 to 22H2 share their files. `winver` shows 19045, the version written in the files says 19041. |
| `wdigest.dll  10.0.19041.5915` | A module, which is a Windows system file, and its version. It is below 5965 because this update did not rebuild that file. |
| `pdb` | The value was read from the PDB of the file: its debug symbols, which Microsoft publishes on its public symbol server. `pattern` instead: the PDB is not published yet, and a known sequence of bytes in the code located the value. |
| `[read from a twin: ...]` | The symbol server does not have the exact file this update installs. It gave another build of it, with the same timestamp and size, and the values were read from that one. See [Twin files](docs/internals.md#twin-files). |

Without `-n`, everything tracked for the build is printed. The other notes
the output can carry are in [Using winoffsets](docs/usage.md#usage).

### Look up a KB, the newest update, the first release

```
winoffsets KB5060533          the update of that name
winoffsets 24h2 latest        the newest update of a Windows version
winoffsets 19045 rtm          RTM: a Windows version as first released, before any update
```

```
$ winoffsets server 2022 latest -m lsasrv
20348.6019  KB5143584  2026-12-10  Windows Server 2022

lsasrv.dll  10.0.20348.6016  [read from a twin: same timestamp and size as this file]
  InitializationVector                         0x17E318     pdb
  LogonSessionList                             0x17C670     pdb
  LogonSessionListCount                        0x17B218     pdb
  LogonSessionListLock                         0x17C870     pdb
  LsaInitializeProtectedMemory                 0x50FEC      pdb
  h3DesKey                                     0x17E330     pdb
  hAesKey                                      0x17E328     pdb
```

### Keep one module, one name, or get JSON

`-m` keeps a module and `-n` a name. Part of the word is enough, and both can
be repeated. `--json` prints JSON.

```
winoffsets 26100.4351 -m lsasrv -m wdigest
winoffsets 26100.4351 -n callback
```

```
$ winoffsets 26100.4351 -n LogonSessionListCount --json
{
 "build": "26100.4351",
 ...
 "kb": "KB5063060",
 "released": "2025-06-11",
 "edition": "Windows 11 24H2 - 26H2",
 "modules": {
  "lsasrv.dll": {
   "version": "10.0.26100.4343",
   ...
   "offsets": {
    "LogonSessionListCount": {
     "value": "0x1970A0",
     "kind": "symbol",
     "source": "pdb"
    }
   }
  }
 }
}
```

### Follow one offset through the years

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

One row each time the value changes, for every Windows version. A row with
`-` says why a build has no value: here, Microsoft's symbol server does not
have that kernel. Words after the name limit the updates:
`winoffsets history LogonSessionList server 2022`.

### Find updates

By build, KB, Windows version or date.

```
$ winoffsets search server 2022 2025-06
20348.3807         2025-06-10  KB5060526  Windows Server 2022
```

### Download the files of an update

```
$ winoffsets pull KB5060533 -m ntoskrnl --pdb
pulled/ntoskrnl_10.0.19041.5965.exe
pulled/ntoskrnl_10.0.19041.5965.pdb
```

The kernel (`ntoskrnl.exe`) that update installs and its PDB, from
Microsoft's symbol server, ready for a disassembler or a debugger.

### Export

```
$ winoffsets export -f csv -o server2022.csv server 2022
Wrote 101 updates to server2022.csv
$ winoffsets export -f json -o all.json
Wrote 1413 updates to all.json
$ winoffsets export -f edrsandblast -o Offsets/
NtoskrnlOffsets.csv: 1305 file versions
WdigestOffsets.csv: 195 file versions
CiOffsets.csv: 632 file versions
FltmgrOffsets.csv: 151 file versions
```

Words after the options choose the updates, as in `search`. The last format
writes the offset files
[EDRSandblast](https://github.com/wavestone-cdt/EDRSandblast) reads.

### Track offsets from another module

Add the module and the names you want to `offsets.toml`, then ask for a
build. The tool downloads that file and its PDB from Microsoft and reads the
values.

```toml
[modules."samsrv.dll"]
symbols = ["SampDefinedDomains", "SampDefinedDomainsCount"]
```

```
$ winoffsets 26100.4351 -m samsrv
Resolving what is missing for this update...
  samsrv.dll     273 binaries in  1,131 updates  (273 binaries are new)
...
Resolving 1 new binary (reading offsets from Microsoft's PDB files)...
  1 of 1 done (1 ok)
26100.4351  KB5063060  2025-06-11  Windows 11 24H2 - 26H2

samsrv.dll  10.0.26100.4202
  SampDefinedDomains                           0xDA5F0      pdb
  SampDefinedDomainsCount                      0xDA5E8      pdb
```

It works for any module Microsoft publishes a PDB for. Without a PDB, a symbol
can still be located by
[a byte pattern you write](docs/tracking.md#builds-whose-pdb-is-not-published-yet):
its value is then marked `pattern`. Only the build you ask for is read;
`winoffsets update` reads them all, in about an hour for a new module. A new
name in a module already tracked, structure members, C++ names, byte
patterns, new Windows versions: see [Tracking more](docs/tracking.md).

### Get the new updates

```
$ winoffsets update
Windows 10 and 11: reading which updates exist and which files they install...
...
  New since the last run: 2 updates, 0 binaries.
    2026-12-11  26100.10253  KB5143899
    2026-12-11  28000.3784   KB5143901
...
```

Microsoft releases its updates on Patch Tuesday, the second Tuesday of the
month, and a few in between. Each is cumulative: it brings a machine to its
build whatever was installed before. Run `winoffsets update` after it.
`winoffsets status` says what the database holds.

### Only the data, without the tool

The [releases page](https://github.com/SRJanel/winoffsets/releases) has the
whole database as files: `offsets.csv`, `offsets.json`, `edrsandblast.zip`,
and `MANIFEST.txt`, which describes every column.

```
$ grep '^19045.5965,' offsets.csv | grep -E ',(_EPROCESS\.Token|l_LogSessList),' | cut -d, -f1,2,5,6,10,12
19045.5965,KB5060533,ntoskrnl.exe,10.0.19041.5965,_EPROCESS.Token,0x4B8
19045.5965,KB5060533,wdigest.dll,10.0.19041.5915,l_LogSessList,0x45488
```

## Install

```
git clone https://github.com/SRJanel/winoffsets.git
cd winoffsets
./install.sh
winoffsets 19045.5965
```

`install.sh` needs Python 3.11 or later. It makes a virtual environment in
the folder and links the `winoffsets` command into `~/.local/bin`. By hand, or
on Windows: [Install](docs/usage.md#install).

## Currently tracked

The 18 modules `offsets.toml` currently tracks, as of December 2026. A module
is a Windows system file: the kernel (`ntoskrnl.exe`), a driver (`.sys`), a
library (`.dll`). **Yours is not in the list?
[Add it](#track-offsets-from-another-module).**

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

## Limits

- x64 only: Windows for 64-bit Intel and AMD processors, not ARM64 or 32-bit.
- Nothing before Windows 10, and no update before July 2016.
- No hotpatch updates (the ones installed without a restart) and no Insider
  builds (the previews).
- Not every name exists in every Windows version, and 69 of the 7,489 files
  have no values read from a PDB. Each says why.
- About a third of the files were read from a twin (see
  [the first example](#look-up-a-build)).
  [Twin files](docs/internals.md#twin-files) says what was checked about it.

The full list, with the builds concerned, is in
[Limits](docs/internals.md#limits).

## More

- [Using winoffsets](docs/usage.md): every command, what each note in the output means, the keys of the TUI, the data files.
- [Tracking more, and staying current](docs/tracking.md): `offsets.toml` in full, and what `winoffsets update` does.
- [How it works, how it was checked, its limits](docs/internals.md): where the data comes from, the comparisons with other projects, the tests.

## Bugs

As careful as I tried to be, there may always be errors in the data. If you
find a wrong value, a missing build or a bug in the tool, please open a pull
request, or an issue if you have no fix for it.

## Credits

[Winbindex](https://winbindex.m417z.com) by m417z is the index that says
which files each update of Windows 10 and 11 installs. Without it, that part
of the database would not exist. The values were compared with
the data of [ntoffsets](https://github.com/kernullist/ntoffsets),
[EDRSandblast](https://github.com/wavestone-cdt/EDRSandblast) and
[KernelArchive](https://kernelarchive.com). Binaries and symbols belong to
Microsoft and are not redistributed here, only the numbers read from them.

Built with Claude Code. Without it, this would have taken me months of work,
and would not be that good anyway.

## Licence

MIT, see `LICENSE`.
