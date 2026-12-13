# Using winoffsets

[Back to the README](../README.md)

[Install](#install) |
[Usage](#usage) |
[Only the data](#only-the-data)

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
| `Windows 10 1809 / Server 2019` | Both versions get this update: it is on the list Microsoft publishes for the Server version. Server 2016, 2019 and 2025 have the build number of Windows 10 1607, Windows 10 1809 and Windows 11 24H2, but they do not get all of their updates, and some are for them alone. An update is named after the versions that get it: 26100.10248 is `Windows 11 24H2 - 26H2`, 26100.34029 is `Windows Server 2025`. |
| `The files are stamped 10.0.19041, not 19045.` | The version number written in each file (Explorer: Properties, Details, File version) starts with 10.0.19041, while `winver` on that machine shows 19045. Tools that go by the file version need 19041: EDRSandblast's row for this kernel is `ntoskrnl_19041-5965.exe`. |
| A file version below the build | The update did not rebuild that file. 19045.5965 runs `wdigest.dll` 10.0.19041.5915. |
| `Winbindex has this update as 17763.2210. ...` | Winbindex lists the update under a lower build number than the one stamped in files the update ships, and no update ships a file newer than itself. It is listed here under the number of its files, 17763.2213, and is found by either. Six updates are in this case; for each, Microsoft's release information page gives the number of the files. |
| `[this update does not replace it; file from ...]` | The update does not contain the file. What is on disk is the one from the earlier update named, or from the installation media. |
| `[read from a twin: same timestamp and size as this file]` | The exact file this update installs is not on Microsoft's symbol server. The server keeps one file per timestamp and size and gave another build of it, and the values were read from that one. See [Twin files](internals.md#twin-files). |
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
right (below them in a terminal narrower than about 176 columns). `/` searches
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
