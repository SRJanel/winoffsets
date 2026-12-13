# Tracking more, and staying current

[Back to the README](../README.md)

[Tracking more modules and offsets](#tracking-more-modules-and-offsets) |
[Staying current](#staying-current)

## Tracking more modules and offsets

Everything tracked is in `offsets.toml`. Edit it, then ask for a build. The
tool notices that the build has nothing stored for what you added, downloads
the file and its PDB, and prints the result. On a build of Windows 10 or 11 that takes a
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
any file Microsoft publishes a PDB for. A file without a PDB gets the symbols
you write a byte pattern for, and nothing else:
[see below](#builds-whose-pdb-is-not-published-yet).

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
9 modules) no build gets a wrong address, and one `kerberos.dll` out of 584
is matched by none.

A module whose PDB Microsoft never publishes is tracked the same way, with
`scan` blocks and no `symbols`. Three things differ. `winoffsets scans` has
no PDB to compare such a pattern with: check it yourself. `winoffsets status`
counts these files as not resolved, because their PDB is asked for again with
`--retry`. And a file that names no PDB at all is reported as an error: its
patterns are not tried.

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
