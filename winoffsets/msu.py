"""Pull the x64 copies of chosen files out of a cumulative update package.

A package is a stack of nested cabinets; the innermost ones hold component
folders such as ``amd64_microsoft-windows-lsa_<token>_<version>_none_<hash>``
with the full file, a forward delta under ``f/`` (a patch against the release
file) or, under ``n/``, the whole file compressed as a delta against nothing.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
from pathlib import Path

from .db import version_key

_COMPONENT = re.compile(
    r"^amd64_[^/\\]+_(\d+\.\d+\.\d+\.\d+)_none_[0-9a-f]+[/\\](?:[fn][/\\])?([^/\\]+)$", re.I
)
_WHOLE = re.compile(r"[/\\]n[/\\][^/\\]+$", re.I)  # entry under n/
# An entry in the folder of a component (architecture_name_key_version_language_hash): a file
# that component installs.
_INSTALLED = re.compile(r"^[^/\\]+_\d+\.\d+\.\d+\.\d+_[^_/\\]+_[0-9a-f]+[/\\]", re.I)
_MAX_DEPTH = 5


def _failure(done: subprocess.CompletedProcess) -> str:
    """What 7z said went wrong, or its exit status when it said nothing."""
    reason = [l.strip() for l in (done.stderr + done.stdout).splitlines() if "error" in l.lower()]
    return "; ".join(reason[:3]) or f"exit {done.returncode}"


def _list(archive: Path) -> list[str]:
    done = subprocess.run(
        ["7z", "l", "-ba", "-slt", "--", str(archive)],
        capture_output=True, text=True, errors="replace", timeout=600,
    )
    if done.returncode > 1:  # 1 is a warning: the list is there
        # An archive that cannot be listed is not an archive without the files looked for.
        raise OSError(f"7z could not read {archive.name}: {_failure(done)}")
    return [line[7:] for line in done.stdout.splitlines() if line.startswith("Path = ")]


def _extract(archive: Path, dest: Path, names: list[str]) -> None:
    # The names come from inside the package: after "--" none of them is read as a switch.
    done = subprocess.run(
        ["7z", "x", f"-o{dest}", "-y", "--", str(archive), *names],
        capture_output=True, text=True, errors="replace", timeout=1800,
    )
    if done.returncode:
        raise OSError(f"7z could not extract {archive.name}: {_failure(done)}")


def _extracted(folder: Path, name: str) -> Path:
    """Where the entry *name* of an archive was written under *folder*.

    A name that leads out of the folder ("..", or a path from the root) is refused.
    """
    path = (folder / name.replace("\\", "/")).resolve()
    if not path.is_relative_to(folder.resolve()):
        raise OSError(f"the package names a file outside of itself: {name!r}")
    return path


_PSF_ENTRY = re.compile(
    r'<File id="\d+" name="([^"]+)"[^>]*>(.*?)</File>', re.S
)
_PSF_SOURCE = re.compile(r'<Source type="(\w+)" offset="(\d+)" length="(\d+)"')
_PSF_HASH = re.compile(r'<Hash alg="SHA256" value="([0-9A-Fa-f]{64})"')

UNREADABLE = b""  # payload of a file the package holds in a form we could not read


def psf_entries(index_xml: str, modules: set[str]) -> dict[str, tuple]:
    """``{module: (component version, offset, length, storage type, sha256, whole)}``
    from a PSF index; *whole* marks an entry under ``n/``.

    Newer packages keep their payload in one ``.psf`` file; the index
    (``express.psf.cix.xml`` inside the ``.wim`` next to it) says where each
    file is.  Type RAW is the file as it is.  Type PA30 is the file compressed
    once more, as a delta against nothing; *sha256* is that of the file itself.
    """
    wanted: dict[str, tuple] = {}
    for name, body in _PSF_ENTRY.findall(index_xml):
        match = _COMPONENT.match(name)
        source = _PSF_SOURCE.search(body)
        if not match or not source:
            continue
        module, version = match.group(2).lower(), match.group(1)
        if module in modules and (
            module not in wanted or version_key(version) > version_key(wanted[module][0])
        ):
            digest = _PSF_HASH.search(body)
            wanted[module] = (version, int(source.group(2)), int(source.group(3)),
                              source.group(1), digest.group(1).lower() if digest else "",
                              bool(_WHOLE.search(name)))
    return wanted


def _ms_delta() -> str | None:
    return shutil.which("ms-delta") or next(
        (str(p) for p in [Path.home() / ".cargo/bin/ms-delta"] if p.is_file()), None)


def unwrap(blob: bytes, sha256: str, work: Path) -> bytes:
    """The file inside a PA30-compressed PSF entry, or UNREADABLE.

    Done with the external ``ms-delta`` program; the result is only accepted
    when it has the hash the package index gives for the file.
    """
    tool = _ms_delta()
    if tool is None:
        return UNREADABLE
    work.mkdir(parents=True, exist_ok=True)
    source, target = work / "wrapped.bin", work / "unwrapped.bin"
    source.write_bytes(blob)
    target.unlink(missing_ok=True)
    try:
        subprocess.run([tool, "apply", "--format", "pa30", "--delta", str(source),
                        "--output", str(target)], capture_output=True, timeout=300)
        data = target.read_bytes() if target.is_file() else UNREADABLE
    except (OSError, subprocess.TimeoutExpired):
        data = UNREADABLE
    finally:
        source.unlink(missing_ok=True)
        target.unlink(missing_ok=True)
    return data if hashlib.sha256(data).hexdigest() == sha256 else UNREADABLE


def expand(blob: bytes, work: Path) -> bytes:
    """The file an ``n/`` entry holds (a delta against nothing), or UNREADABLE."""
    tool = _ms_delta()
    if blob[:2] == b"MZ" or not blob:
        return blob
    if blob[4:8] in (b"PA30", b"PA31"):  # checksum in front of the delta
        blob = blob[4:]
    if tool is None or blob[:4] not in (b"PA30", b"PA31"):
        return UNREADABLE
    work.mkdir(parents=True, exist_ok=True)
    source, target = work / "whole.delta", work / "whole.bin"
    source.write_bytes(blob)
    target.unlink(missing_ok=True)
    try:
        subprocess.run([tool, "apply", "--format", blob[:4].decode().lower(),
                        "--delta", str(source), "--output", str(target),
                        "--max-parameter-bytes", "1073741824",
                        "--max-input-bytes", "268435456", "--max-output-bytes", "268435456"],
                       capture_output=True, timeout=600)
        data = target.read_bytes() if target.is_file() else UNREADABLE
    except (OSError, subprocess.TimeoutExpired):
        data = UNREADABLE
    finally:
        source.unlink(missing_ok=True)
        target.unlink(missing_ok=True)
    return data if data[:2] == b"MZ" else UNREADABLE


_CAB_SOURCE = re.compile(r'<Source type="\w+" name="([^"]+)"')


def cab_index_entries(index_xml: str, modules: set[str]) -> dict[str, tuple[str, str, bool]]:
    """``{module: (component version, name of the file inside the cabinet, whole)}``.

    Windows 10 1607 packages store every file under a number and list the real
    names in ``_manifest_.cix.xml``.
    """
    wanted: dict[str, tuple[str, str, bool]] = {}
    for name, body in _PSF_ENTRY.findall(index_xml):
        match = _COMPONENT.match(name)
        source = _CAB_SOURCE.search(body)
        if not match or not source:
            continue
        module, version = match.group(2).lower(), match.group(1)
        if module in modules and (
            module not in wanted or version_key(version) > version_key(wanted[module][0])
        ):
            wanted[module] = (version, source.group(1), bool(_WHOLE.search(name)))
    return wanted


def _psf_files(
    wim: Path, psf: Path, work: Path, modules: set[str],
    found: dict[str, tuple[str, bytes]],
) -> None:
    _extract(wim, work / "index", ["express.psf.cix.xml"])
    index = work / "index" / "express.psf.cix.xml"
    if not index.is_file():
        # Without it nothing of the .psf can be found: that is not "it ships none of them".
        raise OSError(f"{wim.name} does not list what {psf.name} holds")
    entries = psf_entries(index.read_text(encoding="utf-8", errors="replace"), modules)
    with psf.open("rb") as payload:
        for module, (version, offset, length, kind, sha256, whole) in entries.items():
            known = found.get(module)
            if known is None or version_key(version) > version_key(known[0]):
                payload.seek(offset)
                data = payload.read(length)
                if kind == "PA30":
                    data = unwrap(data, sha256, work / "unwrap")
                elif kind != "RAW":
                    data = UNREADABLE
                if whole:
                    data = expand(data, work / "unwrap")
                found[module] = (version, data)


def _search(
    archive: Path, work: Path, modules: set[str], depth: int,
    found: dict[str, tuple[str, bytes]], installed: bool = False,
) -> None:
    try:
        names = _list(archive)
    except OSError:
        if installed:
            # A file that a component installs can be named like an archive without being
            # one 7z reads: windowsdefenderapplicationguard.wim in the Server 2022 packages.
            # It is not one of the archives the package is made of, and is left alone.
            return
        raise
    if not names and depth == 0:
        # Nothing to list is 7z failing on the package, or not a package at all.
        # Saying "it ships none of these files" would be wrong for good.
        raise OSError(f"7z could not read {archive.name}")
    wanted: dict[str, tuple[str, str]] = {}  # module -> (version, path in archive)
    for name in names:
        match = _COMPONENT.match(name)
        if match and match.group(2).lower() in modules:
            module, version = match.group(2).lower(), match.group(1)
            if module not in wanted or version_key(version) > version_key(wanted[module][0]):
                wanted[module] = (version, name)
    out = work / f"level{depth}_{archive.stem}"
    if wanted:
        _extract(archive, out, [path for _, path in wanted.values()])
        for module, (version, path) in wanted.items():
            known = found.get(module)
            if known is None or version_key(version) > version_key(known[0]):
                data = _extracted(out, path).read_bytes()
                found[module] = (version, expand(data, out / "unwrap")
                                 if _WHOLE.search(path) else data)
    if "_manifest_.cix.xml" in names:
        _extract(archive, out, ["_manifest_.cix.xml"])
        index = (out / "_manifest_.cix.xml").read_text(encoding="utf-8", errors="replace")
        entries = cab_index_entries(index, modules)
        if entries:
            _extract(archive, out, [stored for _, stored, _ in entries.values()])
        for module, (version, stored, whole) in entries.items():
            known = found.get(module)
            if known is None or version_key(version) > version_key(known[0]):
                data = _extracted(out, stored).read_bytes()
                found[module] = (version, expand(data, out / "unwrap") if whole else data)
    for name in names:
        if name.lower().endswith(".psf"):
            index = name[:-4] + ".wim"
            if index in names:
                _extract(archive, out, [name, index])
                _psf_files(_extracted(out, index), _extracted(out, name), out, modules, found)
    nested = [
        n for n in names
        if n.lower().endswith((".cab", ".wim"))
        and not Path(n.replace("\\", "/")).name.upper().startswith(("WSUSSCAN", "SSU-"))
    ]
    if nested and depth < _MAX_DEPTH:
        _extract(archive, out, nested)
        for name in nested:
            _search(_extracted(out, name), work, modules, depth + 1, found,
                    installed or bool(_INSTALLED.match(name)))
    shutil.rmtree(out, ignore_errors=True)


def module_files(package: Path, work: Path, modules: set[str]) -> dict[str, tuple[str, bytes]]:
    """``{module: (component version, full PE or forward delta)}`` for the x64 files found.

    The payload is ``UNREADABLE`` (empty) for a file the package ships in a
    form that could not be read here.
    """
    found: dict[str, tuple[str, bytes]] = {}
    _search(package, work, {m.lower() for m in modules}, 0, found)
    return found
