"""Read the tracked modules straight from installation media (an ISO).

Update packages only carry files that changed since release, so an edition
indexed from packages has no entry for files still at their release version.
The media supplies those: they are recorded under a ``BASE`` entry, the same
way the Winbindex index records release files.

An edition names its media in offsets.toml (``media``, a URL or a path), and
``sync`` reads it whenever a tracked module has not been looked up on it yet.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
from pathlib import Path

from .config import Config
from .db import DB, version_key
from .pe import PE

_WIM_PATH = re.compile(
    r"^(?:(\d+)[/\\])?Windows[/\\]System32[/\\](?:drivers[/\\])?([^/\\]+)$", re.I
)


def _list(archive: Path) -> list[str]:
    done = subprocess.run(
        ["7z", "l", "-ba", "-slt", "--", str(archive)],
        capture_output=True, text=True, errors="replace", timeout=1800,
    )
    if done.returncode > 1:  # 1 is a warning: the list is there
        raise OSError(f"7z could not read {archive.name} (exit {done.returncode})")
    return [line[7:] for line in done.stdout.splitlines() if line.startswith("Path = ")]


def _extract(archive: Path, dest: Path, names: list[str]) -> None:
    # The names come from inside the image: after "--" none of them is read as a switch.
    subprocess.run(
        ["7z", "x", f"-o{dest}", "-y", "--", str(archive), *names],
        capture_output=True, timeout=3600, check=True,
    )


def module_files(iso: Path, work: Path, modules: set[str]) -> dict[str, bytes]:
    """``{module: file bytes}`` from the first image of the media's install.wim."""
    image = next(
        (n for n in _list(iso)
         if n.replace("\\", "/").lower() in ("sources/install.wim", "sources/install.esd")),
        None,
    )
    if image is None:
        raise ValueError(f"{iso.name}: no sources/install.wim")
    _extract(iso, work, [image])
    wim = work / image.replace("\\", "/")
    chosen: dict[str, tuple[int, str]] = {}  # module -> (image index, path)
    for name in _list(wim):
        match = _WIM_PATH.match(name)
        if match and match.group(2).lower() in modules:
            index = int(match.group(1) or 0)
            module = match.group(2).lower()
            if module not in chosen or index < chosen[module][0]:
                chosen[module] = (index, name)
    out = work / "files"
    if chosen:  # asked for no name at all, 7z would unpack the whole image
        _extract(wim, out, [path for _, path in chosen.values()])
    wim.unlink()
    return {m: (out / p.replace("\\", "/")).read_bytes() for m, (_, p) in chosen.items()}


def _locate(cfg: Config, edition, work: Path, log) -> Path | None:
    """The edition's ISO: a local file, a copy in iso/, or a fresh download."""
    source = edition.media
    if not source.startswith(("http://", "https://")):
        path = (cfg.root / source).resolve()
        if not path.is_file():
            log(f"  {edition.name}: {source} not found, release files not read")
            return None
        return path
    local = cfg.root / "iso" / source.rsplit("/", 1)[-1]
    if local.is_file():
        return local
    import requests

    from .catalog import HEADERS, download

    session = requests.Session()
    size = int(session.head(source, headers=HEADERS, timeout=60, allow_redirects=True)
               .headers.get("Content-Length", 0))
    work.mkdir(parents=True, exist_ok=True)
    free = shutil.disk_usage(work).free
    if free < size * 2.2:  # the ISO, then the image extracted from it
        log(f"  {edition.name}: the installation ISO is {size / 1e9:.1f} GB and needs "
            f"{size * 2.2 / 1e9:.0f} GB free ({free / 1e9:.0f} GB available), release files not read")
        return None
    log(f"  {edition.name}: downloading the installation ISO ({size / 1e9:.1f} GB), "
        f"needed once per new module. To skip the download, save it as iso/{local.name}")
    iso = work / local.name
    download(source, iso, session)
    return iso


def sync(cfg: Config, db: DB, log=print, labels: set[str] | None = None) -> None:
    """Read the release files of every edition that names its media.

    Only for modules not looked up on that media before; with *labels*, only
    for those editions.
    """
    for edition in cfg.editions:
        if not edition.media or (labels is not None and edition.label not in labels):
            continue
        base = db.upsert_update(edition.line, None, "BASE", edition.label, None)
        done = {r[0] for r in db.conn.execute(
            "SELECT module FROM package_scans WHERE update_id = ?", (base,))}
        todo = set(cfg.modules) - done
        if not todo:
            continue
        if shutil.which("7z") is None:  # before an ISO of several GB is downloaded for nothing
            log(f"  {edition.name}: 7z is not installed, release files not read")
            continue
        download_dir = cfg.cache_dir / ".iso"
        try:
            iso = _locate(cfg, edition, download_dir, log)
            if iso is None:
                continue
            log(f"  {edition.name}: reading {len(todo)} module(s) from {iso.name}")
            ingest(cfg, db, iso, edition.label, log, todo)
        except Exception as exc:  # the updates themselves must still be synced
            log(f"  {edition.name}: release files not read ({type(exc).__name__}: {exc})")
            continue
        finally:
            shutil.rmtree(download_dir, ignore_errors=True)
        db.conn.executemany(
            "INSERT OR IGNORE INTO package_scans (update_id, module) VALUES (?, ?)",
            [(base, m) for m in todo])
        db.conn.commit()


def ingest(cfg: Config, db: DB, iso: Path, label: str, log=print,
           modules: set[str] | None = None) -> None:
    """Record the release files found on *iso* as the BASE entry of edition *label*."""
    edition = cfg.edition(label)
    if edition is None:
        raise ValueError(f"no edition labelled '{label}' in the configuration")
    first = db.conn.execute(
        "SELECT MIN(ubr) FROM updates WHERE line = ? AND ubr IS NOT NULL", (edition.line,)
    ).fetchone()[0]
    work = cfg.cache_dir / ".media"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    try:
        files = module_files(iso, work, set(cfg.modules) if modules is None else modules)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    base = db.upsert_update(edition.line, None, "BASE", label, None)
    for module, data in sorted(files.items()):
        pe = PE(data)
        version = pe.file_version()
        if pe.machine != 0x8664 or not version:
            log(f"  {module}: not an x64 file with a version, skipped")
            continue
        build, ubr = version_key(version)[2:4]
        if build != edition.line:
            log(f"  {module} {version}: not a {edition.line} file, skipped")
            continue
        if first is not None and ubr >= first:
            # Refreshed media: this file was already serviced, so it says
            # nothing about the builds before its own version.
            log(f"  {module} {version}: newer than the first update, skipped")
            continue
        sha256 = hashlib.sha256(data).hexdigest()
        # Keep the real file in the cache so offsets are resolved from it.
        cached = cfg.cache_dir / module / f"{pe.timestamp:08X}{pe.image_size:x}" / module
        cached.parent.mkdir(parents=True, exist_ok=True)
        cached.write_bytes(data)
        db.upsert_binary(sha256, module, version, pe.timestamp, pe.image_size, len(data))
        db.link(base, module, sha256, True, version)
        log(f"  {module} {version}  sha256 {sha256[:16]}…")
    db.conn.commit()
