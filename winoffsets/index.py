"""Sync the update -> binary mapping from the Winbindex file index."""

from __future__ import annotations

import gzip
import json
import zlib
from typing import NamedTuple

import requests

from .config import Config
from .db import DB, version_key

INDEX_URL = "https://winbindex.m417z.com/data/by_filename_compressed/{name}.json.gz"
MACHINE_AMD64 = 0x8664
SHOWN = 10  # new updates named one by one; beyond that, their number


class NotIndexed(RuntimeError):
    pass


class Unreadable(RuntimeError):
    """Winbindex answered, with something that is not the list of a module's files."""


def fetch_index(module: str, session: requests.Session) -> dict:
    resp = session.get(INDEX_URL.format(name=module), timeout=120)
    if resp.status_code == 404:
        raise NotIndexed(f"{module} is not in the Winbindex index")
    resp.raise_for_status()
    try:
        index = json.loads(gzip.decompress(resp.content))
    except (OSError, EOFError, ValueError, zlib.error) as exc:  # cut short, or another page
        raise Unreadable(f"what Winbindex sent could not be read ({exc})") from exc
    if not isinstance(index, dict):
        raise Unreadable("what Winbindex sent is not a list of files")
    return index


def _build_and_ubr(text: str | None) -> tuple[int | None, int | None]:
    """'19044.3086' -> (19044, 3086)."""
    try:
        build, ubr = (text or "").split(".")[:2]
        return int(build), int(ubr)
    except ValueError:
        return None, None


def _is_x64(entry: dict) -> bool:
    """Whether an entry of the index is a file of Windows for x64."""
    machine = (entry.get("fileInfo") or {}).get("machineType")
    if machine is not None:
        return machine == MACHINE_AMD64
    # Winbindex knows the file from the list of an update and could not get the file
    # itself. The components that install it say what it was built for.
    built_for = {
        (assembly.get("assemblyIdentity") or {}).get("processorArchitecture")
        for kbs in (entry.get("windowsVersions") or {}).values()
        for kb_info in kbs.values()
        for assembly in (kb_info.get("assemblies") or {}).values()
    }
    return built_for == {"amd64"}


def _number(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


class _Listed(NamedTuple):
    """A file of the module, as one update of one Windows version lists it."""
    sha256: str
    version: tuple[int, ...]
    released: str | None
    components: frozenset[str]  # the components that install it in that update


def _own_components(listed: dict[tuple, list[_Listed]]) -> dict[str, set[str]]:
    """For each Windows version, the components that install the module's own file.

    Two components can carry a file of one name: Windows 10 1709 has two
    win32k.sys, the one of the desktop and one described as "Mobile", and each
    of its updates lists both. Which component is the module's is read from
    what is not in doubt: the file of the first release and the files of the
    updates that list a single one, under whichever component they are found.
    """
    sure: dict[str, set[str]] = {}
    for (_, _, _, label), files in listed.items():
        if len(files) == 1:
            sure.setdefault(label, set()).add(files[0].sha256)
    own: dict[str, set[str]] = {}
    for (_, _, _, label), files in listed.items():
        for file in files:
            if file.sha256 in sure.get(label, ()):
                own.setdefault(label, set()).update(file.components)
    return own


def ingest(cfg: Config, db: DB, module: str, index: dict) -> tuple[int, int, int]:
    """Store one module's index.

    Returns how many binaries it lists, in how many updates, and how many of
    those updates list several files of that name with nothing to tell which
    one is the module's.
    """
    binaries = 0
    listed: dict[tuple, list[_Listed]] = {}  # (line, UBR, KB, label) -> the files it lists
    for sha256, entry in index.items():
        if not _is_x64(entry):
            continue
        info = entry.get("fileInfo") or {}
        version = (info.get("version") or "").split(" ")[0] or None
        numbers = version_key(version)
        file_build = numbers[2] if len(numbers) >= 4 else None
        # A file Winbindex could not get comes without version, timestamp or size. It
        # is recorded all the same: its update replaces the file of the update before.
        db.upsert_binary(
            sha256, module, version, _number(info.get("timestamp")),
            _number(info.get("virtualSize")), _number(info.get("size")),
        )
        binaries += 1
        for label, kbs in (entry.get("windowsVersions") or {}).items():
            edition = cfg.edition(label)
            for kb, kb_info in kbs.items():
                if kb == "BASE":
                    released = (kb_info.get("windowsVersionInfo") or {}).get("releaseDate")
                    line, ubr = (edition.line if edition else file_build), None
                else:
                    update = kb_info.get("updateInfo") or {}
                    released = update.get("releaseDate")
                    build, ubr = _build_and_ubr(update.get("releaseVersion"))
                    line = edition.line if edition else build
                    if ubr is None:
                        continue
                if line is None:
                    continue
                components = frozenset(
                    name for assembly in (kb_info.get("assemblies") or {}).values()
                    if (name := (assembly.get("assemblyIdentity") or {}).get("name")))
                listed.setdefault((line, ubr, kb, label), []).append(
                    _Listed(sha256, numbers, released, components))
    own = _own_components(listed)
    links = undecided = 0
    for (line, ubr, kb, label), files in listed.items():
        if len(files) > 1:
            kept = [f for f in files if f.components & own.get(label, set())] or files
            undecided += len(kept) > 1
            # With nothing to tell them apart, the newer one: always the same one.
            files = [max(kept, key=lambda f: (f.version, f.sha256))]
        db.link(db.upsert_update(line, ubr, kb, label, files[0].released), module, files[0].sha256)
        links += ubr is not None  # the first release of a version is not an update
    db.conn.commit()
    return binaries, links, undecided


def sync(cfg: Config, db: DB, log=print, modules: list[str] | None = None) -> None:
    """Refresh the index of every tracked module, or only of *modules*."""
    session = requests.Session()
    names = list(cfg.modules if modules is None else modules)
    width = max(map(len, names), default=0)
    many = lambda n, one, some: f"{n:,} {one if n == 1 else some}"  # noqa: E731
    count = lambda sql, *values: db.conn.execute(sql, values).fetchone()[0]  # noqa: E731
    last_known, new_binaries, read = count("SELECT COALESCE(MAX(id), 0) FROM updates"), 0, 0
    for module in names:
        try:
            index = fetch_index(module, session)
        except (NotIndexed, Unreadable, requests.RequestException) as exc:
            log(f"  {module}: {exc}")
            continue
        had = count("SELECT COUNT(*) FROM binaries WHERE module = ?", module)
        try:
            binaries, links, undecided = ingest(cfg, db, module, index)
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            # The index changed its form: one module's list must not end the whole update.
            db.conn.rollback()
            log(f"  {module}: the list of Winbindex is not in the form this tool reads "
                f"({type(exc).__name__}: {exc}); what was known of this file is kept")
            continue
        new = count("SELECT COUNT(*) FROM binaries WHERE module = ?", module) - had
        new_binaries += new
        read += 1
        # Totals of the list as it is now: most of it was known. What is new is said apart.
        log(f"  {module:<{width}}  {binaries:>6,} {'binary' if binaries == 1 else 'binaries'} "
            f"in {links:>6,} {'update' if links == 1 else 'updates'}"
            + (f"  ({many(new, 'binary is', 'binaries are')} new)" if new else ""))
        if undecided:
            log(f"  {'':<{width}}  {many(undecided, 'update lists', 'updates list')} several files "
                "of this name, and nothing says which one is installed: the newer is kept")
    if not read:
        return
    added = db.conn.execute(
        "SELECT released, line, ubr, kb FROM updates WHERE id > ? AND ubr IS NOT NULL "
        "ORDER BY released DESC, line, ubr", (last_known,)).fetchall()
    if not added and not new_binaries:
        log("  Nothing new since the last run.")
        return
    # One message: the count, then the updates themselves, the newest first.
    lines = [f"  New since the last run: {many(len(added), 'update', 'updates')}, "
             f"{many(new_binaries, 'binary', 'binaries')}."]
    builds = [f"{line}.{ubr}" for _, line, ubr, _ in added[:SHOWN]]
    width = max(map(len, builds), default=0)
    lines += [f"    {released or '':<10}  {build:<{width}}  {kb}"
              for build, (released, _, _, kb) in zip(builds, added)]
    if len(added) > SHOWN:
        lines.append(f"    ... and {many(len(added) - SHOWN, 'older one', 'older ones')}")
    log("\n".join(lines))
