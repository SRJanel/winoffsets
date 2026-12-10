"""Sync the update -> binary mapping from the Winbindex file index."""

from __future__ import annotations

import gzip
import json

import requests

from .config import Config
from .db import DB

INDEX_URL = "https://winbindex.m417z.com/data/by_filename_compressed/{name}.json.gz"
MACHINE_AMD64 = 0x8664
SHOWN = 10  # new updates named one by one; beyond that, their number


class NotIndexed(RuntimeError):
    pass


def fetch_index(module: str, session: requests.Session) -> dict:
    resp = session.get(INDEX_URL.format(name=module), timeout=120)
    if resp.status_code == 404:
        raise NotIndexed(f"{module} is not in the Winbindex index")
    resp.raise_for_status()
    return json.loads(gzip.decompress(resp.content))


def _build_and_ubr(text: str | None) -> tuple[int | None, int | None]:
    """'19044.3086' -> (19044, 3086)."""
    try:
        build, ubr = (text or "").split(".")[:2]
        return int(build), int(ubr)
    except ValueError:
        return None, None


def ingest(cfg: Config, db: DB, module: str, index: dict) -> tuple[int, int]:
    """Store one module's index. Returns how many binaries it lists, and in how many updates."""
    binaries = links = 0
    for sha256, entry in index.items():
        info = entry.get("fileInfo") or {}
        if info.get("machineType") != MACHINE_AMD64:
            continue
        version = (info.get("version") or "").split(" ")[0] or None
        file_build = int(version.split(".")[2]) if version and version.count(".") >= 3 else None
        db.upsert_binary(
            sha256, module, version,
            info.get("timestamp"), info.get("virtualSize"), info.get("size"),
        )
        binaries += 1
        for label, kbs in entry.get("windowsVersions", {}).items():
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
                db.link(db.upsert_update(line, ubr, kb, label, released), module, sha256)
                links += ubr is not None  # the first release of a version is not an update
    db.conn.commit()
    return binaries, links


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
        except (NotIndexed, requests.RequestException) as exc:
            log(f"  {module}: {exc}")
            continue
        had = count("SELECT COUNT(*) FROM binaries WHERE module = ?", module)
        binaries, links = ingest(cfg, db, module, index)
        new = count("SELECT COUNT(*) FROM binaries WHERE module = ?", module) - had
        new_binaries += new
        read += 1
        # Totals of the list as it is now: most of it was known. What is new is said apart.
        log(f"  {module:<{width}}  {binaries:>6,} {'binary' if binaries == 1 else 'binaries'} "
            f"in {links:>6,} {'update' if links == 1 else 'updates'}"
            + (f"  ({many(new, 'binary is', 'binaries are')} new)" if new else ""))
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
