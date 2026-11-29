"""Sync the update -> binary mapping from the Winbindex file index."""

from __future__ import annotations

import gzip
import json

import requests

from .config import Config
from .db import DB

INDEX_URL = "https://winbindex.m417z.com/data/by_filename_compressed/{name}.json.gz"
MACHINE_AMD64 = 0x8664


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
    """Store one module's index. Returns (binaries, update links) seen."""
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
                links += 1
    db.conn.commit()
    return binaries, links


def sync(cfg: Config, db: DB, log=print, modules: list[str] | None = None) -> None:
    """Refresh the index of every tracked module, or only of *modules*."""
    session = requests.Session()
    for module in (cfg.modules if modules is None else modules):
        try:
            index = fetch_index(module, session)
        except (NotIndexed, requests.RequestException) as exc:
            log(f"  {module}: {exc}")
            continue
        binaries, links = ingest(cfg, db, module, index)
        log(f"  {module}: {binaries} binaries in {links} update listings")
