"""Bring the database up to date: everything, or only the updates asked for."""

from __future__ import annotations

from typing import Callable

from . import browse, catalog, index, media, resolve
from .config import Config
from .db import DB


def everything(cfg: Config, db: DB, *, retry: bool = False, workers: int = 6,
               resolve_offsets: bool = True, log=print) -> dict[str, int]:
    """Index every update and resolve every binary that needs it."""
    index.sync(cfg, db, log=log)
    catalog.sync(cfg, db, log=log)
    media.sync(cfg, db, log=log)
    if not resolve_offsets:
        return {}
    tally = resolve.resolve_all(cfg, db, retry=retry, workers=workers, log=log)
    resolve.fill_versions(cfg, db, log=log)
    return tally


def some(cfg: Config, db: DB, pick: Callable[[list[browse.Update]], list[browse.Update]], *,
         refresh_index: bool = True, retry: bool = False, workers: int = 6,
         log=print) -> tuple[list[browse.Update], dict[str, int]]:
    """Resolve only the updates *pick* selects from the list of all updates.

    The index is small and is refreshed whole, and the Server versions are
    listed again: an update released since the last run is then known before
    *pick* chooses. With *refresh_index* off, only modules that were never
    indexed (just added to offsets.toml) are fetched.
    Binaries and PDBs are downloaded for the chosen updates alone.
    """
    listed = None
    if refresh_index:
        index.sync(cfg, db, log=log)
        listed = catalog.listing(cfg, db, log=log)
    else:
        known = {r[0] for r in db.conn.execute("SELECT DISTINCT module FROM binaries")}
        new = [m for m in cfg.modules if m not in known]
        if new:
            index.sync(cfg, db, log=log, modules=new)
    chosen = pick(browse.list_updates(cfg, db))
    wanted: dict[int, set[str]] = {}
    for u in chosen:
        wanted.setdefault(u.line, set()).update(kb.strip() for kb in u.kb.split(","))
    # Reads a package only if a module is unread.
    catalog.sync(cfg, db, log=log, only=wanted, listed=listed)
    # The installation media is only worth reading (it may be a 5 GB download)
    # when a chosen update still has no file for some module.
    lacking = {u.label for u in chosen
               if any(not v.sha256 for v in browse.details(cfg, db, u))}
    media.sync(cfg, db, log=log, labels=lacking)
    shas = browse.binaries_of(cfg, db, chosen)
    tally = resolve.resolve_all(cfg, db, retry=retry, workers=workers, log=log, only=shas)
    return chosen, tally


def incomplete(cfg: Config, db: DB, update: browse.Update) -> bool:
    """Whether resolving *update* could add something to what is stored."""
    edition = cfg.edition(update.label)
    looked_up = {r[0] for r in db.conn.execute(
        "SELECT module FROM package_scans WHERE update_id = ?", (update.id,))}
    indexed = {r[0] for r in db.conn.execute("SELECT DISTINCT module FROM binaries")}
    for view in browse.details(cfg, db, update):
        if view.state == "new" or view.stale:
            return True
        if not view.sha256:  # no file: was this module ever looked for?
            if view.module not in indexed:
                return True
            from_package = edition and (edition.catalog_title if update.ubr is not None
                                        else edition.media)
            if from_package and view.module not in looked_up:
                return True
    return False
