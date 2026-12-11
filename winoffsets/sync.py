"""Bring the database up to date: everything, or only the updates asked for."""

from __future__ import annotations

from typing import Callable

from . import browse, catalog, index, media, resolve
from .config import Config
from .db import DB


# What an update reads first, from where, and what the numbers on its lines are. It is
# said with the lines, for nobody to have to look it up: one message, its first line
# the title (all the TUI shows of it).
INDEX = """\
Windows 10 and 11: reading which updates exist and which files they install...
  Source: Winbindex (winbindex.m417z.com), a public index of the files in the updates of
  Windows 10 and 11. Its list is read for each of the {files} files tracked in offsets.toml.
  A line gives, for one file, how many builds of it Winbindex lists (a "binary" is one
  build of a file) and how many updates install one of them. These are the totals of
  the index: what this run adds to the database is said beside them and at the end."""
NO_SERVERS = """
  Windows Server is not in Winbindex: its updates are read next, from Microsoft."""
SERVERS = """\
Windows Server: reading which updates exist...
  Source: the list Microsoft publishes of the updates of each Server version
  (learn.microsoft.com, "Windows Server release information").
  An update on that list that Windows 10 or 11 got as well is known from Winbindex, with
  its files: "shared with Windows 10/11" counts those. An update made for the Server
  version alone is read from its package, downloaded from the Microsoft Update Catalog:
  its files are not known before that. "new" is an update the database did not have."""


def _intro(cfg: Config, log) -> bool:
    """Say what the index is. Returns whether Windows Server versions are to be listed too."""
    servers = any(e.catalog_title for e in cfg.editions)
    log(INDEX.format(files=len(cfg.modules)) + (NO_SERVERS if servers else ""))
    return servers


def everything(cfg: Config, db: DB, *, retry: bool = False, workers: int = 6,
               resolve_offsets: bool = True, log=print) -> dict[str, int]:
    """Index every update and resolve every binary that needs it."""
    servers = _intro(cfg, log)
    index.sync(cfg, db, log=log)
    if servers:
        log(SERVERS)
    catalog.sync(cfg, db, log=log, retry=retry)
    media.sync(cfg, db, log=log)
    if not resolve_offsets:
        return {}
    tally = resolve.resolve_all(cfg, db, retry=retry, workers=workers, log=log)
    resolve.fill_versions(cfg, db, log=log)
    return tally


def some(cfg: Config, db: DB, pick: Callable[[list[browse.Update]], list[browse.Update]], *,
         refresh_index: bool = True, retry: bool = False, workers: int = 6,
         resolve_offsets: bool = True, log=print) -> tuple[list[browse.Update], dict[str, int]]:
    """Resolve only the updates *pick* selects from the list of all updates.

    The index is small and is refreshed whole, and the Server versions are
    listed again: an update released since the last run is then known before
    *pick* chooses. With *refresh_index* off, only modules that were never
    indexed (just added to offsets.toml) are fetched.
    Binaries and PDBs are downloaded for the chosen updates alone, and not at
    all with *resolve_offsets* off: the updates are then listed with their
    files, and their offsets are left for a later run.
    """
    listed = None
    if refresh_index:
        servers = _intro(cfg, log)
        index.sync(cfg, db, log=log)
        if servers:
            log(SERVERS)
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
    catalog.sync(cfg, db, log=log, only=wanted, listed=listed, retry=retry)
    # The installation media is only worth reading (it may be a 5 GB download)
    # when a chosen update still has no file for some module.
    lacking = {u.label for u in chosen
               if any(not v.sha256 for v in browse.details(cfg, db, u))}
    media.sync(cfg, db, log=log, labels=lacking)
    if not resolve_offsets:
        return chosen, {}
    shas = browse.binaries_of(cfg, db, chosen)
    tally = resolve.resolve_all(cfg, db, retry=retry, workers=workers, log=log, only=shas)
    # The index lists the newest files without their version: it is read from the files.
    resolve.fill_versions(cfg, db, log=log, only=shas)
    return chosen, tally


def incomplete(cfg: Config, db: DB, update: browse.Update) -> bool:
    """Whether resolving *update* could add something to what is stored."""
    edition = cfg.edition(update.label)
    looked_up = {r[0] for r in db.conn.execute(
        "SELECT module FROM package_scans WHERE update_id = ?", (update.id,))}
    indexed = {r[0] for r in db.conn.execute("SELECT DISTINCT module FROM binaries")}
    for view in browse.details(cfg, db, update):
        if view.state in ("new", "error") or view.stale:  # an error is tried again
            return True
        if not view.sha256:  # no file: was this module ever looked for?
            if view.module not in indexed:
                return True
            from_package = edition and (edition.catalog_title if update.ubr is not None
                                        else edition.media)
            if from_package and view.module not in looked_up:
                return True
    return False
