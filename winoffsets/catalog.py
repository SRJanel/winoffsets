"""Microsoft sources for editions the Winbindex index does not cover.

Update lists come from the Windows Server release-history page; the update
packages themselves come from the Microsoft Update Catalog.
"""

from __future__ import annotations

import hashlib
import html as htmllib
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

import requests

from . import delta, msu
from .config import Config, Edition
from .db import DB, version_key
from .pe import PE
from .symsrv import NotAvailable, Store

HISTORY_URL = "https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info"
SEARCH_URL = "https://www.catalog.update.microsoft.com/Search.aspx"
DOWNLOAD_URL = "https://www.catalog.update.microsoft.com/DownloadDialog.aspx"
HEADERS = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}


@dataclass(frozen=True)
class Release:
    kb: str
    ubr: int
    released: str


def releases(build: int, session: requests.Session) -> list[Release]:
    """Every cumulative update listed for *build* on the release-history page."""
    html = session.get(HISTORY_URL, headers=HEADERS, timeout=60).text
    found: dict[str, Release] = {}
    for row in re.findall(r"<tr[^>]*>(.*?)</tr>", html, re.S):
        cells = [re.sub(r"<[^>]+>", "", c).strip()
                 for c in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)]
        text = " ".join(cells)
        version = re.search(rf"\b{build}\.(\d+)\b", text)
        kb = re.search(r"\bKB\d+\b", text)
        date = re.search(r"\b\d{4}-\d{2}-\d{2}\b", text)
        if version and kb and "hotpatch" not in text.lower():
            found.setdefault(kb.group(), Release(kb.group(), int(version.group(1)),
                                                 date.group() if date else ""))
    return sorted(found.values(), key=lambda r: r.ubr)


_MONTHS = ("january february march april may june july august september "
           "october november december").split()


def listed_releases(build: int, url: str, session: requests.Session) -> list[Release]:
    """Updates of *build* from a support.microsoft.com update-history page.

    Its entries read ``May 12, 2026—KB5087541 (OS Build 25398.2330)``.
    """
    html = session.get(url, headers=HEADERS, timeout=60).text
    text = htmllib.unescape(re.sub(r"<[^>]+>", " ", html))
    found: dict[str, Release] = {}
    for month, day, year, kb, builds in re.findall(
        r"([A-Z][a-z]+) (\d{1,2}), (\d{4})\W{1,12}(KB\d+) \(OS Builds? ([^)]*)\)", text
    ):
        ubr = re.search(rf"\b{build}\.(\d+)\b", builds)
        if ubr and month.lower() in _MONTHS:
            date = f"{year}-{_MONTHS.index(month.lower()) + 1:02d}-{int(day):02d}"
            found.setdefault(kb, Release(kb, int(ubr.group(1)), date))
    return sorted(found.values(), key=lambda r: r.ubr)


def package_url(kb: str, title_words: list[str], session: requests.Session) -> str:
    """Download URL of the x64 package for *kb* whose catalog title has all the words."""
    page = session.get(SEARCH_URL, params={"q": kb}, headers=HEADERS, timeout=60).text
    candidates, other_x64 = [], []
    for update_id, title in re.findall(
        r'goToDetails\("([a-f0-9-]+)"\)[^>]*>\s*(.*?)\s*</a>', page, re.S
    ):
        title = re.sub(r"\s+", " ", title).lower()
        if "x64" in title and all(w.lower() in title for w in title_words):
            candidates.append(update_id)
        elif "x64" in title and "cumulative update" in title and ".net" not in title:
            other_x64.append(update_id)
    # Some updates are published once, under the client name, for a shared line.
    candidates = candidates or other_x64
    if not candidates:
        raise LookupError(f"{kb}: no matching x64 package in the Update Catalog")
    body = {"updateIDs": '[{"size":0,"languages":"","uidInfo":"%s","updateID":"%s"}]'
            % (candidates[0], candidates[0])}
    page = session.post(DOWNLOAD_URL, data=body, headers=HEADERS, timeout=60).text
    links = re.findall(r"https?://[^\s'\"]+\.(?:msu|cab)", page)
    links = [u for u in links if kb.lower() in u.lower()] or links
    if not links:
        raise LookupError(f"{kb}: the Update Catalog returned no download link")
    return links[0]


def download(url: str, dest: Path, session: requests.Session, attempts: int = 5) -> None:
    """Download *url*, resuming where a dropped connection left off."""
    dest.unlink(missing_ok=True)
    for attempt in range(attempts):
        have = dest.stat().st_size if dest.exists() else 0
        headers = {**HEADERS, **({"Range": f"bytes={have}-"} if have else {})}
        try:
            with session.get(url, headers=headers, stream=True, timeout=300) as resp:
                resp.raise_for_status()
                if have and resp.status_code != 206:  # server ignored the range
                    have = 0
                with dest.open("ab" if have else "wb") as f:
                    for chunk in resp.iter_content(1 << 20):
                        f.write(chunk)
            return
        except requests.RequestException:
            if attempt == attempts - 1:
                raise


def shipped_version(
    component: str, stamped: str | None, known: str | None = None
) -> tuple[str, bool]:
    """Version to show for a file, and whether the downloaded copy is a later sibling.

    *component* is the version the package names, *stamped* the one in the
    downloaded copy, *known* the label already stored for that copy.
    """
    sibling = bool(stamped) and version_key(stamped) > version_key(component)
    label = component if sibling or not stamped else stamped
    if known and version_key(known) < version_key(label):
        label = known  # keep the earliest build known to carry this code
    return label, sibling


def _register(
    db: DB, store: Store, update_id: int, module: str, version: str, payload: bytes,
    hints: dict[str, int],
) -> str:
    """Identify one extracted file, fetch it from the symbol server, and record it.

    Whatever happens, the update keeps a record of the file: one that could
    not be had is listed as such. Without a record the update would show the
    file of an earlier update as if it did not replace it. A failure of the
    network is not an answer and is raised, so that the package is read again.
    """
    target = None
    if payload[:2] == b"MZ":
        try:
            target = (PE(payload).timestamp, len(payload), PE(payload).image_size)
        except ValueError:  # cut short
            pass
    elif (found := delta.target_of(payload)) is not None:
        timestamp, file_size = found
        target = (timestamp, file_size,
                  store.locate(module, timestamp, file_size, hints.get(module, 0)))
    if target is None:  # shipped, but which file it is cannot be told
        key = f"unreadable:{module}:{version}"
        db.upsert_binary(key, module, version, None, None, None)
        db.link(update_id, module, key, None, version)
        return "could not be read from the package"
    timestamp, file_size, image_size = target

    def missing(reason: str) -> str:
        key = f"unlocated:{module}:{timestamp:08x}:{file_size}"
        db.upsert_binary(key, module, version, timestamp, None, file_size)
        db.link(update_id, module, key, None, version)
        return reason

    if image_size is None:
        return missing("not on the symbol server")
    try:
        data = store.pe(module, timestamp, image_size).read_bytes()
        pe = PE(data)
    except NotAvailable as exc:
        return missing(str(exc))
    except ValueError:
        return missing("symbol server returned a damaged file")
    if (pe.machine, pe.timestamp) != (0x8664, timestamp):
        return missing("symbol server returned a different binary")
    hints[module] = image_size - ((file_size + 0xFFF) & ~0xFFF)
    sha256 = hashlib.sha256(data).hexdigest()
    # The symbol server files binaries by timestamp and image size, and builds
    # that differ only in their version resource share that key.  The copy it
    # returns can therefore be stamped with a later version than the package
    # ships; the package's component version is then the one to trust.  The
    # other way round (an older stamp) is an unchanged file in a rebuilt component.
    known = db.conn.execute(
        "SELECT version FROM binaries WHERE sha256 = ?", (sha256,)).fetchone()
    label, sibling = shipped_version(version, pe.file_version(), known and known[0])
    # The package says exactly which file it ships: a full file is that file,
    # a delta carries the hash of the file it produces.
    exact = payload == data if payload[:2] == b"MZ" else delta.produces(payload, data)
    db.upsert_binary(sha256, module, label, timestamp, image_size, len(data))
    proven = (not sibling) if exact is None else exact
    db.conn.execute(
        "UPDATE binaries SET verified = MIN(COALESCE(verified, 1), ?) WHERE sha256 = ?",
        (int(proven), sha256),
    )
    db.link(update_id, module, sha256, exact, version)
    return "ok"


def _listed(db: DB, edition: Edition, session: requests.Session, log) -> list[Release]:
    """The updates Microsoft lists for *edition*, less those the index gave with their files.

    The whole list is kept: it is what tells which updates of a client version
    are updates of this Server version too.
    """
    if edition.history_url:
        found = listed_releases(edition.build, edition.history_url, session)
    else:
        found = releases(edition.build, session)
    log(f"  {edition.name}: {len(found)} updates listed")
    db.conn.executemany("INSERT OR IGNORE INTO listed (label, kb) VALUES (?, ?)",
                        [(edition.label, r.kb) for r in found])
    db.conn.commit()
    indexed = {r[0] for r in db.conn.execute(
        "SELECT u.kb FROM updates u WHERE u.line = ? AND u.label != ? "
        "AND EXISTS (SELECT 1 FROM update_files f WHERE f.update_id = u.id)",
        (edition.line, edition.label))}
    return [r for r in found if r.kb not in indexed]  # the index already has those


def _sync_edition(cfg: Config, db: DB, edition: Edition, log, only: set[str] | None = None,
                  found: list[Release] | None = None) -> None:
    session = requests.Session()
    store = Store(cfg.cache_dir, cfg.cache_limit_gb)
    work = cfg.cache_dir / ".packages"
    hints: dict[str, int] = {}
    modules = set(cfg.modules)
    if found is None:
        found = _listed(db, edition, session, log)
    if only is not None:
        found = [r for r in found if r.kb in only]
    need_read = 0
    for r in found:
        uid = db.upsert_update(edition.line, r.ubr, r.kb, edition.label, r.released)
        scanned = {row[0] for row in db.conn.execute(
            "SELECT module FROM package_scans WHERE update_id = ?", (uid,))}
        if modules - scanned:
            need_read += 1
    if need_read:
        log(f"  {edition.name}: {need_read} to read from packages")
    failed = 0
    for release in found:
        update_id = db.upsert_update(
            edition.line, release.ubr, release.kb, edition.label, release.released
        )
        scanned = {r[0] for r in db.conn.execute(
            "SELECT module FROM package_scans WHERE update_id = ?", (update_id,))}
        todo = modules - scanned
        if not todo:
            continue
        if shutil.which("7z") is None:  # before a package of up to 2 GB is downloaded for nothing
            log(f"  {edition.name}: 7z is not installed, the update packages are not read")
            db.conn.rollback()  # nothing was learnt of this update: it is not listed yet
            return
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir(parents=True)
        try:
            package = work / f"{release.kb}.msu"
            download(package_url(release.kb, [edition.catalog_title], session), package, session)
            files = msu.module_files(package, work, todo)
        except Exception as exc:  # one bad package must not stop the others
            log(f"  {release.kb}: {type(exc).__name__}: {exc}")
            db.conn.commit()
            failed += 1
            if failed == 3:
                # A package that cannot be read is read again at the next run. When
                # they all fail (a 7z too old for a new format), stop downloading them.
                log(f"  {edition.name}: three packages in a row could not be read, "
                    "the others are left for a later run")
                return
            continue
        finally:
            shutil.rmtree(work, ignore_errors=True)
        failed = 0
        problems = []
        try:
            for module, (version, payload) in sorted(files.items()):
                outcome = _register(db, store, update_id, module, version, payload, hints)
                if outcome != "ok":
                    problems.append(f"{module} {outcome}")
        except (NotAvailable, OSError) as exc:  # no answer: the package is read again next time
            db.conn.rollback()
            log(f"  {release.kb}: {exc}")
            continue
        db.conn.executemany(
            "INSERT OR IGNORE INTO package_scans (update_id, module) VALUES (?, ?)",
            [(update_id, m) for m in todo],
        )
        db.conn.commit()
        store.trim()
        note = f" ({'; '.join(problems)})" if problems else ""
        log(f"  {release.kb} .{release.ubr}: {len(files)} of {len(todo)} modules{note}")


def listing(cfg: Config, db: DB, log=print) -> dict[str, list[Release]]:
    """List the updates of the editions configured with ``catalog_title``, without reading any.

    ``sync`` can be told which packages to read, and what tells it is chosen
    among the updates of the database. One released since the last run is only
    on Microsoft's page: it is added here, unread, so that it can be chosen.
    The lists are returned by edition label, for ``sync`` to work from.
    """
    listed: dict[str, list[Release]] = {}
    for edition in cfg.editions:
        if not edition.catalog_title:
            continue
        try:
            found = _listed(db, edition, requests.Session(), log)
        except requests.RequestException as exc:
            log(f"  {edition.name}: {exc}")
            continue
        for release in found:
            db.upsert_update(edition.line, release.ubr, release.kb, edition.label, release.released)
        db.conn.commit()
        listed[edition.label] = found
    return listed


def sync(cfg: Config, db: DB, log=print, only: dict[int, set[str]] | None = None,
         listed: dict[str, list[Release]] | None = None) -> None:
    """Index editions that are configured with ``catalog_title``.

    *only* maps a build line to the KBs wanted: other packages are left unread.
    *listed* is what ``listing`` returned, when it was called first: the pages
    are not fetched a second time.
    """
    for edition in cfg.editions:
        if not edition.catalog_title or (only is not None and edition.line not in only):
            continue
        if listed is not None and edition.label not in listed:
            continue  # its page could not be fetched, and that was said
        try:
            _sync_edition(cfg, db, edition, log, None if only is None else only[edition.line],
                          None if listed is None else listed[edition.label])
        except requests.RequestException as exc:
            log(f"  {edition.name}: {exc}")
