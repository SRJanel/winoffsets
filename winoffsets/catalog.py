"""Microsoft sources for editions the Winbindex index does not cover.

Update lists come from the Windows Server release-history page; the update
packages themselves come from the Microsoft Update Catalog.
"""

from __future__ import annotations

import hashlib
import html as htmllib
import re
import shutil
import time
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

# Why a file of a package has no values, as recorded with it and shown under its name.
UNREADABLE = "in the update package in a form this tool could not read"
NEEDS_MS_DELTA = ("in the update package in a form that is read with the ms-delta program, "
                  "which was not installed")


@dataclass(frozen=True)
class Release:
    kb: str
    ubr: int
    released: str


def _page(resp) -> str:
    """The text of a page, or the error it is: a refusal is not a page that lists nothing."""
    resp.raise_for_status()
    return resp.text


def releases(build: int, session: requests.Session) -> list[Release]:
    """Every cumulative update listed for *build* on the release-history page."""
    html = _page(session.get(HISTORY_URL, headers=HEADERS, timeout=60))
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
    html = _page(session.get(url, headers=HEADERS, timeout=60))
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
    page = _page(session.get(SEARCH_URL, params={"q": kb}, headers=HEADERS, timeout=60))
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
    page = _page(session.post(DOWNLOAD_URL, data=body, headers=HEADERS, timeout=60))
    links = re.findall(r"https?://[^\s'\"]+\.(?:msu|cab)", page)
    links = [u for u in links if kb.lower() in u.lower()] or links
    if not links:
        raise LookupError(f"{kb}: the Update Catalog returned no download link")
    return sorted(links, key=lambda u: not u.startswith("https://"))[0]  # https when there is one


def named_sha1(url: str) -> str | None:
    """The SHA-1 of a package, which the Update Catalog writes at the end of its file name."""
    found = re.search(r"_([0-9a-f]{40})\.(?:msu|cab)$", url.lower())
    return found.group(1) if found else None


def check(package: Path, url: str) -> None:
    """Refuse a downloaded package that is not the file the Update Catalog names.

    The address comes from the Catalog over https and carries the SHA-1 of the
    file: one that was cut short or changed on the way has another. An address
    without it is trusted only over https.
    """
    expected = named_sha1(url)
    if expected is None:
        if not url.startswith("https://"):
            raise OSError("the package is offered without https and without a checksum: not used")
        return
    digest = hashlib.sha1()
    with package.open("rb") as f:
        while chunk := f.read(1 << 20):
            digest.update(chunk)
    if digest.hexdigest() != expected:
        raise OSError("the downloaded package is not the file the Update Catalog names "
                      f"(SHA-1 {digest.hexdigest()}, expected {expected})")


def download(url: str, dest: Path, session: requests.Session, attempts: int = 5,
             progress=None) -> None:
    """Download *url*, resuming where a dropped connection left off.

    *progress* is called as the file arrives, with the bytes had so far and
    the size of the whole file (0 when the server does not say it).
    """
    dest.unlink(missing_ok=True)
    for attempt in range(attempts):
        have = dest.stat().st_size if dest.exists() else 0
        headers = {**HEADERS, **({"Range": f"bytes={have}-"} if have else {})}
        try:
            with session.get(url, headers=headers, stream=True, timeout=300) as resp:
                resp.raise_for_status()
                if have and resp.status_code != 206:  # server ignored the range
                    have = 0
                left = int(resp.headers.get("Content-Length") or 0)
                total = have + left if left else 0
                with dest.open("ab" if have else "wb") as f:
                    if progress:
                        progress(have, total)
                    for chunk in resp.iter_content(1 << 20):
                        f.write(chunk)
                        have += len(chunk)
                        if progress:
                            progress(have, total)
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
    hints: dict[str, int], tick=None,
) -> str:
    """Identify one extracted file, fetch it from the symbol server, and record it.

    Returns "new" for a file the database did not have, "known" for one an
    earlier update already brought, or else what went wrong, in words.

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
                  store.locate(module, timestamp, file_size, hints.get(module, 0), tick))
    if target is None:  # shipped, but which file it is cannot be told
        key = f"unreadable:{module}:{version}"
        db.upsert_binary(key, module, version, None, None, None)
        # Said with the file from then on. When the program that reads this form was
        # missing, `update --retry` reads the package again once it is installed.
        why = NEEDS_MS_DELTA if not payload and msu._ms_delta() is None else UNREADABLE
        db.conn.execute("UPDATE binaries SET detail = ? WHERE sha256 = ?", (why, key))
        db.link(update_id, module, key, None, version)
        return "could not be read from the package"
    return _record(db, store, update_id, module, version, target, payload, hints)


def _record(
    db: DB, store: Store, update_id: int, module: str, version: str,
    target: tuple[int, int, int | None], payload: bytes | None, hints: dict[str, int],
) -> str:
    """Fetch an identified file from the symbol server and record it for the update.

    *target* is its timestamp, its size on disk and its size in memory (None
    when the symbol server has no file for the first two). *payload* is what
    the package holds of it, or None when the package is not at hand: whether
    the copy of the symbol server is the very file is then not known.
    """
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
    exact = None if payload is None else (
        payload == data if payload[:2] == b"MZ" else delta.produces(payload, data))
    db.upsert_binary(sha256, module, label, timestamp, image_size, len(data))
    proven = (not sibling) if exact is None else exact
    db.conn.execute(
        "UPDATE binaries SET verified = MIN(COALESCE(verified, 1), ?) WHERE sha256 = ?",
        (int(proven), sha256),
    )
    db.link(update_id, module, sha256, exact, version)
    return "known" if known else "new"


def _forget_unused(db: DB) -> None:
    """Drop the records of files that could not be had, once no update needs them."""
    db.conn.execute(
        "DELETE FROM binaries WHERE (sha256 LIKE 'unreadable:%' OR sha256 LIKE 'unlocated:%') "
        "AND NOT EXISTS (SELECT 1 FROM update_files f WHERE f.sha256 = binaries.sha256)")


def _forget_superseded(db: DB, edition: Edition) -> None:
    """Drop what a package could not give of an update, once the index names the file.

    Microsoft lists an update a day or more before the index has it. Read from
    its package in between, an update that a client version gets as well is
    then known twice, and a file the package did not give is one the index has.
    """
    db.conn.execute(
        "DELETE FROM update_files WHERE (sha256 LIKE 'unreadable:%' OR sha256 LIKE 'unlocated:%') "
        "AND EXISTS (SELECT 1 FROM updates mine JOIN updates theirs ON theirs.line = mine.line "
        "AND theirs.kb = mine.kb AND theirs.label != mine.label "
        "JOIN update_files named ON named.update_id = theirs.id "
        "WHERE mine.id = update_files.update_id AND mine.line = ? AND mine.label = ? "
        "AND mine.kb != 'BASE' AND named.module = update_files.module "
        "AND named.sha256 NOT LIKE 'unreadable:%' AND named.sha256 NOT LIKE 'unlocated:%')",
        (edition.line, edition.label))
    _forget_unused(db)
    db.conn.commit()


def _read_again(db: DB, update_id: int) -> set[str]:
    """The modules of an update worth reading from its package once more.

    Those the package held in a form that is read with the ms-delta program,
    at a time it was not installed, now that it is.
    """
    if msu._ms_delta() is None:
        return set()
    return {r[0] for r in db.conn.execute(
        "SELECT f.module FROM update_files f JOIN binaries b ON b.sha256 = f.sha256 "
        "WHERE f.update_id = ? AND f.sha256 LIKE 'unreadable:%' AND b.detail LIKE '%ms-delta%'",
        (update_id,))}


def _relocate(db: DB, store: Store, edition: Edition, log, only: set[str] | None) -> None:
    """Look again for the files of this version's updates that the symbol server did not have.

    What a package said of such a file was kept: its timestamp and its size.
    The package is not needed to ask the symbol server again.
    """
    rows = [r for r in db.conn.execute(
        "SELECT u.id, u.kb, u.ubr, f.module, f.shipped_version, b.sha256, b.timestamp, "
        "b.file_size FROM update_files f JOIN updates u ON u.id = f.update_id "
        "JOIN binaries b ON b.sha256 = f.sha256 WHERE u.line = ? AND u.label = ? "
        "AND f.sha256 LIKE 'unlocated:%' AND b.timestamp IS NOT NULL AND b.file_size IS NOT NULL "
        "ORDER BY u.ubr, f.module", (edition.line, edition.label))
        if only is None or r["kb"] in only]
    if not rows:
        return
    log(f"  {edition.name}: looking again for {_count(len(rows), 'file', 'files')} "
        "the symbol server did not have...")
    hints = _gaps(db, edition)
    for row in rows:
        name = f"{row['kb']} ({edition.build}.{row['ubr']})"
        try:
            image_size = store.locate(row["module"], row["timestamp"], row["file_size"],
                                      hints.get(row["module"], 0))
            if image_size is None:
                log(f"  {name}: {row['module']} is still not on the symbol server")
                continue
            outcome = _record(db, store, row["id"], row["module"], row["shipped_version"],
                              (row["timestamp"], row["file_size"], image_size), None, hints)
        except (NotAvailable, OSError) as exc:  # no answer: nothing was learnt
            db.conn.rollback()
            log(f"  {name}: {exc}")
            return
        _forget_unused(db)
        db.conn.commit()
        found = outcome in ("new", "known")
        log(f"  {name}: {row['module']} " + ("found: its offsets are read next" if found
                                             else outcome))


SAY_EVERY = 10  # seconds between two lines on how far a long step is


def _downloading(log, name: str):
    """What `download` calls to say the size of a package, then how far it is."""
    said: float | None = None

    def progress(have: int, total: int) -> None:
        nonlocal said
        now = time.monotonic()
        size = f"{total / 1e6:,.0f} MB" if total else ""
        if said is None:
            log(f"  {name}: downloading the package{f' ({size})' if size else ''}...")
        elif now - said >= SAY_EVERY and have != total:
            log(f"  {name}: {have / 1e6:,.0f}{f' of {size}' if size else ' MB'} downloaded")
        else:
            return
        said = now

    return progress


def _gaps(db: DB, edition: Edition) -> dict[str, int]:
    """How much larger in memory than on disk the newest known file of each module is.

    A package gives the size on disk of a file, and the symbol server files it
    under its size in memory. The difference hardly changes from one update to
    the next, and is several MB for a kernel: the search starts from it.
    """
    gaps: dict[str, int] = {}
    for module, image_size, file_size in db.conn.execute(
        "SELECT b.module, b.image_size, b.file_size FROM binaries b "
        "JOIN update_files f ON f.sha256 = b.sha256 JOIN updates u ON u.id = f.update_id "
        "WHERE u.line = ? AND b.image_size IS NOT NULL AND b.file_size IS NOT NULL "
        "ORDER BY u.label = ?, u.released, u.ubr",  # the last one stays: this version's newest
        (edition.line, edition.label),
    ):
        gaps[module] = image_size - ((file_size + 0xFFF) & ~0xFFF)
    return gaps


def _count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def _listed(db: DB, edition: Edition, session: requests.Session, log) -> list[Release]:
    """The updates Microsoft lists for *edition*, less those the index gave with their files.

    The whole list is kept: it is what tells which updates of a client version
    are updates of this Server version too.
    """
    if edition.history_url:
        found = listed_releases(edition.build, edition.history_url, session)
    else:
        found = releases(edition.build, session)
    db.conn.executemany("INSERT OR IGNORE INTO listed (label, kb) VALUES (?, ?)",
                        [(edition.label, r.kb) for r in found])
    db.conn.commit()
    indexed = {r[0] for r in db.conn.execute(
        "SELECT u.kb FROM updates u WHERE u.line = ? AND u.label != ? "
        "AND EXISTS (SELECT 1 FROM update_files f WHERE f.update_id = u.id)",
        (edition.line, edition.label))}
    own = [r for r in found if r.kb not in indexed]  # the index already has the others
    known = {r[0] for r in db.conn.execute(
        "SELECT kb FROM updates WHERE line = ?", (edition.line,))}
    new = sum(r.kb not in known for r in found)
    shared = len(found) - len(own)
    log(f"  {edition.name}: {_count(len(found), 'update', 'updates')} on Microsoft's list"
        + (f", {shared} shared with Windows 10/11" if shared else "")
        + (f", {new} new" if new else ", none new"))
    return own


def _sync_edition(cfg: Config, db: DB, edition: Edition, log, only: set[str] | None = None,
                  found: list[Release] | None = None, retry: bool = False) -> None:
    session = requests.Session()
    store = Store(cfg.cache_dir, cfg.cache_limit_gb)
    work = cfg.cache_dir / ".packages"
    hints = _gaps(db, edition)
    modules = set(cfg.modules)
    _forget_superseded(db, edition)
    if found is None:
        found = _listed(db, edition, session, log)
    if only is not None:
        found = [r for r in found if r.kb in only]
    if retry:
        _relocate(db, store, edition, log, only)

    def unread(update_id: int) -> set[str]:
        """The modules still to look for in the package of an update."""
        scanned = {row[0] for row in db.conn.execute(
            "SELECT module FROM package_scans WHERE update_id = ?", (update_id,))}
        return (modules - scanned) | (_read_again(db, update_id) if retry else set())

    need_read = 0
    for r in found:
        uid = db.upsert_update(edition.line, r.ubr, r.kb, edition.label, r.released)
        if unread(uid):
            need_read += 1
    if need_read:
        log(f"  {edition.name}: " + ("1 update to read from its package" if need_read == 1
                                    else f"{need_read} updates to read from their packages"))
    failed = 0
    for release in found:
        update_id = db.upsert_update(
            edition.line, release.ubr, release.kb, edition.label, release.released
        )
        todo = unread(update_id)
        if not todo:
            continue
        if shutil.which("7z") is None:  # before a package of up to 2 GB is downloaded for nothing
            log(f"  {edition.name}: 7z is not installed, the update packages are not read")
            db.conn.rollback()  # nothing was learnt of this update: it is not listed yet
            return
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir(parents=True)
        # A package is hundreds of MB, and its files are then looked for one by one:
        # each step is said, for none of them to look like the program stopped.
        name = f"{release.kb} ({edition.build}.{release.ubr})"
        try:
            package = work / f"{release.kb}.msu"
            log(f"  {name}: looking for its package in the Microsoft Update Catalog...")
            url = package_url(release.kb, [edition.catalog_title], session)
            download(url, package, session, progress=_downloading(log, name))
            check(package, url)
            log(f"  {name}: unpacking the package...")
            files = msu.module_files(package, work, todo)
        except Exception as exc:  # one bad package must not stop the others
            log(f"  {name}: {type(exc).__name__}: {exc}")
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
        new = known = 0
        if files:
            # The package says which files the update installs, mostly as differences
            # from earlier ones: the files themselves are had from the symbol server.
            log(f"  {name}: getting {_count(len(files), 'file', 'files')} "
                "from Microsoft's symbol server...")
        said = time.monotonic()
        done, module = 0, ""

        def tick() -> None:  # before each file, and as the search for one goes on
            nonlocal said
            if time.monotonic() - said >= SAY_EVERY:
                said = time.monotonic()
                log(f"  {name}: {done} of {len(files)} files done, looking for {module}")

        try:
            for done, (module, (version, payload)) in enumerate(sorted(files.items())):
                tick()
                outcome = _register(db, store, update_id, module, version, payload, hints, tick)
                if outcome == "new":
                    new += 1
                elif outcome == "known":
                    known += 1
                else:
                    problems.append(f"{module} {outcome}")
        except (NotAvailable, OSError) as exc:  # no answer: the package is read again next time
            db.conn.rollback()
            log(f"  {name}: {exc}")
            continue
        db.conn.executemany(
            "INSERT OR IGNORE INTO package_scans (update_id, module) VALUES (?, ?)",
            [(update_id, m) for m in todo],
        )
        _forget_unused(db)  # a file read at last no longer needs the record of its absence
        db.conn.commit()
        store.trim()
        # New binaries are the ones whose offsets are still to be read. A file the
        # update leaves as an earlier update had it is known, with its offsets.
        counts = ", ".join(c for c in (new and _count(new, "new binary", "new binaries"),
                                       known and f"{known} already known") if c)
        note = (f": {counts}" if counts else "") + (f" ({'; '.join(problems)})" if problems else "")
        log(f"  {name}: {len(files)} of {len(todo)} modules found{note}")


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
         listed: dict[str, list[Release]] | None = None, retry: bool = False) -> None:
    """Index editions that are configured with ``catalog_title``.

    *only* maps a build line to the KBs wanted: other packages are left unread.
    *listed* is what ``listing`` returned, when it was called first: the pages
    are not fetched a second time. With *retry*, the files that could not be
    had are looked for again: on the symbol server those it did not have, in
    their package those that needed a program that was not installed.
    """
    for edition in cfg.editions:
        if not edition.catalog_title or (only is not None and edition.line not in only):
            continue
        if listed is not None and edition.label not in listed:
            continue  # its page could not be fetched, and that was said
        try:
            _sync_edition(cfg, db, edition, log, None if only is None else only[edition.line],
                          None if listed is None else listed[edition.label], retry)
        except requests.RequestException as exc:
            log(f"  {edition.name}: {exc}")
