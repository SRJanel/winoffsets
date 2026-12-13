"""SQLite storage: updates, the binaries they ship, and resolved offsets."""

from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS updates (
    id       INTEGER PRIMARY KEY,
    line     INTEGER NOT NULL,          -- build number carried by the binaries
    ubr      INTEGER,                   -- NULL for BASE (release media)
    kb       TEXT NOT NULL,             -- 'BASE' for release media
    label    TEXT NOT NULL,             -- Winbindex version label
    released TEXT,
    UNIQUE (line, kb, label)
);
CREATE TABLE IF NOT EXISTS binaries (
    sha256      TEXT PRIMARY KEY,
    module      TEXT NOT NULL,
    version     TEXT,
    timestamp   INTEGER,
    image_size  INTEGER,
    file_size   INTEGER,
    pdb_name    TEXT,
    pdb_guid    TEXT,
    pdb_age     INTEGER,
    verified    INTEGER,                      -- 1: downloaded PE is byte-identical to the index
    state       TEXT NOT NULL DEFAULT 'new',  -- new | ok | unavailable | no_pdb | error
    detail      TEXT,
    digest      TEXT                          -- offsets.toml module digest used to resolve
);
CREATE TABLE IF NOT EXISTS update_files (
    update_id INTEGER NOT NULL REFERENCES updates(id),
    module    TEXT NOT NULL,
    sha256    TEXT NOT NULL REFERENCES binaries(sha256),
    PRIMARY KEY (update_id, module)
);
CREATE TABLE IF NOT EXISTS offsets (
    sha256 TEXT NOT NULL REFERENCES binaries(sha256),
    name   TEXT NOT NULL,
    kind   TEXT NOT NULL,     -- symbol | field
    value  INTEGER NOT NULL,
    bits   TEXT,              -- 'position:length' for bitfields
    source TEXT NOT NULL,     -- pdb | scan
    PRIMARY KEY (sha256, name)
);
CREATE TABLE IF NOT EXISTS package_scans (   -- update packages already searched for a module
    update_id INTEGER NOT NULL REFERENCES updates(id),
    module    TEXT NOT NULL,
    PRIMARY KEY (update_id, module)
);
CREATE TABLE IF NOT EXISTS listed (          -- the updates Microsoft lists for a Server version
    label TEXT NOT NULL,                     -- label of that version
    kb    TEXT NOT NULL,
    PRIMARY KEY (label, kb)
);
CREATE INDEX IF NOT EXISTS idx_updates_line ON updates(line, ubr);
CREATE INDEX IF NOT EXISTS idx_files_module ON update_files(module);
"""


def version_key(version: str | None) -> tuple[int, ...]:
    """'10.0.19041.3086' -> (10, 0, 19041, 3086); unknown versions sort first."""
    try:
        return tuple(int(p) for p in (version or "").split("."))
    except ValueError:
        return ()


class DB:
    def __init__(self, path: Path) -> None:
        self.readonly = False
        self.conn = sqlite3.connect(str(path))
        try:
            self._prepare()
        except sqlite3.OperationalError as exc:
            # A database that cannot be written (a folder of another user, a read-only
            # medium) can still be read: as it is, without the files SQLite keeps beside it.
            self.conn.close()
            refused = getattr(exc, "sqlite_errorname", "").startswith(
                ("SQLITE_READONLY", "SQLITE_CANTOPEN"))
            if not refused or not path.is_file():
                raise
            self.conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
            self.conn.execute("SELECT COUNT(*) FROM updates")  # raises if it is not ours
            self.readonly = True
        self.conn.row_factory = sqlite3.Row

    def _prepare(self) -> None:
        self.conn.execute("PRAGMA journal_mode=WAL")  # browse while an update runs
        self.conn.executescript(SCHEMA)
        columns = {r[1] for r in self.conn.execute("PRAGMA table_info(update_files)")}
        if "exact" not in columns:
            # 1/0: the resolved copy is / is not byte-identical to this update's
            # file, proven by the hash in the update package.  NULL: not known.
            self.conn.execute("ALTER TABLE update_files ADD COLUMN exact INTEGER")
        if "shipped_version" not in columns:
            # Version the update package names for the file, when read from a package.
            self.conn.execute("ALTER TABLE update_files ADD COLUMN shipped_version TEXT")
        if "listed_ubr" not in {r[1] for r in self.conn.execute("PRAGMA table_info(updates)")}:
            # The number its list gives an update that took the higher one of its files
            # (see renumber).  NULL: the update has the number of its list.
            self.conn.execute("ALTER TABLE updates ADD COLUMN listed_ubr INTEGER")
        if self.conn.execute("PRAGMA user_version").fetchone()[0] < 1:
            # Until then a file whose PDB was missing was stored as resolved when a byte
            # pattern was tried on it: it looked complete, and was never asked for again.
            with self.conn:
                self.conn.execute(
                    "UPDATE binaries SET state = 'no_pdb', detail = 'PDB not on the symbol server' "
                    "WHERE state = 'ok' AND detail LIKE 'no PDB (%'")
                # And a file the index listed without its timestamp and size stayed "not
                # available" after the index got them: it is one to resolve.
                self.conn.execute(
                    "UPDATE binaries SET state = 'new', detail = NULL, digest = NULL "
                    "WHERE state = 'unavailable' AND detail = 'index has no timestamp/image size' "
                    "AND timestamp IS NOT NULL AND image_size IS NOT NULL")
                self.conn.execute("PRAGMA user_version = 1")

    def close(self) -> None:
        if not self.readonly:
            try:
                # What was written goes into the file itself. Left to SQLite it stays in the
                # file beside it (-wal) for as long as another program has the database
                # open: a copy or a commit of the database would then be one of before.
                self.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
        self.conn.close()

    # ── index sync ────────────────────────────────────────────────────

    def upsert_update(
        self, line: int, ubr: int | None, kb: str, label: str, released: str | None
    ) -> int:
        # An update that took the number of its files keeps it for as long as its list
        # gives the number it gave then. (Every value on the right is the one of before.)
        renumbered = "listed_ubr IS NOT NULL AND listed_ubr = excluded.ubr"
        self.conn.execute(
            "INSERT INTO updates (line, ubr, kb, label, released) VALUES (?,?,?,?,?) "
            "ON CONFLICT (line, kb, label) DO UPDATE SET "
            f"ubr = CASE WHEN {renumbered} THEN ubr ELSE excluded.ubr END, "
            f"listed_ubr = CASE WHEN {renumbered} THEN listed_ubr END, "
            "released = COALESCE(excluded.released, released)",
            (line, ubr, kb, label, released),
        )
        return self.conn.execute(
            "SELECT id FROM updates WHERE line = ? AND kb = ? AND label = ?",
            (line, kb, label),
        ).fetchone()[0]

    def renumber(self) -> list[tuple[int, int, int, str]]:
        """Give an update the number of its files where its list gives a lower one.

        An update ships no file newer than itself: one that has a file stamped
        10.0.17763.2213 is not 17763.2210, whatever its list says. (Winbindex has
        the number the title of Microsoft's article gives, and that title can stay
        as it was when the update is released again.) The number of the list is
        kept in ``listed_ubr``: the update is still found by it.

        A file stamped with the number of the next update of the line, or with a
        higher one, proves nothing of the kind: it is rather a file listed under
        the wrong update, and no update moves past another. Such a file is left
        out, and the others of the update are still heard.

        Returns ``(line, number of the list, number of the files, KB)`` for each
        update renumbered by this call.
        """
        stamped: dict[tuple[int, str], set[int]] = {}
        for line, kb, *versions in self.conn.execute(
            "SELECT u.line, u.kb, b.version, f.shipped_version FROM updates u "
            "JOIN update_files f ON f.update_id = u.id JOIN binaries b ON b.sha256 = f.sha256 "
            "WHERE u.ubr IS NOT NULL"
        ):
            for numbers in map(version_key, versions):
                if len(numbers) >= 4 and numbers[2] == line:
                    stamped.setdefault((line, kb), set()).add(numbers[3])
        moved = []
        with self.conn:
            # One KB can be known twice, from the index and from a Server package: it is
            # one update, and both take the number.
            for line, kb, ubr in self.conn.execute(
                "SELECT line, kb, MIN(ubr) FROM updates WHERE ubr IS NOT NULL GROUP BY line, kb"
            ).fetchall():
                following = self.conn.execute(
                    "SELECT MIN(ubr) FROM updates WHERE line = ? AND kb != ? AND ubr > ?",
                    (line, kb, ubr)).fetchone()[0]
                files = max((number for number in stamped.get((line, kb), ())
                             if following is None or number < following), default=0)
                if files <= ubr:
                    continue
                self.conn.execute(
                    "UPDATE updates SET listed_ubr = COALESCE(listed_ubr, ubr), ubr = ? "
                    "WHERE line = ? AND kb = ? AND ubr < ?", (files, line, kb, files))
                moved.append((line, ubr, files, kb))
        return moved

    def upsert_binary(
        self,
        sha256: str,
        module: str,
        version: str | None,
        timestamp: int | None,
        image_size: int | None,
        file_size: int | None,
    ) -> None:
        # A file listed without its timestamp or its size cannot be asked from the symbol
        # server, and is recorded as not available. When they are known at last, it is a
        # file to resolve like a new one. (Every value on the right is the one of before.)
        found_now = ("state = 'unavailable' AND (timestamp IS NULL OR image_size IS NULL) "
                     "AND COALESCE(excluded.timestamp, timestamp) IS NOT NULL "
                     "AND COALESCE(excluded.image_size, image_size) IS NOT NULL")
        self.conn.execute(
            "INSERT INTO binaries (sha256, module, version, timestamp, image_size, file_size) "
            "VALUES (?,?,?,?,?,?) ON CONFLICT (sha256) DO UPDATE SET "
            "version = COALESCE(excluded.version, version), "
            "timestamp = COALESCE(excluded.timestamp, timestamp), "
            "image_size = COALESCE(excluded.image_size, image_size), "
            "file_size = COALESCE(excluded.file_size, file_size), "
            f"state = CASE WHEN {found_now} THEN 'new' ELSE state END, "
            f"detail = CASE WHEN {found_now} THEN NULL ELSE detail END, "
            f"digest = CASE WHEN {found_now} THEN NULL ELSE digest END",
            (sha256, module, version, timestamp, image_size, file_size),
        )

    def link(
        self, update_id: int, module: str, sha256: str,
        exact: bool | None = None, shipped_version: str | None = None,
    ) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO update_files "
            "(update_id, module, sha256, exact, shipped_version) VALUES (?,?,?,?,?)",
            (update_id, module, sha256, None if exact is None else int(exact), shipped_version),
        )

    # ── resolution ────────────────────────────────────────────────────

    def pending(self, digests: dict[str, str], retry: bool = False) -> list[sqlite3.Row]:
        """Binaries not yet resolved with the current offsets.toml.

        Transient errors are always retried; with *retry*, so is every binary
        that is not resolved: one the symbol server did not have, one whose
        PDB it did not have.
        """
        if retry:
            where = "(digest IS NULL OR digest != ? OR state != 'ok')"
        else:
            where = (
                "state != 'unavailable' "
                "AND (digest IS NULL OR digest != ? OR state IN ('new', 'error'))"
            )
        rows = []
        for module, digest in digests.items():
            rows += self.conn.execute(
                f"SELECT * FROM binaries WHERE module = ? AND {where} "
                "ORDER BY timestamp IS NULL, version DESC",
                (module, digest),
            ).fetchall()
        return rows

    def save_result(
        self,
        sha256: str,
        state: str,
        detail: str | None,
        digest: str,
        pdb: tuple[str, str, int] | None,
        offsets: list[tuple[str, str, int, str | None, str]],
        verified: bool | None = None,
    ) -> None:
        with self.conn:
            self.conn.execute(
                "UPDATE binaries SET state = ?, detail = ?, digest = ? WHERE sha256 = ?",
                (state, detail, digest, sha256),
            )
            if verified is not None:
                self.conn.execute(
                    "UPDATE binaries SET verified = ? WHERE sha256 = ? AND verified IS NULL",
                    (int(verified), sha256)
                )
            if pdb:
                self.conn.execute(
                    "UPDATE binaries SET pdb_name = ?, pdb_guid = ?, pdb_age = ? WHERE sha256 = ?",
                    (*pdb, sha256),
                )
            if state in ("ok", "no_pdb"):  # without its PDB: what the byte patterns located
                self.conn.execute("DELETE FROM offsets WHERE sha256 = ?", (sha256,))
                self.conn.executemany(
                    "INSERT INTO offsets (sha256, name, kind, value, bits, source) "
                    "VALUES (?,?,?,?,?,?)",
                    [(sha256, *o) for o in offsets],
                )

    # ── queries ───────────────────────────────────────────────────────

    def updates(self) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM updates ORDER BY line DESC, ubr IS NULL, ubr DESC, kb DESC"
        ).fetchall()

    def binary(self, sha256: str) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM binaries WHERE sha256 = ?", (sha256,)
        ).fetchone()

    def offsets(self, sha256: str) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM offsets WHERE sha256 = ? ORDER BY kind DESC, name", (sha256,)
        ).fetchall()

    def files_for(
        self, update: sqlite3.Row, modules: list[str]
    ) -> dict[str, tuple[sqlite3.Row, str | None]]:
        """Binary in effect for each module at *update*.

        Returns ``{module: (binary_row, carried_from)}``.  ``carried_from`` is
        ``None`` when the update itself lists the file; otherwise the file was
        not re-shipped and comes from the named earlier update or release media.
        """
        listed = {
            r["module"]: r
            for r in self.conn.execute(
                "SELECT b.*, f.exact, f.shipped_version FROM update_files f JOIN binaries b ON b.sha256 = f.sha256 "
                "WHERE f.update_id = ?",
                (update["id"],),
            )
        }
        result: dict[str, tuple[sqlite3.Row, str | None]] = {}
        for module in modules:
            if module in listed:
                result[module] = (listed[module], None)
            elif update["ubr"] is not None:
                carried = self._carried(update, module)
                if carried:
                    result[module] = carried
        return result

    def _carried(
        self, update: sqlite3.Row, module: str
    ) -> tuple[sqlite3.Row, str] | None:
        select = (
            "SELECT b.*, f.exact, f.shipped_version, u.kb AS src_kb, u.ubr AS src_ubr, u.label AS src_label "
            "FROM update_files f JOIN updates u ON u.id = f.update_id "
            "JOIN binaries b ON b.sha256 = f.sha256 WHERE u.line = ? AND f.module = ? "
        )
        earlier = self.conn.execute(
            select + "AND u.ubr < ? ORDER BY u.ubr DESC LIMIT 1",
            (update["line"], module, update["ubr"]),
        ).fetchone()
        base = self.conn.execute(
            select + "AND u.ubr IS NULL ORDER BY u.label = ? DESC LIMIT 1",
            (update["line"], module, update["label"]),
        ).fetchone()
        candidates = [r for r in (earlier, base) if r is not None]
        if not candidates:
            return None
        best = max(candidates, key=lambda r: version_key(r["version"]))
        if best["src_ubr"] is None:
            return best, f"release media ({best['src_label']})"
        return best, f"{best['src_kb']} (.{best['src_ubr']})"

    def counts(self, modules: list[str] | None = None) -> dict[str, int]:
        """Row counts; binaries are limited to *modules* when given."""
        c = self.conn
        result = {
            "updates": c.execute("SELECT COUNT(*) FROM updates").fetchone()[0],
            "binaries": c.execute("SELECT COUNT(*) FROM binaries").fetchone()[0],
            "offsets": c.execute("SELECT COUNT(*) FROM offsets").fetchone()[0],
        }
        where, args = "", []
        if modules is not None:
            where, args = f"WHERE module IN ({','.join('?' * len(modules))})", modules
        for state, n in c.execute(
            f"SELECT state, COUNT(*) FROM binaries {where} GROUP BY state", args
        ):
            result[f"binaries_{state}"] = n
        return result
