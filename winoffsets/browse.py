"""Read-side helpers shared by the CLI and the TUI: search, details, export, pull."""

from __future__ import annotations

import csv
import io
import json
import shlex
import shutil
from dataclasses import dataclass, replace
from pathlib import Path

from .config import Config
from .db import DB
from .pe import PE
from .symsrv import Store


@dataclass(frozen=True)
class Update:
    id: int
    line: int
    ubr: int | None
    kb: str
    label: str
    released: str
    edition: str  # Windows versions the update applies to
    haystack: str  # lower-case text the search box matches against

    @property
    def build(self) -> str:
        return f"{self.line}.{self.ubr}" if self.ubr is not None else f"{self.line} (RTM)"


@dataclass(frozen=True)
class ModuleView:
    module: str
    version: str | None
    sha256: str
    state: str
    detail: str | None
    carried_from: str | None  # set when this update does not itself ship the file
    offsets: list  # rows: name, kind, value, bits, source
    verified: int | None = None  # 1: resolved from a copy proven to be the shipped file
    stale: bool = False  # resolved before offsets.toml last changed for this module


def family_name(cfg: Config, line: int) -> str:
    """'Windows 10 2004 - 22H2' for editions that share one servicing line."""
    family = sorted(cfg.editions_for_line(line), key=lambda e: e.build)
    if not family:
        return str(line)
    # A server edition listed apart from its client line is named by the alias.
    family = [e for e in family if not e.catalog_title] or family
    name = family[0].name
    if len(family) > 1:
        name += " - " + family[-1].name.split()[-1]
    aliases = [a for e in family for a in e.aliases]
    return " / ".join([name, *aliases])


def list_updates(cfg: Config, db: DB) -> list[Update]:
    updates = []
    for row in db.updates():
        family = cfg.editions_for_line(row["line"])
        own = cfg.edition(row["label"])
        words = [row["kb"], row["label"], row["released"] or "", str(row["line"])]
        for e in family:
            words += [e.name, e.label, *e.aliases]
        if row["ubr"] is None:  # release media belongs to one edition only
            name = own.name if own else row["label"]
            words.append("base media rtm")
        elif own and own.catalog_title and len(family) > 1:  # server-only update
            name = own.name
            words.append(f"{row['line']}.{row['ubr']}")
        else:
            name = family_name(cfg, row["line"])
            words += [f"{b}.{row['ubr']}" for b in {row["line"], *(e.build for e in family)}]
        updates.append(
            Update(
                row["id"], row["line"], row["ubr"], row["kb"], row["label"],
                row["released"] or "", name, " | ".join(words).lower(),
            )
        )
    return _merge_rereleases(db, updates)


def _merge_rereleases(db: DB, updates: list[Update]) -> list[Update]:
    """Show KBs that share a build and ship identical files as one row."""
    def files(update: Update) -> list:
        return db.conn.execute(
            "SELECT module, sha256 FROM update_files WHERE update_id = ? ORDER BY module",
            (update.id,),
        ).fetchall()

    merged: list[Update] = []
    for update in updates:  # sorted, so same-build rows are adjacent
        last = merged[-1] if merged else None
        if (last and update.ubr is not None and (last.line, last.ubr) == (update.line, update.ubr)
                and files(last) == files(update)):
            first, second = sorted((last, update), key=lambda u: u.released)
            merged[-1] = replace(
                first, kb=f"{first.kb}, {second.kb}",
                haystack=f"{first.haystack} | {second.haystack}",
            )
        else:
            merged.append(update)
    return merged


def stats(cfg: Config, db: DB, brief: bool = False) -> str:
    """One-line summary of what the database holds; brief fits a status line."""
    one = lambda sql: db.conn.execute(sql).fetchone()  # noqa: E731
    builds, kbs, lines, first, last = one(
        "SELECT COUNT(DISTINCT line || '.' || ubr), COUNT(DISTINCT kb), COUNT(DISTINCT line), "
        "MIN(released), MAX(released) FROM updates WHERE ubr IS NOT NULL"
    )
    tracked = ",".join("'" + m.replace("'", "''") + "'" for m in cfg.modules)
    binaries, resolved = one(
        f"SELECT COUNT(*), COALESCE(SUM(state = 'ok'), 0) FROM binaries WHERE module IN ({tracked})"
    )
    values = one(
        "SELECT COUNT(*) FROM offsets o JOIN binaries b ON b.sha256 = o.sha256 "
        f"WHERE b.module IN ({tracked})"
    )[0]
    wanted = sum(len(m.symbols) + len(m.fields) for m in cfg.modules.values())
    parts = [
        f"{builds:,} builds (UBRs)", f"{kbs:,} KBs",
        f"{lines} Windows families, {len(cfg.editions)} versions",
        f"{(first or '?')[:7]} to {(last or '?')[:7]}",
        f"{len(cfg.modules)} modules, {wanted} offsets tracked",
        f"{resolved:,}/{binaries:,} binaries resolved", f"{values:,} values",
    ]
    if brief:
        parts[0:3] = [f"{builds:,} builds"]
    return " | ".join(parts)


def terms(updates: list[Update], text: str) -> list[str]:
    """The terms a search text stands for; quotes keep words together."""
    try:
        found = shlex.split(text.lower())
    except ValueError:  # unbalanced quote while typing
        found = text.lower().replace('"', " ").split()
    # An edition typed in full ("server 2022") is one term, not two.
    joined = " ".join(found)
    if len(found) > 1 and any(joined in u.haystack for u in updates):
        found = [joined]
    return found


def search(updates: list[Update], text: str) -> list[Update]:
    """Every term must appear (KB, build.UBR, edition, date...)."""
    wanted = terms(updates, text)
    return [u for u in updates if all(t in u.haystack for t in wanted)]


def details(cfg: Config, db: DB, update: Update) -> list[ModuleView]:
    row = db.conn.execute("SELECT * FROM updates WHERE id = ?", (update.id,)).fetchone()
    files = db.files_for(row, list(cfg.modules))
    views = []
    for module in cfg.modules:
        if module not in files:
            reason = (
                "not on this release media" if update.ubr is None else
                "no file known: not shipped by this or an earlier update, "
                "and the release media is not indexed"
            )
            views.append(ModuleView(module, None, "", "missing", reason, None, []))
            continue
        binary, carried = files[module]
        views.append(
            ModuleView(
                module, binary["shipped_version"] or binary["version"], binary["sha256"],
                binary["state"],
                binary["detail"], carried, db.offsets(binary["sha256"]),
                binary["verified"] if binary["exact"] is None else binary["exact"],
                binary["state"] == "ok" and binary["digest"] != cfg.modules[module].digest,
            )
        )
    return views


def split_filter(text: str) -> tuple[list[str], list[int]]:
    """An offsets filter: its words (names, modules) and its values, written 0x..."""
    words: list[str] = []
    values: list[int] = []
    for term in text.lower().split():
        if not term.startswith("0x"):
            words.append(term)
            continue
        try:
            values.append(int(term, 16))
        except ValueError:
            if term != "0x":  # "0x" alone is a value being typed
                words.append(term)
    return words, values


def keeps(module: str, offset, words: list[str], values: list[int]) -> bool:
    """Every word is in the module or the name, and the value is one of those asked for."""
    where = f"{module} {offset['name']}".lower()
    return all(w in where for w in words) and (not values or offset["value"] in values)


def files_of(cfg: Config, db: DB, updates: list[Update]) -> dict[int, frozenset[str]]:
    """The files in effect at each update, carried ones included, by update id."""
    modules = list(cfg.modules)
    found = {}
    for update in updates:
        row = db.conn.execute("SELECT * FROM updates WHERE id = ?", (update.id,)).fetchone()
        found[update.id] = frozenset(b["sha256"] for b, _ in db.files_for(row, modules).values())
    return found


def files_with(cfg: Config, db: DB, words: list[str], values: list[int]) -> set[str]:
    """The tracked files that hold an offset the filter keeps."""
    usable = [v for v in values if v < 1 << 63]  # more does not fit a stored value
    if values and not usable:
        return set()
    sql = ("SELECT DISTINCT o.sha256 FROM offsets o JOIN binaries b ON b.sha256 = o.sha256 "
           f"WHERE b.module IN ({','.join('?' * len(cfg.modules))})")
    args: list = list(cfg.modules)
    if usable:
        sql += f" AND o.value IN ({','.join('?' * len(usable))})"
        args += usable
    for word in words:
        sql += " AND instr(lower(b.module || ' ' || o.name), ?) > 0"
        args.append(word)
    return {row[0] for row in db.conn.execute(sql, args)}


def builds(cfg: Config, update: Update) -> list[str]:
    """Every build string a machine with this update can report.

    Versions that share a servicing line report their own build number
    (19045.5965 for what the binaries call 19041.5965).
    """
    own = cfg.edition(update.label)
    if update.ubr is None:
        return [f"{own.build if own else update.line} (RTM)"]
    if own and own.catalog_title:  # server-only update
        return [update.build]
    numbers = {update.line} | {
        e.build for e in cfg.editions_for_line(update.line)
        if not e.catalog_title and e.released and e.released <= update.released
    }
    return [f"{n}.{update.ubr}" for n in sorted(numbers)]


def latest(updates: list[Update]) -> list[Update]:
    """The newest update of each Windows version (or family of versions)."""
    newest: dict[str, Update] = {}
    for u in updates:
        if u.ubr is not None and (
            u.edition not in newest or (u.released, u.ubr) > (
                newest[u.edition].released, newest[u.edition].ubr)
        ):
            newest[u.edition] = u
    return list(newest.values())


def binaries_of(cfg: Config, db: DB, updates: list[Update]) -> set[str]:
    """SHA-256 of every binary the given updates show (shipped or carried over)."""
    return {v.sha256 for u in updates for v in details(cfg, db, u) if v.sha256}


def update_as_dict(cfg: Config, db: DB, update: Update) -> dict:
    modules = {}
    for view in details(cfg, db, update):
        modules[view.module] = {
            "version": view.version,
            "sha256": view.sha256,
            "state": view.state,
            "verified": view.verified,
            "shipped_by_this_update": view.carried_from is None,
            "carried_from": view.carried_from,
            "offsets": {
                o["name"]: {
                    "value": f"0x{o['value']:X}",
                    "kind": o["kind"],
                    "source": o["source"],
                    **({"bits": o["bits"]} if o["bits"] else {}),
                }
                for o in view.offsets
            },
        }
    return {
        "build": update.build,
        "builds": builds(cfg, update),
        "kb": update.kb,
        "released": update.released,
        "edition": update.edition,
        "modules": modules,
    }


EXPORT_COLUMNS = (
    "build", "kb", "released", "edition", "module", "version", "sha256",
    "shipped_by_this_update", "verified", "name", "kind", "value", "bits", "source",
)


def export(cfg: Config, db: DB, updates: list[Update], fmt: str) -> str:
    """All offsets for *updates* as JSON (nested) or CSV (one offset per row)."""
    if fmt == "json":
        return json.dumps([update_as_dict(cfg, db, u) for u in updates], indent=1)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(EXPORT_COLUMNS)
    for u in updates:
        rows = [
            (u.kb, u.released, u.edition, view.module, view.version,
             view.sha256, int(view.carried_from is None),
             "" if view.verified is None else view.verified, o["name"], o["kind"],
             f"0x{o['value']:X}", o["bits"] or "", o["source"])
            for view in details(cfg, db, u) for o in view.offsets
        ]
        for build in builds(cfg, u):
            writer.writerows((build, *row) for row in rows)
    return out.getvalue()


def pull(
    cfg: Config, db: DB, update: Update, out_dir: Path,
    modules: list[str] | None = None, with_pdb: bool = False,
) -> list[Path]:
    """Download the update's binaries (and PDBs) into *out_dir*."""
    store = Store(cfg.cache_dir, cfg.cache_limit_gb)
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    for view in details(cfg, db, update):
        if (modules and not any(m in view.module for m in modules)) or not view.sha256:
            continue
        binary = db.binary(view.sha256)
        if binary["timestamp"] is None or binary["image_size"] is None:
            continue
        source = store.pe(view.module, binary["timestamp"], binary["image_size"])
        stem, _, ext = view.module.rpartition(".")
        dest = out_dir / f"{stem}_{view.version or view.sha256[:12]}.{ext}"
        shutil.copyfile(source, dest)
        written.append(dest)
        if with_pdb:
            name, guid, age = PE(source.read_bytes()).pdb_reference()
            pdb_dest = dest.with_suffix(".pdb")
            shutil.copyfile(store.pdb(name, guid, age), pdb_dest)
            written.append(pdb_dest)
    store.trim()
    return written
