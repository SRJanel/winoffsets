"""Read-side helpers shared by the CLI and the TUI: search, details, export, pull."""

from __future__ import annotations

import csv
import io
import json
import re
import shlex
import shutil
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path

from .config import Config, Edition
from .db import DB
from .pe import PE
from .symsrv import NotAvailable, Store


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
    versions: tuple[str, ...] = ()  # the same one by one: 'the newest of each' goes by these
    listed_ubr: int | None = None  # the lower number its list gives it, if it has its files'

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


def _family(client: list[Edition], servers: list[Edition]) -> str:
    """'Windows 10 2004 - 22H2' for client versions that share one servicing line;
    the Server versions that get the same updates follow: 'Windows 10 1809 / Server 2019'."""
    if not client:
        return " / ".join(e.name for e in servers)
    client = sorted(client, key=lambda e: e.build)
    name = client[0].name
    if len(client) > 1:
        name += " - " + client[-1].name.split()[-1]
    return " / ".join([name, *(e.name.removeprefix("Windows ") for e in servers)])


def family_name(cfg: Config, line: int) -> str:
    """Every version on one servicing line. An update is named by list_updates, after
    the versions that get it: not every update of a line is for all of them."""
    family = cfg.editions_for_line(line)
    if not family:
        return str(line)
    return _family([e for e in family if not e.catalog_title],
                   [e for e in family if e.catalog_title])


def list_updates(cfg: Config, db: DB) -> list[Update]:
    # A Server version on the line of a client version gets some of its updates and not
    # others: the ones Microsoft lists for it, as read by catalog.sync.
    listed: dict[tuple[int, str], list[Edition]] = {}
    for label, kb in db.conn.execute("SELECT label, kb FROM listed ORDER BY label"):
        edition = cfg.edition(label)
        if edition:
            listed.setdefault((edition.line, kb), []).append(edition)
    updates = []
    for row in db.updates():
        own = cfg.edition(row["label"])
        # (A database of before this number was kept, and that cannot be written, lacks it.)
        listed_ubr = row["listed_ubr"] if "listed_ubr" in row.keys() else None
        words = [row["kb"], row["label"], row["released"] or ""]
        versions: tuple[str, ...] = ()
        if row["ubr"] is None:
            # The release of one version: found by its own names and its own
            # build number (19045 for 22H2), not by those of its neighbours.
            name = own.name if own else row["label"]
            words += ["base media rtm", str(own.build if own else row["line"])]
            words += [own.name] if own else []
        else:
            if own and own.catalog_title:  # an update of the Server version alone
                client, servers = [], [own]
            else:
                client = [e for e in cfg.editions_for_line(row["line"]) if not e.catalog_title]
                servers = listed.get((row["line"], row["kb"]), [])
            name = _family(client, servers) or str(row["line"])
            versions = (*([_family(client, [])] if client else []),
                        *(e.name for e in servers)) or (name,)
            words.append(str(row["line"]))
            for e in (*client, *servers):
                words += [e.name, e.label]
            # Found by the number of its list as well, when it has the one of its files.
            words += [f"{b}.{ubr}" for b in {row["line"], *(e.build for e in client)}
                      for ubr in (row["ubr"], listed_ubr) if ubr is not None]
        updates.append(
            Update(
                row["id"], row["line"], row["ubr"], row["kb"], row["label"],
                row["released"] or "", name, " | ".join(words).lower(), versions, listed_ubr,
            )
        )
    return _merge_rereleases(db, updates, {e.label for e in cfg.editions if e.catalog_title})


def _merge_rereleases(db: DB, updates: list[Update], servers: set[str]) -> list[Update]:
    """Show KBs that share a build and ship identical files as one row."""
    def files(update: Update) -> list:
        return db.conn.execute(
            "SELECT module, sha256 FROM update_files WHERE update_id = ? ORDER BY module",
            (update.id,),
        ).fetchall()

    def had(update: Update) -> int:
        """How many of its files could be had: one that is only named has no values."""
        return db.conn.execute(
            "SELECT COUNT(*) FROM update_files f JOIN binaries b ON b.sha256 = f.sha256 "
            "WHERE f.update_id = ? AND b.state != 'unavailable'", (update.id,)).fetchone()[0]

    merged: list[Update] = []
    for update in updates:  # sorted, so same-build rows are adjacent
        last = merged[-1] if merged else None
        same = last and update.ubr is not None and (last.line, last.ubr) == (update.line, update.ubr)
        if same and last.kb == update.kb:
            # One update known twice: through the index, and as a Server update read from
            # its package. The two do not name a file the same way when the symbol server
            # has a twin of it, and a package may have given nothing: it is one update
            # all the same. The side that has more files in hand is it (the index names
            # a new file some days before it says where to get it); the index when both do.
            keep, drop = sorted((last, update), key=lambda u: (
                -had(u), -len(files(u)), u.label in servers))
            merged[-1] = replace(keep, haystack=f"{keep.haystack} | {drop.haystack}")
        elif same and files(last) == files(update):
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
    # A version typed in full ("server 2025") is one term, not two: "2025" alone is also
    # in every date of that year. The longest run of words found whole is kept together.
    joined, at = [], 0
    while at < len(found):
        end = next((end for end in range(len(found), at + 1, -1)
                    if any(" ".join(found[at:end]) in u.haystack for u in updates)), at + 1)
        joined.append(" ".join(found[at:end]))
        at = end
    return joined


def search(updates: list[Update], text: str) -> list[Update]:
    """Every term must appear (KB, build.UBR, edition, date...)."""
    wanted = terms(updates, text)
    return [u for u in updates if all(t in u.haystack for t in wanted)]


_FULL = re.compile(r"\d+\.\d+|kb\d+")  # a build with what follows its dot, or a KB


def find(updates: list[Update], text: str) -> list[Update]:
    """The updates a text names: what `search` finds, less the look-alikes of a full number.

    The search finds what was typed anywhere, "20348.587" in 20348.5870 too. A
    build or a KB typed in full that is the whole number of some update names
    those updates, and not the ones whose number only begins or ends with it.
    """
    matches = search(updates, text)
    for term in terms(updates, text):
        if _FULL.fullmatch(term):
            whole = [u for u in matches if term in u.haystack.split(" | ")]
            matches = whole or matches  # part of a number: every update that has it
    return matches


UNREAD = "the update package was not read: what this update ships is not known"
# Said of a file whose PDB Microsoft has not published: byte patterns are all there is.
NO_PDB = ("its PDB is not on Microsoft's symbol server: only what a byte pattern locates "
          "is known ('update --retry' asks for the PDB again)")


def in_effect(cfg: Config, db: DB, row, modules: list[str]) -> tuple[dict, set[str]]:
    """The file each module has at an update, and the modules of which nothing is known.

    DB.files_for carries the file of an earlier update over when the update
    lists none. That is right when the update was looked at and does not ship
    the module. A Server update is read from its package: until a module was
    looked for in that package, what the update ships is not known, and the
    file of an earlier update would be a guess.
    """
    files = db.files_for(row, modules)
    own = cfg.edition(row["label"])
    if row["ubr"] is None or not (own and own.catalog_title):
        return files, set()
    read = {r[0] for r in db.conn.execute(
        "SELECT module FROM package_scans WHERE update_id = ?", (row["id"],))}
    unread = {m for m in modules
              if m not in read and (m not in files or files[m][1] is not None)}
    return {m: f for m, f in files.items() if m not in unread}, unread


def details(cfg: Config, db: DB, update: Update) -> list[ModuleView]:
    row = db.conn.execute("SELECT * FROM updates WHERE id = ?", (update.id,)).fetchone()
    files, unread = in_effect(cfg, db, row, list(cfg.modules))
    views = []
    for module in cfg.modules:
        if module not in files:
            reason = (
                UNREAD if module in unread else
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
                binary["state"] in ("ok", "no_pdb")
                and binary["digest"] != cfg.modules[module].digest,
            )
        )
    return views


# The offsets filter. What is typed is cut at the spaces, and an offset is kept
# when every part is found in its module, its name or its value: "tok", "lsasrv",
# "640" and "0xE2" are all enough. The same rule says which updates are listed.


def filter_terms(text: str) -> list[str]:
    """The parts of an offsets filter, in lower case."""
    return text.lower().split()


def listed(module: str, name: str, value: int) -> str:
    """An offset as the filter reads it: module, name and value as shown, in lower case."""
    return f"{module} {name} 0x{value:X}".lower()


def kept(view: ModuleView, terms: list[str]) -> list | None:
    """The offsets of a file that the filter keeps; None when the file is not shown at all."""
    rows = [o for o in view.offsets
            if all(t in listed(view.module, o["name"], o["value"]) for t in terms)]
    # A file without values is still shown when the filter is its name: it says why.
    if terms and not rows and not all(t in view.module.lower() for t in terms):
        return None
    return rows


@dataclass(frozen=True)
class Lookup:
    """What tells the updates a filter keeps from the others, read once for the whole list."""
    files: dict[int, frozenset[str]]  # update id -> its files, carried ones included
    bare: dict[int, frozenset[str]]   # update id -> the modules it has no value for
    lines: dict[str, set[str]]        # an offset as the filter reads it -> the files with it


def lookup(cfg: Config, db: DB, updates: list[Update]) -> Iterator[Lookup | None]:
    """Read every tracked value and the files of every update, a little at a time.

    Gives None after each part read and the Lookup at the end. It is over a
    second of work for 1,400 updates: the TUI takes it in steps between two
    keys, so that the screen never waits for it.
    """
    modules = list(cfg.modules)
    lines: dict[str, set[str]] = {}
    valued: dict[str, str] = {}  # one string per file, however many lines name it
    rows = db.conn.execute(
        "SELECT b.module, o.name, o.value, o.sha256 FROM offsets o "
        "JOIN binaries b ON b.sha256 = o.sha256 "
        f"WHERE b.module IN ({','.join('?' * len(modules))})", modules,
    )
    while part := rows.fetchmany(2000):
        for module, name, value, sha256 in part:
            lines.setdefault(listed(module, name, value), set()).add(
                valued.setdefault(sha256, sha256))
        yield None
    files, bare = {}, {}
    for update in updates:
        row = db.conn.execute("SELECT * FROM updates WHERE id = ?", (update.id,)).fetchone()
        own = {module: binary["sha256"]
               for module, (binary, _) in in_effect(cfg, db, row, modules)[0].items()}
        files[update.id] = frozenset(own.values())
        bare[update.id] = frozenset(m for m in modules if own.get(m) not in valued)
        yield None
    yield Lookup(files, bare, lines)


def updates_with(found: Lookup, updates: list[Update], terms: list[str]) -> list[Update]:
    """The updates in which the filter keeps something, as kept() does for each file."""
    if not terms:
        return list(updates)
    hit: set[str] = set()
    for line, files in found.lines.items():
        if all(t in line for t in terms):
            hit |= files
    return [
        u for u in updates
        if not hit.isdisjoint(found.files[u.id])
        or any(all(t in module for t in terms) for module in found.bare[u.id])
    ]


# One offset across the updates (`winoffsets history`).


@dataclass(frozen=True)
class Span:
    """Updates that follow each other in one Windows family and give an offset one value."""
    edition: str  # 'Windows 10 2004 - 22H2'
    first: Update
    last: Update
    updates: int
    value: int | None  # None: no value in these updates, and *why* says the reason
    bits: str | None = None
    source: str | None = None
    why: str | None = None


def tracked(cfg: Config, text: str, modules: list[str] | None = None) -> list[tuple[str, str]]:
    """The tracked offsets a text stands for, as (module, name).

    The name that is exactly the text when there is one, otherwise every name
    containing it; case does not matter. *modules* keeps the modules whose
    name contains one of these.
    """
    text = text.lower()
    found = []
    for module in cfg.modules.values():
        if modules and not any(m in module.name for m in modules):
            continue
        found += [(module.name, name) for name in module.names if text in name.lower()]
    return [pair for pair in found if pair[1].lower() == text] or found


def timeline(cfg: Config, updates: list[Update]) -> list[list[Update]]:
    """The updates of each servicing line, oldest first.

    Updates follow their build number. The release of the Windows version
    that opens a line comes first. A later version on the same line (20H2 on
    19041) was released with files of its time: it is placed at its date.
    """
    lines: dict[int, list[Update]] = {}
    for update in updates:
        lines.setdefault(update.line, []).append(update)
    ordered = []
    for line in sorted(lines):
        numbered = sorted((u for u in lines[line] if u.ubr is not None), key=lambda u: u.ubr)
        placed = [((u.ubr, 0, ""), u) for u in numbered]
        for release in (u for u in lines[line] if u.ubr is None):
            own = cfg.edition(release.label)
            earlier = [u.ubr for u in numbered if u.released and u.released <= release.released]
            after = max(earlier, default=-1) if own and own.build != line else -1
            placed.append(((after, 1, release.released), release))
        ordered.append([u for _, u in sorted(placed, key=lambda p: p[0])])
    return ordered


def history(cfg: Config, db: DB, updates: list[Update], module: str,
            names: list[str]) -> dict[str, list[Span]]:
    """Where the value of each of *names* changes across *updates*, for one module."""
    digest = cfg.modules[module].digest
    in_pdb = {s.name for s in cfg.modules[module].symbols} | set(cfg.modules[module].fields)
    by_pattern = {s.name for s in cfg.modules[module].scans}
    values: dict[str, dict[str, tuple]] = {name: {} for name in names}
    for sha256, name, value, bits, source in db.conn.execute(
        "SELECT o.sha256, o.name, o.value, o.bits, o.source FROM offsets o "
        "JOIN binaries b ON b.sha256 = o.sha256 WHERE b.module = ? "
        f"AND o.name IN ({','.join('?' * len(names))})", (module, *names),
    ):
        values[name][sha256] = (value, bits, source, None)
    spans: dict[str, list[Span]] = {name: [] for name in names}
    for run in timeline(cfg, updates):
        edition = family_name(cfg, run[0].line)
        for update in run:
            row = db.conn.execute("SELECT * FROM updates WHERE id = ?", (update.id,)).fetchone()
            files, unread = in_effect(cfg, db, row, [module])
            binary = files.get(module, (None, None))[0]
            absent = no_pdb = None
            if binary is None:
                missing = UNREAD if unread else "no file known for these builds"
            elif binary["state"] == "new":
                missing = "not resolved yet: run 'winoffsets update'"
            elif binary["state"] == "no_pdb":
                missing = no_pdb = "the PDB of these builds is not on the symbol server"
            elif binary["state"] != "ok":
                missing = binary["detail"] or binary["state"]
            elif binary["digest"] != digest:
                missing = "resolved before offsets.toml last changed: run 'winoffsets update'"
            else:
                missing = absent = "not in the PDB of these builds"
            for name in names:
                found = values[name].get(binary["sha256"]) if binary is not None else None
                value, bits, source, why = found or (None, None, None, missing)
                if why is None or name not in by_pattern:
                    pass  # it has a value, or the PDB is all there is for it
                elif why is absent:
                    why = ("neither in the PDB nor located by a pattern in these builds"
                           if name in in_pdb else "no pattern located it in these builds")
                elif why is no_pdb:
                    why = f"{no_pdb}, and no pattern located it"
                last = spans[name][-1] if spans[name] else None
                if last and last.first.line == update.line and (
                        last.value, last.bits, last.source, last.why) == (value, bits, source, why):
                    spans[name][-1] = replace(last, last=update, updates=last.updates + 1)
                else:
                    spans[name].append(Span(edition, update, update, 1, value, bits, source, why))
    return spans


def span_as_dict(cfg: Config, span: Span) -> dict:
    return {
        "edition": span.edition,
        "from": label(cfg, span.first),
        "to": label(cfg, span.last),
        "released_from": span.first.released,
        "released_to": span.last.released,
        "updates": span.updates,
        "value": None if span.value is None else f"0x{span.value:X}",
        **({"bits": span.bits} if span.bits else {}),
        **({"source": span.source} if span.source else {}),
        **({"why": span.why} if span.why else {}),
    }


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


TWIN = "read from a twin: same timestamp and size as this file"


def same_as(cfg: Config, update: Update, shown_as: str) -> str:
    """What to say of an update that several build numbers name, or '' when one does."""
    same = builds(cfg, update)
    if len(same) < 2:
        return ""
    asked = shown_as.split(".")[0]
    stamped = f"The files are stamped 10.0.{update.line}"
    return (f"Same update and files as {', '.join(b for b in same if b != shown_as)}. "
            + (f"{stamped}." if asked == str(update.line) else f"{stamped}, not {asked}."))


def listed_as(cfg: Config, update: Update, shown_as: str) -> str:
    """What to say of an update that has the number of its files, or '' when it has its list's."""
    if update.listed_ubr is None:
        return ""
    own = cfg.edition(update.label)
    source = "Microsoft's list" if own and own.catalog_title else "Winbindex"
    return (f"{source} has this update as {shown_as.split('.')[0]}.{update.listed_ubr}. It ships "
            f"files stamped 10.0.{update.line}.{update.ubr}, and no update ships a file newer "
            "than itself.")


def label(cfg: Config, update: Update) -> str:
    """The build an update is listed under: '19041.5965', or '19045 (RTM)' for a release."""
    return update.build if update.ubr is not None else builds(cfg, update)[0]


def latest(updates: list[Update]) -> list[Update]:
    """The newest update of each Windows version (or family of versions).

    One that several versions get is the newest of each of them, and is given once.
    """
    newest: dict[str, Update] = {}
    for u in updates:
        for version in u.versions if u.ubr is not None else ():
            best = newest.get(version)
            if best is None or (u.released, u.ubr) > (best.released, best.ubr):
                newest[version] = u
    return list({u.id: u for u in newest.values()}.values())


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
        "build": label(cfg, update),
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
    problems: list[str] | None = None,
) -> list[Path]:
    """Download the update's binaries (and PDBs) into *out_dir*.

    A file that cannot be had does not stop the others: it is added to
    *problems* as "name: reason".
    """
    store = Store(cfg.cache_dir, cfg.cache_limit_gb)
    out_dir.mkdir(parents=True, exist_ok=True)
    problems = [] if problems is None else problems
    written = []
    for view in details(cfg, db, update):
        if modules and not any(m in view.module for m in modules):
            continue
        if not view.sha256:
            problems.append(f"{view.module}: {view.detail}")
            continue
        binary = db.binary(view.sha256)
        if binary["timestamp"] is None or binary["image_size"] is None:
            problems.append(f"{view.module}: {view.detail or 'not on the symbol server'}")
            continue
        try:
            source = store.pe(view.module, binary["timestamp"], binary["image_size"])
        except (NotAvailable, OSError) as exc:
            problems.append(f"{view.module}: {exc}")
            continue
        stem, _, ext = view.module.rpartition(".")
        dest = out_dir / f"{stem}_{view.version or view.sha256[:12]}.{ext}"
        shutil.copyfile(source, dest)
        written.append(dest)
        if with_pdb:
            try:
                pdb_source = store.pdb(*PE(source.read_bytes()).pdb_reference())
            except (NotAvailable, OSError, ValueError) as exc:
                problems.append(f"the PDB of {view.module}: {exc}")
                continue
            pdb_dest = dest.with_suffix(".pdb")
            shutil.copyfile(pdb_source, pdb_dest)
            written.append(pdb_dest)
    store.trim()
    return written
