"""Offsets of Windows binaries for every cumulative update.

  winoffsets                    open the TUI
  winoffsets 19045.5965         offsets of that build (or a KB number)
  winoffsets 19045.5965 -n token    only the names containing "token"
  winoffsets history _EPROCESS.Token    where its value changes, build after build
  winoffsets update             fetch new updates and resolve them
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from datetime import date, timedelta
from pathlib import Path

from . import browse, edr, publish, resolve, sync
from .config import Config, ConfigError, load
from .db import DB


def _pick(cfg: Config, updates: list[browse.Update], query: str) -> browse.Update | None:
    """The single update matching *query*, or None after listing the candidates."""
    if not updates:
        print(f"The database {cfg.db_path} holds no update. The one that comes with the "
              "repository is next to its offsets.toml; 'winoffsets update' fills a new one.",
              file=sys.stderr)
        return None
    words = query.split()
    latest = "latest" in (w.lower() for w in words)
    if latest:  # "20348 latest": the newest match
        rest = " ".join(w for w in words if w.lower() != "latest")
        newest = browse.latest(browse.find(updates, rest))
        if len({u.line for u in newest}) == 1:
            chosen = max(newest, key=lambda u: (u.released, u.ubr or 0))
            _other_newest(cfg, browse.terms(updates, rest), chosen, newest)
            return chosen
        matches = sorted(newest, key=lambda u: u.released, reverse=True)
    else:
        matches = browse.find(updates, query)
    if len(matches) == 1:
        return matches[0]
    if not matches:
        print(f"No update matches '{query}'.", file=sys.stderr)
    elif latest:
        print(f"'{query}' is the newest update of {len(matches)} Windows versions. "
              "Add a version or a build number:", file=sys.stderr)
        _table(cfg, matches[:15], sys.stderr)
    else:
        print(f"'{query}' matches {len(matches)} updates. Add the number after the dot, "
              "a KB number, or the word latest:", file=sys.stderr)
        _table(cfg, matches[:15], sys.stderr)
    return None


def _other_newest(cfg: Config, typed: list[str], chosen: browse.Update,
                  newest: list[browse.Update]) -> None:
    """Say which Windows versions have another newest update than the one given.

    A build number can be that of two versions: 26100 is Windows 11 24H2 and
    Windows Server 2025, and an update made for the Server alone is not the
    newest of Windows 11. Nothing is said when the version was asked by name.
    """
    if any(t in version.lower() for t in typed for version in chosen.versions):
        return
    for other in newest:
        names = [v for v in other.versions if v not in chosen.versions]
        if other.id != chosen.id and names:
            print(f"{browse.label(cfg, chosen)} is the newest update of "
                  f"{' and '.join(chosen.versions)}. The newest of {' and '.join(names)} is "
                  f"{browse.label(cfg, other)} ({other.kb}): name the version to get it.",
                  file=sys.stderr)


def _table(cfg: Config, updates: list[browse.Update], out=None) -> None:
    for u in updates:
        print(f"{browse.label(cfg, u):<18} {u.released:<11} {u.kb:<10} {u.edition}",
              file=out or sys.stdout)


def _table_latest(cfg: Config, updates: list[browse.Update]) -> None:
    """Print the --latest table, grouping recent updates apart from older ones."""
    dates = [u.released for u in updates if u.released]
    if not dates:
        print("Latest update per Windows version:")
        _table(cfg, updates)
        return
    newest = max(dates)
    cutoff = str(date.fromisoformat(newest) - timedelta(days=60))
    recent = [u for u in updates if u.released and u.released >= cutoff]
    older = [u for u in updates if not u.released or u.released < cutoff]
    if older:
        print("Older versions (last update available):")
        _table(cfg, older)
        print("\nCurrently updated:")
        _table(cfg, recent)
    else:
        print("Latest update per Windows version:")
        _table(cfg, updates)


def cmd_publish(cfg: Config, db: DB, args: argparse.Namespace) -> int:
    import subprocess

    try:
        commit = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, cwd=cfg.root
        ).stdout.strip()
    except OSError:  # no git here
        commit = ""
    commit = commit or "unknown"
    out = publish.publish(cfg, db, Path(args.out), commit)
    print(f"Wrote offsets.csv, offsets.json, edrsandblast/ and MANIFEST.txt to {out}/")
    print("For a release: offsets.csv, offsets.json, MANIFEST.txt and edrsandblast.zip, "
          "which is the edrsandblast folder as one file.")
    return 0


def cmd_scans(cfg: Config, db: DB, args: argparse.Namespace) -> int:
    return 0 if resolve.check_scans(cfg, db) else 1


class _Steps:
    """Prints what an update says of its progress, a blank line before each step."""

    said = False

    def __call__(self, text: str) -> None:
        if self.said and not text.startswith(" "):
            print()
        self.said = True
        print(text)


def cmd_update(cfg: Config, db: DB, args: argparse.Namespace) -> int:
    if db.readonly:
        print(f"The database {cfg.db_path} cannot be written here: it is only read. "
              "To update it, copy the winoffsets folder to a place of yours.", file=sys.stderr)
        return 1
    say = _Steps()
    if args.terms or args.latest:
        query = " ".join(args.terms)

        def pick(updates: list[browse.Update]) -> list[browse.Update]:
            found = browse.find(updates, query) if query else updates
            return browse.latest(found) if args.latest else found

        chosen, tally = sync.some(cfg, db, pick, retry=args.retry, workers=args.workers,
                                  resolve_offsets=not args.index_only, log=say)
        if not chosen:
            print(f"No update matches '{query}'.", file=sys.stderr)
            return 1
        if say.said:
            print()
        sorted_updates = sorted(chosen, key=lambda u: (u.line, u.ubr or 0))
        if args.latest:
            _table_latest(cfg, sorted_updates)
        else:
            _table(cfg, sorted_updates)
        what = "version(s)" if args.latest else "update(s)"  # --latest: one update per version
        if args.index_only:
            print(f"{len(chosen)} {what} listed with their files; offsets not read (--index-only).")
            return 0
        # Listed, and something of it could not be fetched this time (a package, a file).
        partial = [browse.label(cfg, u) for u in sorted_updates if sync.incomplete(cfg, db, u)]
        done = resolve.outcome(tally) if tally else (
            "nothing resolved" if partial else "all already up to date")
        print(f"{len(chosen)} {what}, {done}.")
        if partial:
            print(f"Not complete: {', '.join(partial)}. The lines above say why; "
                  "run the command again to retry.")
        return 0
    sync.everything(cfg, db, retry=args.retry, workers=args.workers,
                    resolve_offsets=not args.index_only, log=say)
    if say.said:
        print()
    return cmd_status(cfg, db, args)


def _not_ok(db: DB, modules: list[str]) -> list[tuple[int, str]]:
    """The files without values, counted by what can still be done for them."""
    kinds = {
        "failed": "failed (the next update tries again)",
        "asked": "not on Microsoft's symbol server, the file or its PDB "
                 "('winoffsets update --retry' asks again)",
        "listed": "listed by Winbindex without the timestamp and the size a file is asked for "
                  "with (every update reads that list again)",
        "program": "in an update package in a form read with the ms-delta program, which was "
                   "not installed (with it, 'winoffsets update --retry' reads the package again)",
        "unread": "in an update package in a form this tool could not read",
    }
    counts = dict(db.conn.execute(
        "SELECT CASE WHEN state = 'error' THEN 'failed' "
        "WHEN sha256 LIKE 'unreadable:%' AND detail LIKE '%ms-delta%' THEN 'program' "
        "WHEN sha256 LIKE 'unreadable:%' THEN 'unread' "
        "WHEN sha256 LIKE 'unlocated:%' THEN 'asked' "
        "WHEN timestamp IS NULL OR image_size IS NULL THEN 'listed' ELSE 'asked' END, COUNT(*) "
        f"FROM binaries WHERE state NOT IN ('ok', 'new') AND module IN "
        f"({','.join('?' * len(modules))}) GROUP BY 1", modules))
    return [(counts[kind], text) for kind, text in kinds.items() if kind in counts]


def cmd_status(cfg: Config, db: DB, args: argparse.Namespace) -> int:
    print(browse.stats(cfg, db))
    states = db.counts(list(cfg.modules))
    print("binaries: " + ", ".join(
        f"{v} {k[9:].replace('_', ' ')}" for k, v in states.items() if k.startswith("binaries_")))
    left = _not_ok(db, list(cfg.modules))
    if left:
        # What is behind the states, and what asks for these files again: not the same
        # command for all of them.
        print(f"  {sum(n for n, _ in left)} not ok (-v lists the reasons by file name):")
        width = len(str(max(n for n, _ in left)))
        for n, what in left:
            print(f"    {n:>{width}} {what}")
    for module in cfg.modules.values():
        wanted = module.names
        total = db.conn.execute(
            "SELECT COUNT(*) FROM binaries WHERE module = ? AND state = 'ok'", (module.name,)
        ).fetchone()[0]
        found = dict(db.conn.execute(  # in the resolved ones: a file without PDB has few
            "SELECT o.name, COUNT(*) FROM offsets o JOIN binaries b ON b.sha256 = o.sha256 "
            "WHERE b.module = ? AND b.state = 'ok' GROUP BY o.name", (module.name,)
        ).fetchall())
        gaps = [f"{n} {found.get(n, 0)}/{total}" for n in wanted if found.get(n, 0) < total]
        print(f"{module.name}: {total} binaries resolved, {len(wanted) - len(gaps)}/"
              f"{len(wanted)} offsets found in all of them")
        if args.verbose:
            if gaps:
                print("   incomplete: " + ", ".join(gaps))
            for detail, n in db.conn.execute(
                "SELECT detail, COUNT(*) FROM binaries WHERE module = ? AND detail IS NOT NULL "
                "GROUP BY detail ORDER BY 2 DESC LIMIT 5", (module.name,)
            ):
                print(f"   {n} x {detail}")
    return 0


def cmd_search(cfg: Config, db: DB, args: argparse.Namespace) -> int:
    _table(cfg, browse.search(browse.list_updates(cfg, db), " ".join(args.terms)))
    return 0


def cmd_show(cfg: Config, db: DB, args: argparse.Namespace) -> int:
    update = _pick(cfg, browse.list_updates(cfg, db), " ".join(args.query))
    if update is None:
        return 1
    views = browse.details(cfg, db, update)
    if not args.offline and not db.readonly and sync.incomplete(cfg, db, update):
        # Fetch what is missing for this one update, then show it.
        print("Resolving what is missing for this update...", file=sys.stderr)
        log = lambda line: print(line, file=sys.stderr)  # noqa: E731
        try:
            sync.some(cfg, db, lambda ups: [u for u in ups if u.id == update.id],
                      refresh_index=False, log=log)
        except Exception as exc:  # offline: show what the database has
            print(f"Could not resolve ({exc}); showing what is stored.", file=sys.stderr)
        views = browse.details(cfg, db, update)
    modules = [m.lower() for m in args.module]
    names = [n.lower() for n in args.name]
    views = [v for v in views if not modules or any(m in v.module for m in modules)]
    # A name that is tracked and has no value in this build is not "not tracked":
    # its module is shown, with the reason or with the name marked as absent.
    absent: dict[str, list[str]] = {}
    for v in views:
        asked = [t for t in cfg.modules[v.module].names if any(n in t.lower() for n in names)]
        v.offsets[:] = [o for o in v.offsets
                        if not names or any(n in o["name"].lower() for n in names)]
        absent[v.module] = [t for t in asked if t not in {o["name"] for o in v.offsets}]
    shown = [v for v in views if v.offsets or not names or absent[v.module]]
    untracked = None if shown else (
        (f"No tracked module matches {', '.join(args.module)}." if not views
         else f"No tracked name contains {' or '.join(args.name)}.")
        + " What is tracked is listed in offsets.toml: add the module or the name there "
          "and run this again.")
    if args.json:
        if untracked:
            print(untracked, file=sys.stderr)
            return 1
        data = browse.update_as_dict(cfg, db, update)
        if modules or names:
            keep = {v.module: {o["name"] for o in v.offsets} for v in shown}
            data["modules"] = {
                m: {**d, "offsets": {k: o for k, o in d["offsets"].items() if k in keep[m]}}
                for m, d in data["modules"].items() if m in keep
            }
        print(json.dumps(data, indent=1))
        return 0
    same = browse.builds(cfg, update)
    asked = next((b for b in same if b in args.query), same[-1])
    # Installation media read from an ISO has no date.
    print("  ".join(part for part in (asked, update.kb, update.released, update.edition) if part))
    if len(same) > 1:
        print(browse.same_as(cfg, update, asked))
    if update.listed_ubr is not None:
        print(browse.listed_as(cfg, update, asked))
    if untracked:
        print(f"\n{untracked}", file=sys.stderr)
        return 1
    # What to type to resolve this update alone: a release is asked by its number and "rtm".
    again = update.build if update.ubr is not None else f"{same[0].split()[0]} rtm"
    for view in shown:
        note = (f"  [this update does not replace it; file from {view.carried_from}]"
                if view.carried_from else "")
        state = "" if view.state == "ok" else f"  [{view.state}: {view.detail}]"
        if view.state == "new":
            state = f"  [not resolved yet: run 'update {again}']"
        elif view.stale:
            state = f"  [offsets.toml changed since these were resolved: run 'update {again}']"
        elif view.state == "no_pdb":
            state = f"  [{browse.NO_PDB}]"
        elif view.state == "ok" and view.verified == 0:
            state = f"  [{browse.TWIN}]"
        if view.state == "missing":  # no file at all: the reason is all there is to say
            print(f"\n{view.module}  [{view.detail}]")
            continue
        print(f"\n{view.module}  {view.version or '(version not in the index)'}{note}{state}")
        for o in view.offsets:
            bits = f"  bits {o['bits']}" if o["bits"] else ""
            source = "pattern" if o["source"] == "scan" else o["source"]
            print(f"  {o['name']:<44} 0x{o['value']:<10X} {source}{bits}")
        if view.state in ("ok", "no_pdb") and not view.stale:
            why = "not in this file" if view.state == "ok" else "not known without the PDB"
            for name in absent[view.module]:
                print(f"  {name:<44} {'-':<12} {why}")
    return 0


def cmd_history(cfg: Config, db: DB, args: argparse.Namespace) -> int:
    modules = [m.lower() for m in args.module]
    if modules and not any(m in name for name in cfg.modules for m in modules):
        print(f"No tracked module matches {', '.join(args.module)}. What is tracked is "
              "listed in offsets.toml.", file=sys.stderr)
        return 1
    wanted = browse.tracked(cfg, args.name, modules)
    if not wanted:
        print(f"No tracked name contains {args.name}. What is tracked is listed in "
              "offsets.toml: add the name there and run 'winoffsets update'.", file=sys.stderr)
        return 1
    query = " ".join(args.terms)
    updates = browse.search(browse.list_updates(cfg, db), query)
    if not updates:
        print(f"No update matches '{query}'.", file=sys.stderr)
        return 1
    by_module: dict[str, list[str]] = {}
    for module, name in wanted:
        by_module.setdefault(module, []).append(name)
    found = {(module, name): spans for module, names in by_module.items()
             for name, spans in browse.history(cfg, db, updates, module, names).items()}
    if args.json:
        print(json.dumps([
            {"module": module, "name": name,
             "history": [browse.span_as_dict(cfg, span) for span in spans]}
            for (module, name), spans in found.items()], indent=1))
        return 0
    for at, ((module, name), spans) in enumerate(found.items()):
        print(("\n" if at else "") + f"{module}  {name}")
        edition = None
        for span in spans:
            if span.edition != edition:
                edition = span.edition
                print(f"\n{edition}")
            row = browse.span_as_dict(cfg, span)
            where = row["from"] if span.updates == 1 else f"{row['from']} to {row['to']}"
            since, until = row["released_from"], row["released_to"]
            # Installation media read from an ISO has no date of its own.
            dates = since if since == until else f"{since} to {until}".strip()
            if span.value is None:
                print(f"  {where:<30} {'-':<12} {span.why}")
                continue
            notes = [dates, "pattern" if span.source == "scan" else "",
                     f"bits {span.bits}" if span.bits else ""]
            print(f"  {where:<30} {row['value']:<12} {'  '.join(n for n in notes if n)}".rstrip())
    return 0


def cmd_pull(cfg: Config, db: DB, args: argparse.Namespace) -> int:
    update = _pick(cfg, browse.list_updates(cfg, db), " ".join(args.query))
    if update is None:
        return 1
    modules = [m.lower() for m in args.module] or None
    problems: list[str] = []
    files = browse.pull(cfg, db, update, Path(args.out), modules, args.pdb, problems)
    for path in files:
        print(path)
    for problem in problems:
        print(f"Not downloaded: {problem}", file=sys.stderr)
    if not files and not problems:
        print("Nothing to download: no tracked module matches.", file=sys.stderr)
    return 0 if files and not problems else 1  # 1 as soon as something asked for is missing


def cmd_export(cfg: Config, db: DB, args: argparse.Namespace) -> int:
    updates = browse.find(browse.list_updates(cfg, db), " ".join(args.terms))
    if args.format == "edrsandblast":
        counts, clashes = edr.write(cfg, db, updates, Path(args.out or "edrsandblast"))
        for name, rows in counts.items():
            print(f"{name}: {rows} file versions")
        for clash in clashes:
            print(f"warning: {clash} has two sets of values, first one kept", file=sys.stderr)
        return 0
    text = browse.export(cfg, db, updates, args.format)
    if args.out:
        # As it is: the rows of a CSV end the way the csv module writes them.
        Path(args.out).write_text(text, encoding="utf-8", newline="")
        print(f"Wrote {len(updates)} updates to {args.out}")
    else:
        sys.stdout.write(text)
    return 0


def cmd_tui(cfg: Config, db: DB, args: argparse.Namespace) -> int:
    from .tui import run

    run(cfg, db)
    return 0


def _config_path(given: str | None) -> Path:
    """offsets.toml: the one given, else in the current folder, else next to the code."""
    if given:
        return Path(given)
    here = Path("offsets.toml")
    return here if here.is_file() else Path(__file__).resolve().parent.parent / "offsets.toml"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="winoffsets", description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-c", "--config", help="path to offsets.toml")
    sub = parser.add_subparsers(dest="command", title="commands", metavar="")

    p = sub.add_parser("update", help="sync new updates and resolve missing offsets")
    p.add_argument("terms", nargs="*",
                   help="only these updates, e.g. 26100.4351 or KB5060533 (default: all)")
    p.add_argument("--latest", action="store_true",
                   help="only the newest update of each Windows version")
    p.add_argument("--index-only", action="store_true", help="do not resolve offsets")
    p.add_argument("--retry", action="store_true",
                   help="ask again for the files and PDBs that could not be had before")
    p.add_argument("--workers", type=int, default=6)
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(func=cmd_update)

    p = sub.add_parser("status", help="coverage summary")
    p.add_argument("-v", "--verbose", action="store_true", help="list incomplete offsets")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("search", help="list updates matching KB, build.UBR, edition, date")
    p.add_argument("terms", nargs="*")
    p.set_defaults(func=cmd_search)

    p = sub.add_parser("show", help="offsets for one update")
    p.add_argument("query", nargs="+", help="build.UBR or KB number")
    p.add_argument("-m", "--module", action="append", default=[],
                   help="only this module (part of the name is enough)")
    p.add_argument("-n", "--name", action="append", default=[],
                   help="only offsets whose name contains this text")
    p.add_argument("--json", action="store_true")
    p.add_argument("--offline", action="store_true",
                   help="do not download anything, show what is stored")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("history", help="one offset across the updates: where its value changes")
    p.add_argument("name", help="offset name; part of it is enough")
    p.add_argument("terms", nargs="*",
                   help="search terms that limit the updates, e.g. server 2022 or 2025-06")
    p.add_argument("-m", "--module", action="append", default=[],
                   help="only this module (part of the name is enough)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_history)

    p = sub.add_parser("pull", help="download the binaries of one update")
    p.add_argument("query", nargs="+")
    p.add_argument("-m", "--module", action="append", default=[], help="limit to a module")
    p.add_argument("--pdb", action="store_true", help="also download the PDBs")
    p.add_argument("-o", "--out", default="pulled")
    p.set_defaults(func=cmd_pull)

    p = sub.add_parser("export", help="export offsets as CSV, JSON or EDRSandblast files")
    p.add_argument("terms", nargs="*", help="optional search terms to limit the export")
    p.add_argument("-f", "--format", choices=("csv", "json", "edrsandblast"), default="csv",
                   help="edrsandblast: the four offset files EDRSandblast reads")
    p.add_argument("-o", "--out", help="output file (a folder for edrsandblast)")
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("scans", help="check the byte patterns on the builds that have a PDB")
    p.set_defaults(func=cmd_scans)

    p = sub.add_parser("publish", help="write all the files of a release into export/")
    p.add_argument("-o", "--out", default="export", help="output folder (default: export)")
    p.set_defaults(func=cmd_publish)

    # The same as no argument at all, which the help says first: kept out of the command list.
    sub.add_parser("tui").set_defaults(func=cmd_tui)

    argv = list(sys.argv[1:] if argv is None else argv)
    # What comes before the command: -c and -h are ours, any other option is
    # one of the command's that was typed first.
    takes_a_value = {name for command in sub.choices.values() for action in command._actions
                     if action.nargs != 0 for name in action.option_strings}
    ours, early, at = [], [], 0
    while at < len(argv) and argv[at].startswith("-"):
        if argv[at] in ("-c", "--config"):
            ours += argv[at : at + 2]
            at += 2
        elif argv[at].startswith(("-c", "--config=", "-h", "--help")):
            ours.append(argv[at])
            at += 1
        else:
            width = 2 if argv[at] in takes_a_value else 1
            early += argv[at : at + width]
            at += width
    rest = argv[at:]
    args = parser.parse_args(ours)
    if rest or early:
        # "winoffsets 19045.5965" means "winoffsets show 19045.5965".
        named = bool(rest) and rest[0] in sub.choices
        command = rest[0] if named else "show"
        # Options and words in any order: "20348 -n token latest".
        args = sub.choices[command].parse_intermixed_args(early + rest[named:], namespace=args)
        args.command = command
    path = _config_path(args.config)
    if not path.is_file():
        parser.exit(2, f"winoffsets: {path} not found. Run it from the winoffsets folder, "
                       "or give the file with -c.\n")
    try:
        cfg = load(path)
    except ConfigError as exc:
        parser.exit(2, f"winoffsets: {exc}\n")
    try:
        db = DB(cfg.db_path)
    except sqlite3.Error as exc:
        parser.exit(2, f"winoffsets: the database {cfg.db_path} cannot be opened ({exc})\n")
    try:
        return (args.func if args.command else cmd_tui)(cfg, db, args)
    except KeyboardInterrupt:
        print("\nStopped. What was read until now is kept: the same command goes on from "
              "there.", file=sys.stderr)
        return 130
    finally:
        db.close()
