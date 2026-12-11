"""Resolve the offsets wanted by offsets.toml for each indexed binary."""

from __future__ import annotations

import hashlib
import sqlite3
import struct
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from .catalog import UNREADABLE
from .config import Config, Module, Scan
from .db import DB, version_key
from .pdb import PDB, Ambiguous
from .pe import PE
from .symsrv import NotAvailable, Store

Offset = tuple[str, str, int, str | None, str]  # name, kind, value, bits, source


@dataclass
class Result:
    sha256: str
    state: str
    detail: str | None = None
    pdb: tuple[str, str, int] | None = None
    offsets: list[Offset] = field(default_factory=list)
    hash_verified: bool | None = None  # None: the PE was not needed this time


def scan_target(pe: PE, scan: Scan) -> int | None:
    """RVA referenced by the RIP-relative displacement at a pattern match.

    Returns a value only when every match in the code sections points at
    the same target.
    """
    fixed = scan.pattern[: scan.mask.index(0)] if 0 in scan.mask else scan.pattern
    targets: set[int] = set()
    for section in pe.code_sections():
        code = pe.data[section.raw_ptr : section.raw_ptr + section.raw_size]
        pos = code.find(fixed)
        while pos != -1:
            disp_at = pos + scan.disp_offset
            if pos + len(scan.pattern) <= len(code) and 0 <= disp_at <= len(code) - 4 and all(
                not m or code[pos + i] == p
                for i, (p, m) in enumerate(zip(scan.pattern, scan.mask))
            ):
                disp = struct.unpack_from("<i", code, disp_at)[0]
                targets.add(section.vaddr + disp_at + 4 + disp)
            pos = code.find(fixed, pos + 1)
    return targets.pop() if len(targets) == 1 else None


def resolve_binary(store: Store, module: Module, row: sqlite3.Row) -> Result:
    sha256 = row["sha256"]
    if row["timestamp"] is None or row["image_size"] is None:
        if sha256.startswith("unlocated:"):
            return Result(sha256, "unavailable", "not on the symbol server")
        if sha256.startswith("unreadable:"):
            # Why it could not be read was recorded with it, when its package was read.
            return Result(sha256, "unavailable", row["detail"] or UNREADABLE)
        return Result(sha256, "unavailable", "index has no timestamp/image size")

    pe: PE | None = None
    hash_verified: bool | None = None

    def load_pe() -> PE:
        nonlocal pe, hash_verified
        if pe is None:
            path = store.pe(module.name, row["timestamp"], row["image_size"])
            data = path.read_bytes()
            pe = PE(data)
            if (pe.machine, pe.timestamp, pe.image_size) != (
                0x8664, row["timestamp"], row["image_size"],
            ):
                path.unlink()
                pe = None
                raise NotAvailable("symbol server returned a different binary")
            # The symbol server's copy can differ from the shipped file in its
            # signature only; record whether it is byte-identical to the index.
            hash_verified = hashlib.sha256(data).hexdigest() == sha256
        return pe

    try:
        pdb_ref = (
            (row["pdb_name"], row["pdb_guid"], row["pdb_age"])
            if row["pdb_guid"]
            else load_pe().pdb_reference()
        )
    except NotAvailable as exc:
        return Result(sha256, "unavailable", str(exc))
    except (OSError, ValueError) as exc:
        return Result(sha256, "error", str(exc))

    offsets: list[Offset] = []
    notes: list[str] = []
    no_pdb: str | None = None
    try:
        with PDB(store.pdb(*pdb_ref)) as pdb:
            for symbol in module.symbols:
                for candidate in symbol.candidates:
                    try:
                        rva = pdb.symbol(candidate)
                    except Ambiguous as exc:
                        notes.append(str(exc))
                        continue
                    if rva is not None:
                        offsets.append((symbol.name, "symbol", rva, None, "pdb"))
                        break
            for entry in module.fields:
                struct_name, member = entry.split(".", 1)
                found = (pdb.members(struct_name) or {}).get(member)
                if found:
                    offsets.append((entry, "field", found[0], found[1], "pdb"))
    except NotAvailable as exc:
        # Microsoft has not published it, or not yet. The byte patterns are still tried:
        # what they locate is all there is until the PDB is there.
        no_pdb = f"PDB {exc}"
    except (OSError, ValueError, struct.error) as exc:
        return Result(sha256, "error", f"PDB: {exc}", pdb_ref, hash_verified=hash_verified)

    build = (version_key(row["version"]) + (0, 0, 0))[2]
    for scan in module.scans:
        if scan.name in {o[0] for o in offsets} or not scan.min_build <= build <= scan.max_build:
            continue
        try:
            rva = scan_target(load_pe(), scan)
        except (NotAvailable, OSError, ValueError) as exc:
            notes.append(f"scan skipped ({exc})")
            break
        if rva is not None:
            offsets.append((scan.name, "symbol", rva, None, "scan"))

    if no_pdb:
        # Not "ok": the file is asked for again with --retry, and nothing reads the
        # names without a value as names this build does not have.
        return Result(sha256, "no_pdb", "; ".join([no_pdb, *notes]), pdb_ref, offsets,
                      hash_verified)
    return Result(sha256, "ok", "; ".join(notes) or None, pdb_ref, offsets, hash_verified)


# How a binary came out, in the words of the progress line.
STATES = {"unavailable": "not available", "no_pdb": "without a PDB", "error": "failed"}


def outcome(tally: dict[str, int]) -> str:
    """What became of the binaries of a run: '18 binaries resolved', and the others if any."""
    done = tally.get("ok", 0)
    others = ", ".join(f"{n} {STATES.get(state, state)}"
                       for state, n in sorted(tally.items()) if state != "ok" and n)
    return (f"{done} {'binary' if done == 1 else 'binaries'} resolved"
            + (f", {sum(tally.values()) - done} not ({others})" if others else ""))


def resolve_all(
    cfg: Config, db: DB, *, retry: bool = False, workers: int = 6, log=print,
    only: set[str] | None = None,
) -> dict[str, int]:
    """Resolve every binary whose offsets are missing or stale.

    *only* limits the work to those binaries (SHA-256), to refresh a few updates.
    """
    store = Store(cfg.cache_dir, cfg.cache_limit_gb)
    rows = db.pending({m.name: m.digest for m in cfg.modules.values()}, retry)
    if only is not None:
        rows = [r for r in rows if r["sha256"] in only]
    # A file that could not be had (its package holds it in a form that is not read, or
    # the symbol server does not have it) is no binary to resolve. Why there is none is
    # recorded; it was said when its update was read, and is not counted here.
    had = [r for r in rows if r["timestamp"] is not None and r["image_size"] is not None]
    for row in rows:
        if row not in had:
            module = cfg.modules[row["module"]]
            result = resolve_binary(store, module, row)
            db.save_result(result.sha256, result.state, result.detail, module.digest,
                           result.pdb, result.offsets, result.hash_verified)
    rows = had
    tally: dict[str, int] = {}
    if not rows:
        return tally
    # Most often they are all new: the files of updates just listed. Others are
    # ones to read again, after a change of offsets.toml or a failure.
    which = "new " if all(r["state"] == "new" for r in rows) else ""
    what = "binary" if len(rows) == 1 else "binaries"
    log(f"Resolving {len(rows)} {which}{what} (reading offsets from Microsoft's PDB files)...")
    with ThreadPoolExecutor(workers) as pool:
        futures = {
            pool.submit(resolve_binary, store, cfg.modules[r["module"]], r): r for r in rows
        }
        try:
            for done, future in enumerate(as_completed(futures), 1):
                row = futures[future]
                module = cfg.modules[row["module"]]
                try:
                    result = future.result()
                except Exception as exc:  # keep the batch going; the row is retried next run
                    result = Result(row["sha256"], "error", f"{type(exc).__name__}: {exc}")
                db.save_result(
                    result.sha256, result.state, result.detail, module.digest,
                    result.pdb, result.offsets, result.hash_verified,
                )
                tally[result.state] = tally.get(result.state, 0) + 1
                if done % 25 == 0 or done == len(rows):
                    store.trim()
                    summary = ", ".join(
                        f"{n} {STATES.get(s, s)}" for s, n in sorted(tally.items()))
                    log(f"  {done} of {len(rows)} done ({summary})")
        except BaseException:
            # Stopped (Ctrl-C): the files not begun are dropped. Left to the pool, every
            # one of them would be downloaded first, and its result thrown away.
            pool.shutdown(wait=False, cancel_futures=True)
            raise
    return tally


def check_scans(cfg: Config, db: DB, log=print) -> bool:
    """Run every configured pattern on the binaries whose PDB has the symbol.

    A pattern is only trusted for builds without a PDB if it gives the PDB's
    answer everywhere else.  Returns True when no pattern disagrees with a PDB.
    """
    from .browse import family_name

    store = Store(cfg.cache_dir, cfg.cache_limit_gb)

    def shipped_in(sha256: str) -> tuple[int, str]:
        """(servicing line, 'line.ubr KB, ...') of the updates that ship a binary."""
        found = db.conn.execute(
            "SELECT u.line, u.ubr, u.kb FROM update_files f JOIN updates u ON u.id = f.update_id "
            "WHERE f.sha256 = ? ORDER BY u.ubr", (sha256,),
        ).fetchall()
        if not found:
            return 0, "no update"
        builds = dict.fromkeys(
            f"{line}.{ubr} {kb}" if ubr is not None else f"{line} release media"
            for line, ubr, kb in found
        )
        return found[0][0], ", ".join(builds)

    clean = True
    for module in cfg.modules.values():
        for name in dict.fromkeys(s.name for s in module.scans):
            scans = [s for s in module.scans if s.name == name]
            rows = db.conn.execute(
                "SELECT b.*, o.value FROM binaries b JOIN offsets o USING (sha256) "
                "WHERE b.module = ? AND o.name = ? AND o.source = 'pdb'",
                (module.name, name),
            ).fetchall()
            per_line: dict[int, list[int]] = {}  # line -> [match, no match, wrong]
            problems: list[str] = []
            for row in rows:
                line, builds = shipped_in(row["sha256"])
                build = (version_key(row["version"]) + (0, 0, 0))[2] or line
                try:
                    pe = PE(store.pe(module.name, row["timestamp"], row["image_size"]).read_bytes())
                except (NotAvailable, OSError, ValueError):
                    continue
                found = next(
                    (rva for s in scans if s.min_build <= build <= s.max_build
                     and (rva := scan_target(pe, s)) is not None),
                    None,
                )
                counts = per_line.setdefault(line, [0, 0, 0])
                version = row["version"] or "version unknown"
                if found == row["value"]:
                    counts[0] += 1
                elif found is None:
                    counts[1] += 1
                    problems.append(f"NO MATCH  {version}  (PDB 0x{row['value']:X})  in {builds}")
                else:
                    counts[2] += 1
                    problems.append(
                        f"WRONG     {version}  pattern 0x{found:X}, PDB 0x{row['value']:X}  in {builds}"
                    )
            store.trim()
            totals = [sum(c[i] for c in per_line.values()) for i in range(3)]
            log(f"{module.name}  {name}")
            log(f"  compared with the PDB on {sum(totals)} binaries: "
                f"{totals[0]} match, {totals[1]} no match, {totals[2]} wrong")
            for line in sorted(per_line):
                match, silent, wrong = per_line[line]
                detail = f"{match} match" + (f", {silent} no match" if silent else "") + (
                    f", {wrong} WRONG" if wrong else "")
                log(f"    {family_name(cfg, line):<44} {detail}")
            for problem in problems:
                log(f"  {problem}")
            used = db.conn.execute(
                "SELECT b.sha256, b.version, o.value FROM binaries b JOIN offsets o USING (sha256) "
                "WHERE b.module = ? AND o.name = ? AND o.source = 'scan'", (module.name, name),
            ).fetchall()
            for sha256, version, value in used:
                log(f"  used (no PDB): 0x{value:X}  {version or 'version unknown'}  "
                    f"in {shipped_in(sha256)[1]}")
            clean = clean and not totals[2]
    return clean


def fill_versions(cfg: Config, db: DB, log=print, only: set[str] | None = None) -> None:
    """Read the version of indexed files that came without one.

    Only byte-verified files are used: a look-alike copy may be stamped with
    another build's version. *only* limits the work to those binaries (SHA-256).
    """
    rows = db.conn.execute(
        "SELECT * FROM binaries WHERE version IS NULL AND state IN ('ok', 'no_pdb') "
        "AND verified = 1"
    ).fetchall()
    if only is not None:
        rows = [r for r in rows if r["sha256"] in only]
    if not rows:
        return
    store = Store(cfg.cache_dir, cfg.cache_limit_gb)
    filled = 0
    for row in rows:
        try:
            data = store.pe(row["module"], row["timestamp"], row["image_size"]).read_bytes()
        except (NotAvailable, OSError):
            continue
        if hashlib.sha256(data).hexdigest() != row["sha256"]:
            continue
        version = PE(data).file_version()
        if version:
            db.conn.execute(
                "UPDATE binaries SET version = ? WHERE sha256 = ?", (version, row["sha256"])
            )
            filled += 1
    db.conn.commit()
    store.trim()
    log(f"Read the version of {filled} of {len(rows)} files that had none")
