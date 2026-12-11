"""Offset files in the format EDRSandblast reads (NtoskrnlOffsets.csv and friends).

One row per file version, values in lowercase hex without prefix, 0 when the
name does not exist in that version.  Columns are those of EDRSandblast.
"""

from __future__ import annotations

import re
from pathlib import Path

from . import browse
from .config import Config
from .db import DB

# file name, module, key column, then (EDRSandblast column, our name)
FILES = (
    ("NtoskrnlOffsets.csv", "ntoskrnl.exe", "ntoskrnlVersion", (
        ("PspCreateProcessNotifyRoutine", "PspCreateProcessNotifyRoutine"),
        ("PspCreateThreadNotifyRoutine", "PspCreateThreadNotifyRoutine"),
        ("PspLoadImageNotifyRoutine", "PspLoadImageNotifyRoutine"),
        ("_EPROCESS_Protection", "_EPROCESS.Protection"),
        ("EtwThreatIntProvRegHandle", "EtwThreatIntProvRegHandle"),
        ("_ETW_REG_ENTRY_GuidEntry", "_ETW_REG_ENTRY.GuidEntry"),
        ("_ETW_GUID_ENTRY_ProviderEnableInfo", "_ETW_GUID_ENTRY.ProviderEnableInfo"),
        ("PsProcessType", "PsProcessType"),
        ("PsThreadType", "PsThreadType"),
        ("_OBJECT_TYPE_CallbackList", "_OBJECT_TYPE.CallbackList"),
        ("SeCiCallbacks", "SeCiCallbacks"),
    )),
    ("WdigestOffsets.csv", "wdigest.dll", "wdigestVersion", (
        ("g_fParameter_UseLogonCredential", "g_fParameter_UseLogonCredential"),
        ("g_IsCredGuardEnabled", "g_IsCredGuardEnabled"),
    )),
    ("CiOffsets.csv", "ci.dll", "ciVersion", (
        ("g_CiOptions", "g_CiOptions"),
        ("CiValidateImageHeader", "CiValidateImageHeader"),
    )),
    ("FltmgrOffsets.csv", "fltmgr.sys", "fltmgrVersion", (
        ("FltGlobals", "FltGlobals"),
        ("_GLOBALS_FrameList", "_GLOBALS.FrameList"),
        ("_FLT_RESOURCE_LIST_HEAD_rList", "_FLT_RESOURCE_LIST_HEAD.rList"),
        ("_FLTP_FRAME_Links", "_FLTP_FRAME.Links"),
        ("_FLTP_FRAME_RegisteredFilters", "_FLTP_FRAME.RegisteredFilters"),
        ("_FLT_OBJECT_PrimaryLink", "_FLT_OBJECT.PrimaryLink"),
        ("_FLT_FILTER_DriverObject", "_FLT_FILTER.DriverObject"),
        ("_FLT_FILTER_InstanceList", "_FLT_FILTER.InstanceList"),
        ("_DRIVER_OBJECT_DriverInit", "_DRIVER_OBJECT.DriverInit"),
        ("_FLT_INSTANCE_CallbackNodes", "_FLT_INSTANCE.CallbackNodes"),
        ("_FLT_INSTANCE_FilterLink", "_FLT_INSTANCE.FilterLink"),
    )),
)

_VERSION = re.compile(r"^\d+\.\d+\.(\d+)\.(\d+)$")


def tables(cfg: Config, db: DB, updates: list[browse.Update]) -> tuple[dict, list[str]]:
    """{file name: (header, rows)} for *updates*, and the versions seen with two sets of values."""
    wanted = {module: (name, key, columns) for name, module, key, columns in FILES}
    found: dict[str, dict[tuple[int, int], tuple]] = {m: {} for m in wanted}
    clashes: list[str] = []
    for update in updates:
        for view in browse.details(cfg, db, update):
            match = _VERSION.match(view.version or "")
            if view.module not in wanted or view.state not in ("ok", "no_pdb") or not match:
                continue
            ours = {o["name"]: o["value"] for o in view.offsets}
            # Without its PDB a file has what the byte patterns located and no more. Its
            # row is written when that is every column: a 0 says that the name does not
            # exist in the file, which nobody knows of a name that was not looked up.
            if view.state == "no_pdb" and any(n not in ours for _, n in wanted[view.module][2]):
                continue
            values = tuple(ours.get(name, 0) for _, name in wanted[view.module][2])
            version = (int(match[1]), int(match[2]))
            known = found[view.module].setdefault(version, values)
            if known != values:
                clashes.append(f"{view.module} {view.version}")
    out = {}
    for module, (name, key, columns) in wanted.items():
        stem, _, ext = module.rpartition(".")
        rows = [
            [f"{stem}_{build}-{rev}.{ext}", *(f"{v:x}" for v in values)]
            for (build, rev), values in sorted(found[module].items())
        ]
        out[name] = ([key, *(c for c, _ in columns)], rows)
    return out, sorted(set(clashes))


def write(cfg: Config, db: DB, updates: list[browse.Update], folder: Path) -> tuple[dict, list[str]]:
    """Write the four files to *folder*; returns {file name: row count} and the clashes."""
    built, clashes = tables(cfg, db, updates)
    folder.mkdir(parents=True, exist_ok=True)
    counts = {}
    for name, (header, rows) in built.items():
        text = "".join(",".join(row) + "\n" for row in [header, *rows])
        (folder / name).write_text(text, encoding="utf-8", newline="")
        counts[name] = len(rows)
    return counts, clashes
