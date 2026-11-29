"""Load offsets.toml: settings, Windows editions, and the offsets wanted per module."""

from __future__ import annotations

import hashlib
import json
import tomllib
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Edition:
    label: str  # Winbindex version label, e.g. "22H2" or "11-24H2"
    name: str
    build: int  # build number winver reports, e.g. 19045
    line: int  # build number the binaries carry, e.g. 19041
    aliases: tuple[str, ...] = ()
    catalog_title: str | None = None  # set: not in Winbindex, use the Update Catalog
    history_url: str | None = None  # update-history page, when not on the default one
    released: str = ""  # first day this build number existed, when it shares a line
    media: str = ""  # installation ISO (URL or path) holding the release files


@dataclass(frozen=True)
class Symbol:
    name: str  # name the offset is stored under
    candidates: tuple[str, ...]  # PDB names to try, in order


@dataclass(frozen=True)
class Scan:
    name: str
    pattern: bytes
    mask: bytes
    disp_offset: int
    min_build: int
    max_build: int


@dataclass(frozen=True)
class Module:
    name: str
    symbols: tuple[Symbol, ...]
    fields: tuple[str, ...]  # "Struct.Member"
    scans: tuple[Scan, ...]
    digest: str  # changes whenever this module's wanted offsets change


@dataclass(frozen=True)
class Config:
    root: Path
    db_path: Path
    cache_dir: Path
    cache_limit_gb: float
    editions: tuple[Edition, ...]
    modules: dict[str, Module]

    def editions_for_line(self, line: int) -> list[Edition]:
        return [e for e in self.editions if e.line == line]

    def edition(self, label: str) -> Edition | None:
        return next((e for e in self.editions if e.label == label), None)


def parse_symbol(entry: str) -> Symbol:
    """``"Name"`` or ``"Name = PdbName | OtherPdbName"``."""
    name, _, rest = entry.partition("=")
    name = name.strip()
    candidates = tuple(c.strip() for c in rest.split("|") if c.strip()) or (name,)
    return Symbol(name, candidates)


def parse_pattern(text: str) -> tuple[bytes, bytes]:
    """Hex bytes with ``??`` wildcards -> (pattern, mask)."""
    pattern, mask = bytearray(), bytearray()
    for token in text.split():
        wild = token == "??"
        pattern.append(0 if wild else int(token, 16))
        mask.append(0 if wild else 0xFF)
    return bytes(pattern), bytes(mask)


def _module(name: str, raw: dict) -> Module:
    scans = []
    for s in raw.get("scan", []):
        pattern, mask = parse_pattern(s["pattern"])
        scans.append(
            Scan(
                name=s["name"],
                pattern=pattern,
                mask=mask,
                disp_offset=s.get("disp_offset", len(pattern)),
                min_build=s.get("min_build", 0),
                max_build=s.get("max_build", 999999),
            )
        )
    for f in raw.get("fields", []):
        if "." not in f:
            raise ValueError(f"{name}: field '{f}' must be written Struct.Member")
    digest = hashlib.sha256(json.dumps(raw, sort_keys=True).encode()).hexdigest()[:16]
    # An entry listed twice counts once.
    symbols = {s.name: s for s in map(parse_symbol, reversed(raw.get("symbols", [])))}
    return Module(
        name=name.lower(),
        symbols=tuple(reversed(symbols.values())),
        fields=tuple(dict.fromkeys(raw.get("fields", []))),
        scans=tuple(scans),
        digest=digest,
    )


def load(path: Path) -> Config:
    path = path.resolve()
    with path.open("rb") as f:
        raw = tomllib.load(f)
    root = path.parent
    settings = raw.get("settings", {})
    editions = tuple(
        Edition(
            label=e["label"],
            name=e["name"],
            build=e["build"],
            line=e.get("line", e["build"]),
            aliases=tuple(e.get("aliases", [])),
            catalog_title=e.get("catalog_title"),
            history_url=e.get("history_url"),
            released=e.get("released", ""),
            media=e.get("media", ""),
        )
        for e in raw.get("editions", [])
    )
    modules = {n.lower(): _module(n, m) for n, m in raw.get("modules", {}).items()}
    return Config(
        root=root,
        db_path=root / settings.get("database", "winoffsets.db"),
        cache_dir=root / settings.get("cache_dir", "cache"),
        cache_limit_gb=float(settings.get("cache_limit_gb", 10)),
        editions=editions,
        modules=modules,
    )
