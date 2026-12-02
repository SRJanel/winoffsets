"""Load offsets.toml: settings, Windows editions, and the offsets wanted per module."""

from __future__ import annotations

import hashlib
import json
import tomllib
from dataclasses import dataclass
from pathlib import Path


class ConfigError(ValueError):
    """A mistake in offsets.toml, worded for the person who edits the file."""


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

    @property
    def names(self) -> list[str]:
        """Every name tracked for this module: symbols, structure members, patterns."""
        return list(dict.fromkeys(
            [s.name for s in self.symbols] + list(self.fields) + [s.name for s in self.scans]))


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
        if not wild and not (len(token) == 2 and all(c in "0123456789abcdefABCDEF" for c in token)):
            raise ConfigError(f"'{token}' in a pattern is neither a byte in hex (48, 8D) nor ??")
        pattern.append(0 if wild else int(token, 16))
        mask.append(0 if wild else 0xFF)
    return bytes(pattern), bytes(mask)


# What can be written where. A key that is not listed is refused: left alone,
# a misspelt one ("symbol" for "symbols") would be ignored without a word.
_KEYS = {
    "the file": {"settings": dict, "editions": list, "modules": dict},
    "[settings]": {"database": str, "cache_dir": str, "cache_limit_gb": (int, float)},
    "[[editions]]": {
        "label": str, "name": str, "build": int, "line": int, "aliases": list,
        "catalog_title": str, "history_url": str, "released": str, "media": str,
    },
    "a module": {"symbols": list, "fields": list, "scan": list},
    "a scan": {
        "name": str, "pattern": str, "disp_offset": int, "min_build": int, "max_build": int,
    },
}
_KINDS = {str: "text in quotes", int: "a whole number", list: "a list in [ ]", dict: "a table",
          (int, float): "a number"}


def _check(where: str, raw: object, kind: str, required: tuple[str, ...] = ()) -> dict:
    """*raw* as a table holding known keys of the right type, or a ConfigError naming *where*."""
    known = _KEYS[kind]
    if not isinstance(raw, dict):
        raise ConfigError(f"{where} must be a table of keys and values")
    for key, value in raw.items():
        if key not in known:
            raise ConfigError(f"{where}: unknown key '{key}'. Known: {', '.join(known)}")
        if not isinstance(value, known[key]) or isinstance(value, bool):
            raise ConfigError(f"{where}: {key} must be {_KINDS[known[key]]}")
    for key in required:
        if key not in raw:
            raise ConfigError(f"{where}: {key} is missing")
    return raw


def _names(where: str, key: str, raw: dict) -> list[str]:
    """A list of names; one written without its brackets would be read letter by letter."""
    names = raw.get(key, [])
    if not all(isinstance(n, str) and n.strip() for n in names):
        raise ConfigError(f'{where}: {key} must be a list of names in quotes, like ["A", "B"]')
    return names


def _module(name: str, raw: dict) -> Module:
    where = f'[modules."{name}"]'
    _check(where, raw, "a module")
    scans = []
    for s in raw.get("scan", []):
        _check(f"a scan of {where}", s, "a scan", required=("name", "pattern"))
        try:
            pattern, mask = parse_pattern(s["pattern"])
        except ConfigError as exc:
            raise ConfigError(f"scan {s['name']} of {where}: {exc}") from None
        if not any(mask):
            raise ConfigError(f"scan {s['name']} of {where}: the pattern has no byte to look for")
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
    for f in _names(where, "fields", raw):
        if "." not in f:
            raise ConfigError(f"{where}: field '{f}' must be written Struct.Member")
    _names(where, "symbols", raw)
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
    """Read offsets.toml. A mistake in it is a ConfigError that says where it is."""
    path = path.resolve()
    try:
        with path.open("rb") as f:
            raw = tomllib.load(f)
        return _config(path.parent, raw)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: {exc}") from None
    except ConfigError as exc:
        raise ConfigError(f"{path}: {exc}") from None


def _config(root: Path, raw: dict) -> Config:
    _check("the file", raw, "the file")
    settings = _check("[settings]", raw.get("settings", {}), "[settings]")
    editions = tuple(
        Edition(
            label=e["label"],
            name=e["name"],
            build=e["build"],
            line=e.get("line", e["build"]),
            aliases=tuple(_names(f"[[editions]] {e['label']}", "aliases", e)),
            catalog_title=e.get("catalog_title"),
            history_url=e.get("history_url"),
            released=e.get("released", ""),
            media=e.get("media", ""),
        )
        for e in raw.get("editions", [])
        if _check(f"[[editions]] {e.get('label', '') if isinstance(e, dict) else ''}".rstrip(), e,
                  "[[editions]]", required=("label", "name", "build"))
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
