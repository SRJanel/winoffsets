"""Fetch PEs and PDBs from the Microsoft symbol server into a size-capped local cache.

The cache uses the standard symbol-store layout, so it can also be used as a
local symbol path by debuggers.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
import time
from pathlib import Path

import requests

SERVER = "https://msdl.microsoft.com/download/symbols"
HEADERS = {"User-Agent": "Microsoft-Symbol-Server/10.0.0.0"}
_EVICT_MIN_AGE = 600  # never evict files touched in the last 10 minutes


class NotAvailable(Exception):
    """The symbol server does not have the file (or returned something else)."""


class Store:
    def __init__(self, cache_dir: Path, limit_gb: float) -> None:
        self.dir = cache_dir
        self.limit = int(limit_gb * 1024**3)
        self._local = threading.local()

    @property
    def _session(self) -> requests.Session:
        if not hasattr(self._local, "session"):
            self._local.session = requests.Session()
        return self._local.session

    def pe(self, module: str, timestamp: int, image_size: int) -> Path:
        """Return the cached PE for a symbol-server key, downloading it when needed."""
        key = f"{timestamp:08X}{image_size:x}"
        path = self.dir / module / key / module
        if path.is_file():
            os.utime(path)
            return path
        self._download(f"{SERVER}/{module}/{key}/{module}", path)
        return path

    def locate(self, module: str, timestamp: int, file_size: int, hint: int = 0,
               tick=None) -> int | None:
        """Find the image size the symbol server files a binary under.

        Only the timestamp and file size are known (from a delta header), so
        page-aligned sizes around the file size are probed, closest to
        ``file_size + hint`` first: a few, which a good hint makes enough,
        then 64 at a time. *tick* is called after each group that had nothing.
        """
        base = (file_size + 0xFFF) & ~0xFFF
        span = 0xA00000 if file_size > 4 << 20 else 0x100000  # kernels have large BSS
        sizes = sorted(range(max(base - 0x40000, 0x1000), base + span, 0x1000),
                       key=lambda s: abs(s - base - hint))

        def exists(size: int) -> bool:
            url = f"{SERVER}/{module}/{timestamp:08X}{size:x}/{module}"
            for attempt in range(4):
                try:
                    status = self._session.head(
                        url, headers=HEADERS, timeout=30, allow_redirects=True
                    ).status_code
                    if status == 405:
                        # The server refuses a HEAD for some keys ("Allow: GET"), whether
                        # a file is there or not. A GET of the first byte tells which.
                        with self._session.get(url, headers={**HEADERS, "Range": "bytes=0-0"},
                                               stream=True, timeout=30) as resp:
                            status = 200 if resp.status_code == 206 else resp.status_code
                except requests.RequestException:
                    status = None
                if status in (200, 404):
                    return status == 200
                time.sleep(2 * (attempt + 1))
            # A failed probe must not be mistaken for "not on the server".
            raise NotAvailable(f"{module}: symbol server did not answer")

        with ThreadPoolExecutor(16) as pool:
            start = 0
            while start < len(sizes):
                batch = sizes[start : start + (64 if start else 8)]
                start += len(batch)
                hits = [s for s, ok in zip(batch, pool.map(exists, batch)) if ok]
                if hits:
                    return hits[0]
                if tick:
                    tick()
        return None

    def pdb(self, name: str, guid: str, age: int) -> Path:
        key = f"{guid}{age:X}"
        path = self.dir / name / key / name
        if path.is_file():
            os.utime(path)
            return path
        try:
            self._download(f"{SERVER}/{name}/{key}/{name}", path)
        except NotAvailable:
            packed = path.with_name(name[:-1] + "_")
            self._download(f"{SERVER}/{name}/{key}/{packed.name}", packed)
            try:
                _expand_cab(packed, path)
            finally:
                packed.unlink(missing_ok=True)
        with path.open("rb") as f:
            if not f.read(32).startswith(b"Microsoft C/C++ MSF 7.00"):
                path.unlink()
                raise NotAvailable("downloaded PDB is not an MSF 7.0 file")
        return path

    def _download(self, url: str, dest: Path) -> None:
        try:
            resp = self._session.get(url, headers=HEADERS, stream=True, timeout=120)
        except requests.RequestException as exc:
            raise OSError(f"network error: {exc}") from exc
        if resp.status_code == 404:
            raise NotAvailable("not on the symbol server")
        resp.raise_for_status()
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".part-")
        try:
            with os.fdopen(fd, "wb") as f:
                for chunk in resp.iter_content(1 << 16):
                    f.write(chunk)
            os.replace(tmp, dest)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def trim(self) -> None:
        """Evict least-recently-used files until the cache is under its limit."""
        if not self.dir.is_dir():  # nothing was downloaded yet
            return
        files = []
        for top in self.dir.iterdir():
            if top.name.startswith("."):  # work area of a run in progress
                continue
            try:
                for path in top.rglob("*"):
                    if path.is_file():
                        files.append((path.stat(), path))
            except OSError:  # removed meanwhile by another run
                pass
        total = sum(st.st_size for st, _ in files)
        cutoff = time.time() - _EVICT_MIN_AGE
        for st, path in sorted(files, key=lambda f: f[0].st_mtime):
            if total <= self.limit:
                break
            if st.st_mtime < cutoff:
                path.unlink(missing_ok=True)
                total -= st.st_size


def _expand_cab(packed: Path, dest: Path) -> None:
    if not shutil.which("7z"):
        raise NotAvailable("PDB is cab-compressed and 7z is not installed")
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(
            ["7z", "x", str(packed), f"-o{tmp}", "-y"],
            capture_output=True, timeout=120, check=False,
        )
        extracted = [p for p in Path(tmp).iterdir() if p.is_file()]
        if not extracted:
            raise NotAvailable("could not expand compressed PDB")
        shutil.move(str(extracted[0]), dest)
