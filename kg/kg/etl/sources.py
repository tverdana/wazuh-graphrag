"""Pinned source files: cached in kg/data/raw/ (gitignored), locked in
kg/data/sources.lock (committed) with URL, version, size and SHA-256.

The first download of a pinned version records its hash, like a package lock;
every later run verifies the cached or downloaded file against it. Changing the
pinned version in code records the new file on the next load.
"""

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import httpx

from kg.etl import LoadError

DATA_DIR = Path(__file__).resolve().parents[2] / "data"
RAW_DIR = DATA_DIR / "raw"
LOCK_FILE = DATA_DIR / "sources.lock"


class SourceError(LoadError):
    pass


@dataclass(frozen=True)
class Pin:
    name: str  # key in sources.lock
    version: str
    url: str
    file: str  # name in kg/data/raw/


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_lock(lock_file: Path = LOCK_FILE) -> dict:
    return json.loads(lock_file.read_text()) if lock_file.is_file() else {}


def write_lock(lock: dict, lock_file: Path = LOCK_FILE) -> None:
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    lock_file.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n")


def download(url: str, dest: Path) -> None:
    with httpx.stream("GET", url, follow_redirects=True, timeout=60.0) as resp:
        resp.raise_for_status()
        with dest.open("wb") as f:
            for chunk in resp.iter_bytes(1 << 20):
                f.write(chunk)


def fetch(
    pin: Pin,
    raw_dir: Path = RAW_DIR,
    lock_file: Path = LOCK_FILE,
    get: Callable[[str, Path], None] = download,
) -> Path:
    """Path of the verified file; downloads it and records the lock when needed."""
    lock = read_lock(lock_file)
    entry = lock.get(pin.name, {})
    locked = entry.get("version") == pin.version and entry.get("url") == pin.url
    expected = entry.get("sha256") if locked else None

    path = raw_dir / pin.file
    if path.is_file():
        digest = sha256_file(path)
        if expected and digest != expected:
            raise SourceError(
                f"kg/data/raw/{pin.file} has SHA-256 {digest}, sources.lock expects "
                f"{expected}; delete the file and load again"
            )
    else:
        raw_dir.mkdir(parents=True, exist_ok=True)
        part = path.with_name(path.name + ".part")
        get(pin.url, part)
        digest = sha256_file(part)
        if expected and digest != expected:
            part.unlink()
            raise SourceError(
                f"{pin.url} has SHA-256 {digest}, sources.lock expects {expected}"
            )
        part.replace(path)

    if not locked or entry.get("sha256") != digest:
        lock[pin.name] = {
            "version": pin.version,
            "url": pin.url,
            "file": pin.file,
            "bytes": path.stat().st_size,
            "sha256": digest,
        }
        write_lock(lock, lock_file)
    return path
