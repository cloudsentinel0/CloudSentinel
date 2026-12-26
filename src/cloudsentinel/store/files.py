"""Contents in files. Each one is named after its own fingerprint, so equal contents are saved once."""

import gzip
import hashlib
import json
import os
import threading
import zlib
from pathlib import Path


def put(folder: Path, raw: bytes) -> str:
    """Gives the fingerprint. `folder`: "raw" or "results" in the data folder."""
    content_hash = hashlib.sha256(raw).hexdigest()
    if load(folder, content_hash) is None:
        file = where(folder, content_hash)
        file.parent.mkdir(parents=True, exist_ok=True)
        part = file.with_name(f"{content_hash}.{threading.get_ident()}.part")
        with part.open("wb") as f:
            f.write(gzip.compress(raw, mtime=0))
            f.flush()
            os.fsync(f.fileno())
        part.replace(file)
    return content_hash


def load(folder: Path, content_hash: str) -> bytes | None:
    """None if the file is missing or damaged. Then we don't know, which is not the same as "nothing there"."""
    try:
        raw = gzip.decompress(where(folder, content_hash).read_bytes())
    except (OSError, EOFError, zlib.error):
        return None
    return raw if hashlib.sha256(raw).hexdigest() == content_hash else None


def where(folder: Path, content_hash: str) -> Path:
    return folder / content_hash[:2] / f"{content_hash}.json.gz"


def as_json(value: object) -> str:
    """One way to write it down, so equal contents have equal fingerprints."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
