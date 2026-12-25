"""The random key behind the fingerprints of logins. It stays in the data folder."""

import os
import secrets
from pathlib import Path

LENGTH = 32


def hash_key(folder: Path) -> bytes:
    """Made once. Whoever has the data without this key can't try out passwords against the fingerprints."""
    file = folder / "hash.key"
    try:
        key = file.read_bytes()
    except FileNotFoundError:
        key = b""
    if len(key) == LENGTH:
        return key
    # Missing or damaged. With a new key, old fingerprints match nothing, which is no answer and never a wrong one.
    key = secrets.token_bytes(LENGTH)
    part = file.with_name("hash.key.part")
    part.unlink(missing_ok=True)
    with os.fdopen(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(key)
        f.flush()
        os.fsync(f.fileno())
    part.replace(file)
    return key
