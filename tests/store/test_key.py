"""The key behind the fingerprints: made once, only for its owner."""

import os
from pathlib import Path

from cloudsentinel.store.key import LENGTH, hash_key


def test_only_its_owner_may_read_the_key(data_folder: Path) -> None:
    before = os.umask(0o022)  # an open store sets a stricter one, and the key must not depend on that
    try:
        hash_key(data_folder)
    finally:
        os.umask(before)
    assert (data_folder / "hash.key").stat().st_mode & 0o777 == 0o600


def test_the_key_is_made_once(data_folder: Path) -> None:
    key = hash_key(data_folder)
    assert len(key) == LENGTH
    assert hash_key(data_folder) == key
    assert not list(data_folder.glob("*.part"))


def test_a_damaged_key_is_replaced(data_folder: Path) -> None:
    first = hash_key(data_folder)
    (data_folder / "hash.key").write_bytes(first[:5])
    second = hash_key(data_folder)
    assert len(second) == LENGTH
    assert second != first
