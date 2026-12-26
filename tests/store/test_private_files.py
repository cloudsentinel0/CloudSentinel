"""The saved data is a map of somebody's account. Only its owner may read it, and it never lands in git."""

import sqlite3
import sys
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from play_aws import SERVERS

from cloudsentinel.errors import UserProblem
from cloudsentinel.store.db import DATABASE, SCRIPTS, Store, migrate, open_store
from cloudsentinel.store.db import data_folder as find_folder

Scan = Callable[..., str]


def test_everything_is_for_the_owner_only(store: Store, scan: Scan, now: datetime, tmp_path: Path) -> None:
    scan(now, {SERVERS: {"a": 1}})
    second = tmp_path / "002.sql"
    second.write_text("ALTER TABLE account ADD COLUMN colour TEXT;")
    with store.alone() as db:
        migrate(db, store.folder / "backup", now, [*SCRIPTS, second])
    made = list(store.folder.rglob("*"))
    assert {"app.lock", DATABASE, f"{DATABASE}-wal", "raw", "backup"} <= {f.name for f in made}
    assert [f for f in made if f.stat().st_mode & 0o077] == []


def test_a_new_folder_is_for_the_owner_only(tmp_path: Path) -> None:
    folder = find_folder(tmp_path / "a" / "b")
    assert folder.stat().st_mode & 0o777 == 0o700


@pytest.mark.row(62)
@pytest.mark.parametrize("git_is_a_file", [False, True])  # a file in a second working tree
def test_never_inside_a_git_repo(tmp_path: Path, git_is_a_file: bool) -> None:
    git = tmp_path / "repo" / ".git"
    git.parent.mkdir()
    git.write_text("gitdir: x") if git_is_a_file else git.mkdir()
    link = tmp_path / "looks-harmless"
    (git.parent / "docs").mkdir()
    link.symlink_to(git.parent / "docs")
    for folder in (git.parent, git.parent / "deep" / "inside", link / "data"):
        with pytest.raises(UserProblem, match="inside the git repo") as caught:
            find_folder(folder)
        assert caught.value.code == "folder_in_git"
    assert not (git.parent / "deep").exists()


def test_where_the_data_goes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("CLOUDSENTINEL_DATA", str(tmp_path / "named"))
    assert find_folder(tmp_path / "option") == (tmp_path / "option").resolve()
    assert find_folder() == (tmp_path / "named").resolve()
    monkeypatch.delenv("CLOUDSENTINEL_DATA")
    monkeypatch.setattr(sys, "platform", "darwin")
    assert find_folder() == (tmp_path / "Library/Application Support/CloudSentinel").resolve()
    monkeypatch.setattr(sys, "platform", "linux")
    assert find_folder() == (tmp_path / ".local/share/cloudsentinel").resolve()
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    assert find_folder() == (tmp_path / "xdg/cloudsentinel").resolve()


def test_a_folder_that_cannot_be_made(tmp_path: Path) -> None:
    (tmp_path / "file").write_text("")
    with pytest.raises(UserProblem, match="can't be made"):
        find_folder(tmp_path / "file" / "data")


@pytest.mark.row(182)
def test_the_old_apps_database_is_left_alone(
    tmp_path: Path, data_folder: Path, now: datetime, monkeypatch: pytest.MonkeyPatch
) -> None:
    old = tmp_path / "project" / "cloudsentinel.db"
    old.parent.mkdir()
    old.write_bytes(b"the old app's history")
    monkeypatch.chdir(old.parent)
    opened: list[Path] = []
    real = sqlite3.connect

    def watch(file: Any, *args: Any, **kwargs: Any) -> Any:
        opened.append(Path(file))
        return real(file, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", watch)
    store = open_store(find_folder(), now)
    with store.read():
        pass
    store.close()
    assert {f.parent for f in opened} == {data_folder.resolve()}
    assert old.read_bytes() == b"the old app's history"
    assert list(old.parent.iterdir()) == [old]
