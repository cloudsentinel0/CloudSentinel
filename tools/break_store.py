"""Breaks the rules for saving and joining replies, one at a time: `uv run python tools/break_store.py`."""

import sys

from breaking import Break, run

R, D, K = "store/replies.py", "store/db.py", "store/key.py"

BREAKS = [
    # Which reply counts (plan/02, sections 5 and 6)
    Break("a refusal wipes out what we knew", R, "for usable in (COMPLETE, WITH_CONTENT):", "for usable in ():"),
    Break("the oldest reply wins", R, "range(len(rows) - 1, -1, -1)", "range(len(rows))"),
    Break("a later refusal isn't mentioned", R, "if at + 1 < len(rows):", "if False:"),
    Break("half a reply beats a whole one", R, "in (COMPLETE, WITH_CONTENT)", "in (WITH_CONTENT, COMPLETE)"),
    Break("half a reply is thrown away", R, "in (COMPLETE, WITH_CONTENT)", "in (COMPLETE,)"),
    Break("the oldest refusal is shown", R, "for row in reversed(rows):", "for row in rows:"),
    Break("a new bucket inherits the old policy", R, "return born <= read_at", "return True"),
    Break("a deleted bucket keeps its policy", R, "or read_at > listed.read_at", "or True"),
    Break("an old list deletes a newer bucket", R, " or read_at > listed.read_at", ""),
    Break("a list with missing pages deletes", R, "listed.status not in COMPLETE or ", ""),
    Break("a reply without its list deletes", R, "content.get(kind.rows) if", "content.get(kind.rows, []) if"),
    Break("accounts mix", R, "WHERE reply.account_id = ?\"", "WHERE reply.account_id != '' || ?\""),
    Break("regions mix", R, "region IN (?, ?) AND read_at", "(region IN (?, ?) OR 1) AND read_at"),
    Break("what is global isn't shared", R, "(account, region, GLOBAL, until)", "(account, region, region, until)"),
    Break("yesterday sees today", R, "AND read_at <= ? ORDER", "AND read_at <> ? ORDER"),
    # A scan that was cut off
    Break("a scan that was cut off starts from zero", R, 'not in ("interrupted", "partial")', "not in ()"),
    Break("a finished scan counts as cut off", R, 'row["status"] not in ("interrupted", "partial") or ', ""),
    Break("a scan from last week is finished", R, "< CAN_BE_FINISHED else None", "is not None else None"),
    Break("a dead scan stays running", D, "SET status = 'interrupted'", "SET status = 'running'"),
    # Files
    Break("a damaged file is read as it is", R, "hexdigest() != content_hash:", 'hexdigest() == "":'),
    Break(
        "a damaged file is never replaced",
        R,
        "if load(folder, content_hash) is None:",
        "if not _file(folder, content_hash).exists():",
    ),
    Break("equal contents, two fingerprints", R, "sort_keys=True, ", ""),
    Break("others may read the files", D, "os.umask(0o077)", "os.umask(0o022)"),
    Break("the data may land in a git repo", D, 'if (parent / ".git").exists():', "if False:"),
    Break("only a .git folder counts, not a file", D, '(parent / ".git").exists()', '(parent / ".git").is_dir()'),
    Break("a link hides the git repo", D, "folder = folder.resolve()", "folder = folder.absolute()"),
    # Keeping and deleting
    Break("clean-up deletes what we know now", R, "for i in (k.reply_id, k.refusal_id)", "for i in ()"),
    Break("clean-up forgets a refusal", R, "for i in (k.reply_id, k.refusal_id)", "for i in (k.reply_id,)"),
    Break("clean-up deletes what a result needs", R, "SELECT reply_id FROM analysis_reply", "SELECT 0"),
    Break("clean-up counts all accounts together", R, "PARTITION BY account_id, region ORDER", "ORDER"),
    Break("forget leaves the backups", R, 'glob("*.sqlite")', 'glob("nothing")'),
    Break("forget leaves deleted rows in the file", R, 'writer.execute("VACUUM")', "pass"),
    Break("forget leaves the write-ahead file", R, "wal_checkpoint(TRUNCATE)", "wal_checkpoint(PASSIVE)"),
    # The database
    Break("two programs write at once", D, "fcntl.LOCK_EX | fcntl.LOCK_NB", "fcntl.LOCK_SH | fcntl.LOCK_NB"),
    Break("a newer database is opened", D, "if version > len(scripts):", "if False:"),
    Break("no copy before an upgrade", D, "if 0 < version < len(scripts):", "if False:"),
    Break("a broken upgrade stays half done", D, 'f"BEGIN;\\n{script', 'f"{script'),
    Break("a failed write is half saved", D, 'db.execute("BEGIN IMMEDIATE")', "pass"),
    Break("links aren't checked", D, 'db.execute("PRAGMA foreign_keys = ON")', "pass"),
    Break("a reader can write", D, 'db.execute("PRAGMA query_only = ON")', "pass"),
    Break("every file problem is a full disk", D, "in {errno.ENOSPC, errno.EDQUOT}", "is not None"),
    # May a reply be used without asking again?
    Break("an older login finder is good enough", R, "and known.redactor_version >= redactor_version", ""),
    Break("used again after a refusal", R, "        and known.refused_at is None\n", ""),
    Break("used again although it is old", R, "        and now - known.reply.read_at < max_age\n", ""),
    Break("nobody knows who cleaned a reply", R, "rows[at].id, redactor_version=cleaned)", "rows[at].id)"),
    # The key behind the fingerprints
    Break("a new key each time", K, "if len(key) == LENGTH:", "if False:"),
    Break("a damaged key is used", K, "if len(key) == LENGTH:", "if key:"),
    Break("others can read the key", K, "0o600", "0o644"),
]  # fmt: skip

if __name__ == "__main__":
    sys.exit(run(BREAKS, "tests/store"))
