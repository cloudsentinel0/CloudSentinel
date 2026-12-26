"""Whole scans that end with a saved result: `from ended import scanned, now_shown`."""

from scans import ACCOUNT, Lab, Scanned
from variants import Copy

from cloudsentinel.engine.result import MarkKind, Path, Result
from cloudsentinel.outcome import mark, saving_results
from cloudsentinel.scan import with_rules
from cloudsentinel.settings import Settings
from cloudsentinel.store.marks import Mark
from cloudsentinel.store.results import last_result

HERE = "us-east-1"


def scanned(on: Lab, account: Copy, *, region: str = HERE, **settings: object) -> Scanned:
    chosen = Settings.model_validate(settings)
    return on.scan(
        list(account.replies.values()),
        region=region,
        settings=chosen,
        think=with_rules(ACCOUNT, chosen),
        conclude=saving_results(on.store, chosen, on.time.now),
    )


def now_shown(on: Lab, region: str = HERE) -> Result:
    found = last_result(on.store, ACCOUNT, region)
    assert found
    return found


def say(on: Lab, subject: str, kind: MarkKind, note: str = "") -> bool:
    return mark(on.store, Settings(), ACCOUNT, Mark(subject, kind, "", note, on.time.now()))


def called(found: Result, title: str) -> Path:
    (one,) = [p for p in found.paths if p.title == title]
    return one
