"""What stands above everything else: what makes this result smaller or less certain than it could be."""

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Self

from cloudsentinel.account.picture import Old
from cloudsentinel.account.servers import servers
from cloudsentinel.analyse import WAYS, Analysis
from cloudsentinel.answers import Unread
from cloudsentinel.collect.asks import Status
from cloudsentinel.engine.result import Notice

from .gaps import Gaps
from .paths import gain
from .things import Things
from .words import day, joined, many, some

SCAN_AGAIN = "Scan again."


Ended = Literal["done", "partial", "stopped"]


@dataclass(frozen=True, slots=True)
class HowItEnded:
    word: Ended
    hit_limit: bool = False
    unsettled: bool = False  # something behind a path changed each time we read it

    @classmethod
    def read_from(cls, told: Iterable[Notice]) -> Self:
        """From an earlier result of the same scan."""
        kinds = {n.kind for n in told}
        word: Ended = "stopped" if "stopped" in kinds else "partial" if "partial" in kinds else "done"
        return cls(word, "limit" in kinds, "unsettled" in kinds)

    @property
    def whole(self) -> bool:
        return self.word == "done" and not self.hit_limit


@dataclass(frozen=True, slots=True)
class Facts:
    """How old they are, and what other scans saw."""

    old: tuple[Old, ...]
    oldest: datetime | None  # read before this scan, and allowed to count
    servers_elsewhere: Mapping[str, int]  # region -> how many


def notices(found: Analysis, ended: HowItEnded, facts: Facts, gaps: Gaps, things: Things) -> Iterator[Notice]:
    if ended.word == "stopped":
        yield Notice(
            kind="stopped", text="You stopped this scan, so parts are missing.", settle_by=SCAN_AGAIN
        )
    if ended.word == "partial":
        text = "This scan ended before it was done, so parts are missing."
        yield Notice(kind="partial", text=text, settle_by="Scan again. It goes on where this one ended.")
    if ended.hit_limit:
        text = "We stopped at the limit of rounds, before everything was followed."
        yield Notice(kind="limit", text=text, settle_by="Raise the number of rounds in Settings.")
    if ended.unsettled:
        yield Notice(kind="unsettled", text="Things changed while we were reading.", settle_by=SCAN_AGAIN)
    yield from _region(found, facts, gaps)
    yield from _limits(found)
    yield from _old(facts, by_setting=found.look.settings.max_age_minutes > 0)
    for target in found.more:
        text = f"{WAYS} ways to {gain(target, things)} are shown, and there are more."
        yield Notice(kind="more_ways", text=text, settle_by="Close some of them and scan again.")
    if found.left_out:
        needs = "needs" if found.left_out == 1 else "need"
        text = f"{many(found.left_out, 'more way').capitalize()} {needs} more luck than Settings allow. Not shown."
        yield Notice(kind="left_out", text=text, settle_by="Change the number of assumed steps in Settings.")


def _region(found: Analysis, facts: Facts, gaps: Gaps) -> Iterator[Notice]:
    look = found.look
    here = look.picture.region
    listed = servers(look.picture, look.account)
    if gaps.status("ec2 DescribeInstances") is Status.REGION_OFF:
        text = f"{here} is switched off for your account, so we can't see into it."
        yield Notice(kind="region_off", text=text, settle_by="Choose another region.")
    elif type(listed) is Unread:
        why = gaps.about_call(str(look.picture.ask("ec2", "DescribeInstances")))
        text = "We couldn't read your servers, so we can't say anything about them."
        yield Notice(kind="servers_not_read", text=text, settle_by=why.settle_by)
    elif not listed and look.picture.complete("ec2", "DescribeInstances"):
        elsewhere = [f"{many(n, 'server')} in {region}" for region, n in facts.servers_elsewhere.items() if n]
        text = f"No servers in {here}." + (f" Earlier scans saw {joined(elsewhere)}." if elsewhere else "")
        yield Notice(kind="no_servers", text=text, settle_by="Scan the region where your servers are.")


def _limits(found: Analysis) -> Iterator[Notice]:
    every = (*found.outside.steps, *found.inside.steps)
    if any(m.scope == "account" for s in every for m in s.missing):
        yield Notice(
            kind="organization",
            text="This account belongs to an organization, or it may. Its limits may block some of these steps."
            " We couldn't read them.",
            settle_by="Let someone who can read the organization's policies scan.",
        )


def _old(facts: Facts, *, by_setting: bool) -> Iterator[Notice]:
    if refused := [o for o in facts.old if o.refused]:
        oldest = day(min(o.read_at for o in refused))
        text = f"AWS refused to repeat {some([o.words for o in refused])}. We use what we read on {oldest}."
        yield Notice(kind="old_facts", text=text, settle_by="Give the permission back and scan again.")
    if facts.oldest:
        text = f"Some facts were read before this scan, the oldest on {day(facts.oldest)}."
        settle_by = "Set the age in Settings to 0 and scan again." if by_setting else SCAN_AGAIN
        yield Notice(kind="older_facts", text=text, settle_by=settle_by)
