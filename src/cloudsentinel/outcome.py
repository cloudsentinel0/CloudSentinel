"""From what is saved to a saved result. A scan ends with it, and a mark repeats it. Neither calls AWS for it."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from importlib.metadata import version

from cloudsentinel.account.picture import Picture
from cloudsentinel.collect.follow import OWN
from cloudsentinel.collect.redact import VERSION
from cloudsentinel.engine.result import MarkKind, Result
from cloudsentinel.errors import UserProblem
from cloudsentinel.report import accepted
from cloudsentinel.report.conclude import Given, conclude
from cloudsentinel.report.gaps import Source
from cloudsentinel.report.notices import HowItEnded
from cloudsentinel.settings import Settings
from cloudsentinel.store.db import Store
from cloudsentinel.store.marks import Mark, marks, remove_mark, set_mark
from cloudsentinel.store.replies import Known, answers_of, cut_off, may_reuse, newest
from cloudsentinel.store.results import last_result, last_results, regions, save_result
from cloudsentinel.store.scans import ScanRow, scans

ONLY_WHO = {"sts"}  # who we are says nothing about the account


@dataclass(frozen=True, slots=True)
class Fresh:
    """Does a saved reply count as read now, for one scan?"""

    service: str
    started: datetime
    since: datetime  # when the scan began, or the cut-off one that it finishes
    max_age: timedelta

    def __call__(self, known: Known) -> bool:
        """What this scan asked does, whatever came back."""
        if (known.refused_at or known.reply.read_at) >= self.started:
            return True
        since = self.since
        if known.reply.ask.service not in OWN[self.service]:
            since = min(since, self.started - self.max_age)
        return may_reuse(known, since=since, redactor_version=VERSION)


def freshness(settings: Settings, service: str, started: datetime, goes_on_from: datetime | None) -> Fresh:
    return Fresh(service, started, goes_on_from or started, timedelta(minutes=settings.max_age_minutes))


def conclude_scan(store: Store, scan: str, ended: HowItEnded, settings: Settings, now: datetime) -> None:
    """Works out the result of a scan and saves it. Not if the scan read nothing: the one before it is better."""
    if any(a.ask.service not in ONLY_WHO for a in answers_of(store, scan)):
        with store.alone():  # so that no mark slips in between
            _save(store, _work_out(store, _row(store, scan), ended, settings, now), now)


def _row(store: Store, scan: str) -> ScanRow:
    return scans(store, scan=scan)[0]


def _work_out(
    store: Store, scan: ScanRow, ended: HowItEnded, settings: Settings, as_of: datetime
) -> tuple[Result, list[int]]:
    """The result, and the replies it rests on."""
    account, region = scan.account, scan.region
    known = newest(store, account, region, as_of)
    goes_on_from = cut_off(store, account, region, scan.started_at, before=scan.id)
    fresh = freshness(settings, scan.service, scan.started_at, goes_on_from)
    picture = Picture(known, region=region, is_fresh=fresh)
    given = Given(
        account=account,
        region=region,
        service=scan.service,
        scan_id=scan.id,
        as_of=as_of,
        ended=ended,
        app=version("cloudsentinel"),
        answers=answers_of(store, scan.id),
        sources={str(ask): Source(k.reply_id, k.reply.read_at) for ask, k in known.items()},
        marks=marks(store, account),
        began=fresh.since,
        scanned={r.region: len(r.servers) for r in last_results(store, account, as_of) if r.region != region},
    )
    found = conclude(picture, given, settings)
    used = [known[ask] for ask in picture.used if ask in known]
    return found, [i for k in used for i in (k.reply_id, k.refusal_id) if i is not None]


def _save(store: Store, worked_out: tuple[Result, list[int]], now: datetime) -> None:
    found, replies = worked_out
    save_result(store, found, replies=replies, now=now)


# ---- what the person says about it


def mark(store: Store, settings: Settings, account: str, told: Mark) -> bool:
    """Gives whether a result changed. Raises `not_found` if nothing here has that name."""
    with store.alone():
        known = last_results(store, account)
        value = _evidence(known, told.subject) if told.kind == "accepted" else ""
        _check(known, told)
        set_mark(store, account, replace(told, value=value))
        return _again(store, settings, account, told.created_at)


def unmark(
    store: Store, settings: Settings, account: str, subject: str, kind: MarkKind, now: datetime
) -> bool:
    with store.alone():
        if not remove_mark(store, account, subject, kind):
            raise _nothing()
        return _again(store, settings, account, now)


def _again(store: Store, settings: Settings, account: str, now: datetime) -> bool:
    """Works out the last result of every region once more, for the moment it was made for."""
    changed = False
    for region in regions(store, account):
        if (old := last_result(store, account, region)) is None:
            continue
        scan = _row(store, old.scan_id)
        new, replies = _work_out(store, scan, HowItEnded.read_from(old.notices), settings, old.as_of)
        if new != old:
            _save(store, (new, replies), now)
            changed = True
    return changed


def _check(known: Iterable[Result], told: Mark) -> None:
    """Each kind of mark is about one kind of thing."""
    things, buckets, ways = set[str](), set[str](), set[str]()
    for one in known:
        ways |= {p.path_key for p in one.paths} | {f.key for f in one.findings}
        shown = [p.target for p in one.paths] + [f.thing for f in one.findings]
        shown += [s.thing for s in one.servers] + [b.thing for s in one.servers for b in s.behind]
        things |= {t.id for t in shown}
        buckets |= {t.id for t in shown if t.kind == "bucket"}
    fits = {"accepted": ways, "i_fixed_it": ways, "website": buckets, "audit_log": buckets}
    if told.subject not in fits.get(told.kind, things):
        if told.subject in ways | things:
            raise UserProblem("bad_input", "This mark doesn't fit here.", "Choose another one.")
        raise _nothing()


def _nothing() -> UserProblem:
    return UserProblem("not_found", "There is nothing here with that name.", "Load the page again.")


def _evidence(known: Iterable[Result], key: str) -> str:
    """What the person says yes to: the facts of now. We work them out ourselves and don't take the page's word."""
    for one in known:
        if paths := [p for p in one.paths if p.path_key == key]:
            return accepted.write(accepted.of_path(paths, {s.thing.id: s.doors for s in one.servers}))
        for finding in one.findings:
            if finding.key == key:
                return accepted.write(accepted.of_finding(finding))
    return ""


Conclude = Callable[[str, HowItEnded], None]


def saving_results(store: Store, settings: Settings, clock: Callable[[], datetime]) -> Conclude:
    """For `run_scan`."""
    return lambda scan, ended: conclude_scan(store, scan, ended, settings, clock())
