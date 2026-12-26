"""One scan from start to end. Runs in its own thread, and saves every reply as soon as it is there."""

from collections.abc import Callable, Iterable
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime, timedelta
from threading import Event

from cloudsentinel.account.first_look import for_the_map, loose_ends, things_seen
from cloudsentinel.account.picture import Picture
from cloudsentinel.analyse import analyse, opened_by_roles, steps
from cloudsentinel.aws.caller import Caller
from cloudsentinel.collect.asks import WITH_CONTENT, Ask, Reply
from cloudsentinel.collect.catalogue import call
from cloudsentinel.collect.follow import FIRST, LED_TO, SHOWN, Follower, first_list, where_listed
from cloudsentinel.collect.progress import (
    Done,
    Failed,
    PictureGrew,
    Progress,
    ReplyCame,
    SeenThing,
    Settling,
    Started,
    StoppedEarly,
)
from cloudsentinel.collect.reader import AwsReader
from cloudsentinel.collect.redact import VERSION
from cloudsentinel.collect.together import read_all
from cloudsentinel.errors import Problem, UserProblem
from cloudsentinel.ids import split_account_id
from cloudsentinel.outcome import Conclude, freshness
from cloudsentinel.report.notices import Ended, HowItEnded
from cloudsentinel.settings import Settings
from cloudsentinel.store.db import Store, from_text, to_text
from cloudsentinel.store.replies import (
    Known,
    ScanEnd,
    clean_up,
    cut_off,
    end_scan,
    newest,
    save_reply,
    start_scan,
)

LET_IT_SETTLE = 5.0  # seconds. AWS shows new things in some lists later than in others
MOST_CONFIRMS = 2
READY = frozenset(FIRST)  # services that a scan can start from
CANT_GO_ON = {
    "disk_full",
    "data_damaged",
    "other_account",
}  # after other problems the next scan goes on from here


@dataclass(frozen=True, slots=True)
class Look:
    """What the rules say about the replies we have."""

    wanted: frozenset[Ask] = frozenset()
    behind_paths: frozenset[Ask] = frozenset()
    leads: frozenset[tuple[str, str]] = frozenset()  # role and bucket. For the map, long before the result


Think = Callable[[Picture[Known]], Look]


def with_rules(account: str, settings: Settings) -> Think:
    """The attack steps look at what we have, and say what else they need."""

    def think(picture: Picture[Known]) -> Look:
        found = analyse(picture, account=account, settings=settings, rules=steps().rules)
        return Look(found.wanted, found.behind_paths, opened_by_roles(found))

    return think


def run_scan(
    store: Store,
    reader: AwsReader,
    *,
    caller: Caller,
    service: str,
    region: str,
    settings: Settings,
    progress: Progress,
    stop: Event,
    clock: Callable[[], datetime],
    think: Think,
    conclude: Conclude,
    name: str | None = None,
    note: Callable[[Exception], str] = lambda _: "-",
) -> str:
    """Gives the ID of the scan. `name` is the sign-in, "lab". `think` runs the rules, `conclude` saves the result.

    A problem that the person can solve ends the scan and is told to `progress`. So is a bug, and then it is raised.
    `note` writes a bug down and gives its number.
    """
    started = from_text(to_text(clock()))  # as exact as saved times, so that they can be compared
    goes_on_from = cut_off(store, caller.account, region, started)
    scan = start_scan(
        store,
        account=caller.account,
        service=service,
        region=region,
        caller_arn=caller.arn,
        redactor_version=VERSION,
        now=started,
        name=name,
    )
    progress(Started(scan=scan, account=caller.account, service=service, region=region))
    job = _Job(
        store,
        reader,
        scan,
        account=caller.account,
        service=service,
        region=region,
        settings=settings,
        progress=progress,
        stop=stop,
        clock=clock,
        started=started,
        since=goes_on_from,
        think=think,
    )
    ended_early: Problem | None = None
    try:
        try:
            job.run()
        except UserProblem as problem:
            if problem.code in CANT_GO_ON:
                raise
            ended_early = Problem.of(problem)
        word: Ended = "partial" if ended_early else "stopped" if stop.is_set() else "done"
        conclude(scan, HowItEnded(word, hit_limit=job.hit_limit, unsettled=job.unsettled))
        job.end(word, ended_early)  # after the result, so a scan that is done always has one
    except UserProblem as problem:
        said = Problem.of(problem)
        with suppress(UserProblem):  # a full disk can't note it either. The next start calls it interrupted
            job.end("failed", said)
        progress(Failed(problem=said))
        return scan
    except Exception as error:
        said = Problem.bug(note(error))
        with suppress(Exception):
            job.end("failed", said)
        progress(Failed(problem=said))
        raise
    try:
        with suppress(UserProblem):  # the scan itself is saved. Tidying up can wait for the next one
            clean_up(store, settings.keep_scans)
    finally:
        progress(Done() if word == "done" else StoppedEarly(problem=ended_early))
    return scan


class _Job:
    def __init__(
        self,
        store: Store,
        reader: AwsReader,
        scan: str,
        *,
        account: str,
        service: str,
        region: str,
        settings: Settings,
        progress: Progress,
        stop: Event,
        clock: Callable[[], datetime],
        started: datetime,
        since: datetime | None,
        think: Think,
    ) -> None:
        self._store = store
        self._reader = reader
        self._scan = scan
        self._account = account
        self._service = service
        self._region = region
        self._settings = settings
        self._progress = progress
        self._stop = stop
        self._clock = clock
        self._started = started
        self._think = think
        self._fresh = freshness(settings, service, started, since)
        self.unsettled = False  # what is behind the paths changed each time we read it
        self._doubtful: set[Ask] = set()  # lists with something that AWS says isn't there
        self._follower = Follower(
            lambda: self._look().wanted, self._read, limit=settings.max_rounds, stop=stop, progress=progress
        )

    def run(self) -> None:
        self._same_account()
        if self._stop.is_set():
            return
        known = self._newest()
        first = first_list(self._service, self._region)
        if missing := [a for a in first if a not in known or not self._fresh(known[a])]:
            self._follower.go(missing, SHOWN)
        else:  # the scan before this one was cut off after its first round
            self._follower.go(self._look().wanted, LED_TO)
        if not self._stop.is_set():
            self._progress(Settling())
            self._settle()

    @property
    def hit_limit(self) -> bool:
        return self._follower.hit_limit

    def end(self, status: ScanEnd, problem: Problem | None = None) -> None:
        end_scan(
            self._store,
            self._scan,
            status,
            now=self._clock(),
            rounds=self._follower.rounds,
            hit_limit=self.hit_limit,
            error=problem.model_dump_json() if problem else None,
        )

    # ---- reading

    def _same_account(self) -> None:
        """Does this sign-in still lead to the account that the person saw? Asked before anything is saved."""
        came: list[Reply] = []
        who = call("sts", "GetCallerIdentity").ask(self._region)
        read_all(self._reader, [who], workers=1, stop=self._stop, done=came.append)
        if not came:
            return  # somebody pressed Stop
        if came[0].content is None:
            raise UserProblem(
                "offline", "AWS didn't say which account this is.", "Check your connection, then scan again."
            )
        if came[0].content["Account"] != split_account_id(self._account)[1]:
            raise UserProblem(
                "other_account",
                "This sign-in now leads to another AWS account.",
                "Check the sign-in on the Start page, then scan again.",
            )
        self._save(came[0])

    def _read(self, asks: Iterable[Ask]) -> None:
        read_all(self._reader, asks, workers=self._settings.workers, stop=self._stop, done=self._save)

    def _save(self, reply: Reply) -> None:
        save_reply(self._store, self._scan, reply)
        made = call(reply.ask.service, reply.ask.operation)
        if doubtful := where_listed(reply, self._region):
            self._doubtful.add(doubtful)
        self._progress(
            ReplyCame(
                call=made.name,
                about=made.words(reply.ask),
                status=str(reply.status),
                rows=reply.rows,
                ms=reply.took_ms,
            )
        )

    # ---- looking

    def _newest(self) -> dict[Ask, Known]:
        return newest(self._store, self._account, self._region)

    def _picture(self) -> Picture[Known]:
        return Picture(self._newest(), region=self._region, is_fresh=self._fresh)

    def _look(self) -> Look:
        picture = self._picture()
        look = self._think(picture)
        shown = for_the_map(things_seen(picture, look.leads))
        things = [SeenThing(id=t.id, kind=t.kind, name=t.name, of=t.of) for t in shown.things]
        self._progress(PictureGrew(things=things, seen=shown.seen, more=shown.more))
        return look

    # ---- a result that holds together

    def _settle(self) -> None:
        """AWS changes while we read, and has no "everything as of 10:00". So what matters most is read twice."""
        loose = loose_ends(self._picture(), self._region) | self._doubtful
        if loose:
            self._stop.wait(LET_IT_SETTLE)  # after a Stop it ends at once, and nothing more is read
            self._again(loose)
        iam = call("iam", "GetAccountAuthorizationDetails").ask(self._region)
        if iam not in loose and self._was_read(iam):
            self._again([iam])
        for _ in range(MOST_CONFIRMS):
            old = self._old_behind_paths()
            if self._stop.is_set() or not old:
                return
            self.unsettled = self._again(old)

    def _was_read(self, ask: Ask) -> bool:
        """By this scan, or by the cut-off one that it finishes. Something older was allowed by a setting."""
        known = self._newest().get(ask)
        return (
            known is not None
            and known.refused_at is None
            and known.reply.status in WITH_CONTENT
            and known.reply.read_at >= self._fresh.since
        )

    def _old_behind_paths(self) -> list[Ask]:
        """What a path rests on and was read a while ago. The path is only shown if it is still so."""
        known = self._newest()
        limit = self._clock() - timedelta(minutes=self._settings.confirm_after_minutes)
        behind = self._think(self._picture()).behind_paths
        return [a for a in behind if a in known and (known[a].refused_at or known[a].reply.read_at) < limit]

    def _again(self, asks: Iterable[Ask]) -> bool:
        """Reads them once more, and looks again if anything changed. Gives whether it did."""
        again = set(asks)

        def contents() -> dict[Ask, object]:
            return {ask: known.reply.content for ask, known in self._newest().items() if ask in again}

        before = contents()
        self._read(again)
        changed = contents() != before
        if changed and not self._stop.is_set():
            self._follower.go(self._look().wanted, LED_TO)
        return changed
