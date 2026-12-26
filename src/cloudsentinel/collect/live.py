"""From the name of a sign-in to somebody who can ask AWS. The only place where all parts of the reader meet."""

from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from cloudsentinel.aws.caller import Caller, who_am_i
from cloudsentinel.aws.session import AwsSession, Profile, Region, profiles
from cloudsentinel.collect.catalogue import load
from cloudsentinel.collect.lanes import Lanes
from cloudsentinel.collect.progress import Progress, Waiting
from cloudsentinel.collect.reader import AwsReader, LiveReader
from cloudsentinel.collect.redact import Redactor
from cloudsentinel.settings import Settings
from cloudsentinel.store.key import hash_key


class LiveAws:
    def __init__(self, folder: Path, settings: Settings, clock: Callable[[], datetime]) -> None:
        self._folder = folder
        self._settings = settings
        self._clock = clock

    def profiles(self) -> list[Profile]:
        return profiles()

    def look(self, profile: str) -> tuple[Caller, list[Region] | None]:
        """Who are we, and which regions are there? Two calls. Nothing is saved."""
        _, caller, regions = self._sign_in(profile)
        return caller, regions

    def open(self, profile: str, progress: Progress) -> tuple[Caller, AwsReader]:
        session, caller, regions = self._sign_in(profile)
        lanes = Lanes(waiting=lambda lane, seconds: progress(Waiting(lane=lane, seconds=round(seconds, 1))))
        reader = LiveReader(
            session,
            lanes,
            Redactor(hash_key(self._folder)),
            self._clock,
            regions=None if regions is None else {r.name: r.on for r in regions},
            most=self._settings.max_rows,
        )
        return caller, reader

    def _sign_in(self, profile: str) -> tuple[AwsSession, Caller, list[Region] | None]:
        session = AwsSession.open(profile, load())
        return session, who_am_i(session, self._clock()), session.regions(self._clock())
