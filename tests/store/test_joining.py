"""EC2 today, S3 tomorrow: which saved reply counts?

The twelve stories of docs/redesign/plan/02, section 7. The first half checks the replies, the second half the paths.
"""

import gzip
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from threading import Event
from typing import Any

import pytest
from play_aws import BUCKETS, POLICY, ROLES, SERVERS, buckets
from saved import load
from scans import Lab, moved, refused
from variants import BACKUPS as BACKUP_BUCKET
from variants import Copy, count, key

from cloudsentinel.account.picture import Picture
from cloudsentinel.analyse import Analysis, analyse, steps
from cloudsentinel.collect.asks import GLOBAL, Ask, Reply, Status
from cloudsentinel.collect.follow import FIRST, OWN
from cloudsentinel.collect.replay import ReplayReader
from cloudsentinel.errors import UserProblem
from cloudsentinel.scan import with_rules
from cloudsentinel.settings import Settings
from cloudsentinel.store.db import Store, open_store
from cloudsentinel.store.replies import Known, cut_off, may_reuse, newest, tried

Scan = Callable[..., str]

A, B = "aws:111122223333", "aws:444455556666"
MINUTE, HOUR, DAY = timedelta(minutes=1), timedelta(hours=1), timedelta(days=1)

OLD = "2025-06-01T00:00:00Z"
PUBLIC = {"Policy": "everyone may read"}
SHUT = {"Policy": "only our role may read"}
LAB = {
    SERVERS: {"Reservations": ["i-1"]},
    ROLES: {"RoleDetailList": [{"RoleName": "app", "CreateDate": OLD}]},
    BUCKETS: buckets(("acme-backups", OLD), ("acme-customers", OLD)),
    POLICY: PUBLIC,
}


def content(known: dict[Ask, Known], ask: Ask) -> Any:
    return known[ask].reply.content


def test_story_1_s3_after_ec2_still_knows_the_servers(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, LAB)
    scan(now + 30 * MINUTE, {BUCKETS: LAB[BUCKETS], POLICY: SHUT}, service="s3")
    known = newest(store, A, "us-east-1")
    assert content(known, SERVERS) == LAB[SERVERS]
    assert known[SERVERS].reply.read_at == now
    assert content(known, POLICY) == SHUT


@pytest.mark.row(52)
def test_story_2_what_was_read_again_replaces_the_old(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, LAB)
    scan(now + DAY, LAB | {SERVERS: {"Reservations": ["i-1", "i-2"]}}, service="s3")
    known = newest(store, A, "us-east-1")
    assert content(known, SERVERS) == {"Reservations": ["i-1", "i-2"]}
    assert known[SERVERS].reply.read_at == now + DAY


@pytest.mark.row(57)
@pytest.mark.parametrize(
    "how", [Status.DENIED, Status.TIMEOUT, Status.THROTTLED, Status.FAILED, Status.REGION_OFF]
)
def test_story_3_a_refusal_never_wipes_out_what_we_knew(
    store: Store, scan: Scan, now: datetime, how: Status
) -> None:
    scan(now, LAB)
    scan(now + DAY, LAB | {SERVERS: how})
    scan(now + 2 * DAY, LAB | {SERVERS: how})
    known = newest(store, A, "us-east-1")[SERVERS]
    assert known.reply.content == LAB[SERVERS]
    assert known.reply.read_at == now
    assert known.refused_at == now + 2 * DAY


def test_story_4_only_the_refused_policy_is_marked(store: Store, scan: Scan, now: datetime) -> None:
    other = Ask.make("s3", "GetBucketPolicy", GLOBAL, Bucket="acme-customers")
    scan(now, LAB | {other: SHUT})
    scan(now + DAY, LAB | {other: Status.DENIED})
    known = newest(store, A, "us-east-1")
    assert {ask for ask, k in known.items() if k.refused_at} == {other}


@pytest.mark.row(55)
def test_story_5_a_new_bucket_does_not_inherit_the_old_policy(
    store: Store, scan: Scan, now: datetime
) -> None:
    scan(now, LAB)
    reborn = buckets(("acme-backups", "2026-01-15T17:00:00+00:00"), ("acme-customers", OLD))
    scan(now + DAY, {BUCKETS: reborn, POLICY: Status.DENIED})
    known = newest(store, A, "us-east-1")[POLICY]
    assert known.reply.status is Status.DENIED
    assert known.reply.content is None


def test_a_reply_about_the_new_bucket_counts(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, LAB)
    scan(now + DAY, {BUCKETS: buckets(("acme-backups", "2026-01-15T17:00:00Z")), POLICY: SHUT})
    assert content(newest(store, A, "us-east-1"), POLICY) == SHUT


def test_a_deleted_bucket_takes_its_policy_along(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, LAB)
    scan(now + DAY, {BUCKETS: buckets(("acme-customers", OLD))})
    assert POLICY not in newest(store, A, "us-east-1")


def test_nobody_knows_the_buckets_so_their_policies_stay(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, LAB)
    scan(now + DAY, {BUCKETS: Status.DENIED})
    assert content(newest(store, A, "us-east-1"), POLICY) == PUBLIC


def test_a_reply_without_its_list_proves_nothing(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, {POLICY: PUBLIC})
    scan(now + DAY, {BUCKETS: {"Owner": "acme"}})
    assert content(newest(store, A, "us-east-1"), POLICY) == PUBLIC


def test_an_old_list_says_nothing_about_a_newer_bucket(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, {BUCKETS: buckets(("acme-customers", OLD))})
    scan(now + DAY, {POLICY: PUBLIC})
    assert content(newest(store, A, "us-east-1"), POLICY) == PUBLIC


def test_a_list_with_missing_pages_does_not_say_what_is_gone(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, {POLICY: PUBLIC})
    scan(now + DAY, {BUCKETS: buckets(("acme-customers", OLD), cut=True)})
    assert content(newest(store, A, "us-east-1"), POLICY) == PUBLIC


def test_a_list_with_missing_pages_still_shows_a_new_bucket(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, {POLICY: PUBLIC})
    scan(now + DAY, {BUCKETS: buckets(("acme-backups", "2026-01-15T17:00:00Z"), cut=True)})
    assert POLICY not in newest(store, A, "us-east-1")


def test_story_6_a_deleted_server_is_gone(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, LAB)
    scan(now + DAY, LAB | {SERVERS: {"Reservations": []}})
    assert content(newest(store, A, "us-east-1"), SERVERS) == {"Reservations": []}


@pytest.mark.row(59)
def test_story_7_two_accounts_never_mix(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, LAB)
    scan(now + MINUTE, LAB | {SERVERS: {"Reservations": []}, POLICY: SHUT}, account=B)
    assert content(newest(store, A, "us-east-1"), SERVERS) == LAB[SERVERS]
    assert content(newest(store, A, "us-east-1"), POLICY) == PUBLIC
    assert content(newest(store, B, "us-east-1"), POLICY) == SHUT
    assert newest(store, "aws-cn:111122223333", "us-east-1") == {}


def test_story_8_regions_share_only_what_is_global(store: Store, scan: Scan, now: datetime) -> None:
    here = Ask.make("ec2", "DescribeInstances", "eu-west-1")
    scan(now, LAB)
    scan(now + MINUTE, {here: {"Reservations": []}}, region="eu-west-1")
    assert set(newest(store, A, "eu-west-1")) == {here, ROLES, BUCKETS, POLICY}
    assert set(newest(store, A, "us-east-1")) == set(LAB)


def test_story_9_a_scan_that_was_cut_off_can_be_finished(store: Store, scan: Scan, now: datetime) -> None:
    first = scan(now, {SERVERS: LAB[SERVERS]}, end=None)
    folder = store.folder
    store.close()
    again = open_store(folder, now + 5 * MINUTE)
    try:
        assert cut_off(again, A, "us-east-1", now + 5 * MINUTE) == now
        assert cut_off(again, A, "us-east-1", now + HOUR) is None  # too long ago
        assert cut_off(again, A, "eu-west-1", now + 5 * MINUTE) is None
        assert cut_off(again, B, "us-east-1", now + 5 * MINUTE) is None
        assert tried(again, first) == {SERVERS}
        assert content(newest(again, A, "us-east-1"), SERVERS) == LAB[SERVERS]
    finally:
        again.close()


@pytest.mark.parametrize(
    ("end", "can"), [("partial", True), ("done", False), ("stopped", False), ("failed", False)]
)
def test_only_a_cut_off_scan_is_finished(
    store: Store, scan: Scan, now: datetime, end: str, can: bool
) -> None:
    scan(now, LAB, end=end)
    assert (cut_off(store, A, "us-east-1", now + MINUTE) == now) == can


def test_only_the_last_scan_can_be_finished(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, LAB, end="partial")
    scan(now + MINUTE, LAB)
    assert cut_off(store, A, "us-east-1", now + 2 * MINUTE) is None


def test_story_10_the_same_after_a_restart_and_as_of_yesterday(
    store: Store, scan: Scan, now: datetime
) -> None:
    scan(now, LAB)
    before = newest(store, A, "us-east-1")
    folder = store.folder
    store.close()
    again = open_store(folder, now)
    assert newest(again, A, "us-east-1") == before
    again.close()


def test_yesterday_can_be_looked_at_again(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, LAB)
    before = newest(store, A, "us-east-1")
    scan(now + DAY, LAB | {SERVERS: Status.DENIED, POLICY: SHUT, BUCKETS: buckets()})
    assert newest(store, A, "us-east-1", as_of=now + HOUR) == before
    assert newest(store, A, "us-east-1", as_of=now) == before
    assert newest(store, A, "us-east-1", as_of=now - MINUTE) == {}


def test_story_11_a_bucket_opened_five_minutes_later(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, LAB | {POLICY: Status.NONE})
    scan(now + 5 * MINUTE, LAB)
    assert content(newest(store, A, "us-east-1"), POLICY) == PUBLIC


def test_story_12_a_policy_removed_five_minutes_later(store: Store, scan: Scan, now: datetime) -> None:
    """ "There is none" is knowledge. It replaces the old contents, unlike a refusal."""
    scan(now, LAB)
    scan(now + 5 * MINUTE, {POLICY: Status.NONE}, service="s3")
    known = newest(store, A, "us-east-1")[POLICY]
    assert known.reply.status is Status.NONE
    assert known.refused_at is None


def test_half_a_reply_only_counts_when_there_is_no_whole_one(store: Store, scan: Scan, now: datetime) -> None:
    half = {"Reservations": ["i-1"], "cut": True}
    scan(now, {SERVERS: half})
    assert newest(store, A, "us-east-1")[SERVERS].reply.status is Status.PARTIAL
    scan(now + MINUTE, {SERVERS: Status.DENIED})
    known = newest(store, A, "us-east-1")[SERVERS]
    assert (known.reply.status, known.refused_at) == (Status.PARTIAL, now + MINUTE)
    scan(now + 2 * MINUTE, LAB)
    scan(now + 3 * MINUTE, {SERVERS: half})
    known = newest(store, A, "us-east-1")[SERVERS]
    assert (known.reply.content, known.refused_at) == (LAB[SERVERS], now + 3 * MINUTE)


def test_never_read_means_the_newest_refusal(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, {SERVERS: Status.DENIED})
    scan(now + DAY, {SERVERS: Status.TIMEOUT})
    known = newest(store, A, "us-east-1")[SERVERS]
    assert (known.reply.status, known.refused_at) == (Status.TIMEOUT, None)


@pytest.mark.row(10)
def test_two_sign_ins_of_one_account_share_what_they_read(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, LAB, name="admin")
    scan(now + HOUR, {SERVERS: LAB[SERVERS], BUCKETS: LAB[BUCKETS], ROLES: Status.DENIED}, name="reader")
    known = newest(store, A, "us-east-1")[ROLES]
    assert known.reply.content == LAB[ROLES]  # not gone, only not checked again
    assert known.refused_at == now + HOUR
    with store.read() as db:
        assert [tuple(r) for r in db.execute("SELECT id, name FROM account")] == [(A, "reader")]


def test_a_damaged_file_is_not_an_empty_reply(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, {SERVERS: {"Reservations": ["i-1"]}})
    scan(now + DAY, {SERVERS: {"Reservations": ["i-2"]}})
    first, second = (store.folder / "raw" / h[:2] / f"{h}.json.gz" for h in _hashes(store))
    second.write_bytes(second.read_bytes()[:-9])
    known = newest(store, A, "us-east-1")[SERVERS]
    assert known.reply.content == {"Reservations": ["i-1"]}
    first.unlink()
    assert newest(store, A, "us-east-1") == {}
    scan(
        now + 2 * DAY, {SERVERS: {"Reservations": ["i-2"]}}
    )  # the same contents again: the damaged file is replaced
    assert content(newest(store, A, "us-east-1"), SERVERS) == {"Reservations": ["i-2"]}


def test_a_file_with_other_contents_is_not_believed(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, {SERVERS: LAB[SERVERS]})
    (one,) = _hashes(store)
    (store.folder / "raw" / one[:2] / f"{one}.json.gz").write_bytes(gzip.compress(b'{"Reservations":[]}'))
    assert newest(store, A, "us-east-1") == {}


def _hashes(store: Store) -> list[str]:
    with store.read() as db:
        return [r[0] for r in db.execute("SELECT content_hash FROM reply ORDER BY id")]


@pytest.mark.row(49)
def test_replies_that_an_older_login_finder_cleaned_are_read_again(
    store: Store, scan: Scan, now: datetime
) -> None:
    """Even if a setting allows older replies: there may be a login in them that we would find today."""
    scan(now, LAB)
    known = newest(store, A, "us-east-1")[SERVERS]
    assert known.redactor_version == 1
    assert may_reuse(known, since=now, redactor_version=1)
    assert not may_reuse(known, since=now, redactor_version=2)


def test_which_replies_may_be_used_as_they_are(store: Store, scan: Scan, now: datetime) -> None:
    scan(now, LAB)
    known = newest(store, A, "us-east-1")[SERVERS]
    assert may_reuse(known, since=now, redactor_version=1)
    assert not may_reuse(known, since=now + MINUTE, redactor_version=1)
    scan(now + MINUTE, {SERVERS: Status.DENIED, POLICY: Status.DENIED})
    known = newest(store, A, "us-east-1")[SERVERS]
    assert not may_reuse(known, since=now, redactor_version=1)


@pytest.mark.row(58)
def test_story_8_a_second_region_leaves_the_first_alone(lab: Lab) -> None:
    """With whole scans. IAM and the bucket list belong to both, so within the hour they aren't read twice."""
    saved = load("lab1")
    lab.scan(saved)
    before = lab.known()
    lab.time.seconds += 600
    second = lab.scan(
        moved(load("empty"), "eu-west-1"), region="eu-west-1", settings=Settings(max_age_minutes=60)
    )
    assert second.row["status"] == "done"
    assert {a.region for a in second.asked} == {"eu-west-1"}
    assert ROLES not in second.asked
    assert lab.known() == before
    there = lab.known("eu-west-1")
    assert there[ROLES] == before[ROLES]
    assert content(there, Ask.make("ec2", "DescribeInstances", "eu-west-1")) == {"Reservations": []}


# ---- the same stories, and what they do to the paths. S3 as the start comes in step 28


SAVED = load("lab1")
RULES = with_rules(A, Settings())
OF_SERVERS = ("ec2", "elbv2", "ssm", "rds")
REFUSED_TODAY = "last read on 15 January, today's check was refused"


def look(lab: Lab, region: str = "us-east-1", account: str = A, since: datetime | None = None) -> Analysis:
    """`since`: older replies don't count as read now."""
    known = lab.known(region, account)
    picture = Picture(known, region=region, is_fresh=lambda k: since is None or k.reply.read_at >= since)
    return analyse(picture, account=account, settings=Settings(), rules=steps().rules)


def without_servers(replies: list[Reply]) -> list[Reply]:
    return [refused(r.ask) if r.ask.service in OF_SERVERS else r for r in replies]


@pytest.mark.row(50)
def test_ec2_then_s3_half_an_hour_later(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    """Allowed to use what is an hour old, the second scan leaves the network alone. Only what lies behind a path is
    read once more at the end. S3 gets its own first list in step 28, so this one is made up."""
    monkeypatch.setitem(FIRST, "s3", ("s3:ListBuckets",))
    monkeypatch.setitem(OWN, "s3", {"s3", "s3control"})
    lab.scan(SAVED, think=RULES)
    lab.time.seconds += 1800
    second = lab.scan(SAVED, think=RULES, service="s3", settings=Settings(max_age_minutes=60))
    at_the_end = second.kinds.index("settling")
    collected = [e.call for e in second.told[:at_the_end] if e.kind == "reply"]
    assert "s3:GetBucketPolicy" in collected
    assert not {name.split(":")[0] for name in collected} & {*OF_SERVERS, "iam", "organizations"}
    again = {a.operation for a in second.asked if a.service == "ec2"}
    assert again == {a.operation for a in look(lab).behind_paths if a.service == "ec2"}
    assert "DescribeVpcs" not in again  # no path rests on it
    assert count(look(lab)) == (3, 0)


@pytest.mark.row(51)
def test_a_bucket_is_opened_right_after_a_scan(lab: Lab) -> None:
    before = copied(lambda a: a.put("s3", "GetBucketPolicy", None, Bucket=BACKUP_BUCKET))
    lab.scan(before, think=RULES)
    assert not any(len(w.steps) == 1 for w in look(lab).ways)
    lab.time.seconds += 300
    lab.scan(SAVED, think=RULES)
    assert count(look(lab)) == (3, 0)


def test_the_ports_are_closed_right_after_a_scan(lab: Lab) -> None:
    lab.scan(SAVED, think=RULES)
    lab.time.seconds += 300
    lab.scan(copied(lambda a: a.group.update(IpPermissions=[])), think=RULES)
    assert [key(w)[1] for w in look(lab).ways] == [("S3-PUBLIC-READ",)]


@pytest.mark.row(53)
def test_a_day_later_everything_about_servers_is_refused(lab: Lab) -> None:
    """The paths stay, possible, and say from when the old facts are. The public bucket has nothing to do with it."""
    lab.scan(SAVED, think=RULES)
    lab.time.seconds += 86400
    lab.scan(without_servers(SAVED), think=RULES)
    found = look(lab)
    assert count(found) == (1, 2)
    for way in found.ways:
        assert (way.status.word == "confirmed") == (len(way.steps) == 1)
        assert {m.cause for m in way.status.gaps} == ({REFUSED_TODAY} if len(way.steps) == 3 else set())


@pytest.mark.row(54)
def test_a_no_that_rests_on_an_old_reply(lab: Lab) -> None:
    """Yesterday the server was stopped. Today nobody may look. So nothing is called shut."""
    lab.scan(copied(lambda a: a.server.update(State={"Code": 80, "Name": "stopped"})), think=RULES)
    assert any(s.rule.id == "NET-FOOTHOLD" for s in look(lab).outside.blocked)
    lab.time.seconds += 86400
    lab.scan(without_servers(SAVED), think=RULES)
    found = look(lab).outside
    assert not any(s.rule.id == "NET-FOOTHOLD" for s in found.blocked)
    ends = [s for s in found.open_ends if s.rule.id == "NET-FOOTHOLD"]
    assert ends
    assert REFUSED_TODAY in {m.cause for s in ends for m in s.answer.missing}


def test_a_reply_that_is_too_old_is_no_proof(lab: Lab) -> None:
    lab.scan(SAVED, think=RULES)
    found = look(lab, since=lab.time.now())
    assert count(found) == (0, 3)
    assert {m.cause for w in found.ways for m in w.status.gaps} == {
        "last read on 15 January, not read again yet"
    }
    assert found.wanted >= found.behind_paths


def test_only_the_policy_of_one_bucket_is_refused(lab: Lab) -> None:
    lab.scan(SAVED, think=RULES)
    lab.time.seconds += 86400
    ask = Ask.make("s3", "GetBucketPolicy", GLOBAL, Bucket=BACKUP_BUCKET)
    lab.scan([refused(ask) if r.ask == ask else r for r in SAVED], think=RULES)
    found = look(lab)
    assert count(found) == (1, 2)
    assert all(BACKUP_BUCKET in str(w.target) for w in found.ways if w.status.word == "possible")


def test_a_bucket_that_was_made_again_is_never_called_public(lab: Lab) -> None:
    """The name is the same, the bucket isn't. The old policy says nothing about it."""
    lab.scan(SAVED, think=RULES)
    lab.time.seconds += 86400

    def newer(a: Copy) -> None:
        for bucket in a.get("s3", "ListBuckets")["Buckets"]:
            if bucket["Name"] == BACKUP_BUCKET:
                bucket["CreationDate"] = "2026-01-16T09:00:00+00:00"
        a.refuse(a.ask("s3", "GetBucketPolicy", Bucket=BACKUP_BUCKET))

    lab.scan(copied(newer), think=RULES)
    found = look(lab)
    assert not any(len(w.steps) == 1 for w in found.ways)
    assert any(s.rule.id == "S3-PUBLIC-READ" for s in found.outside.open_ends)


@pytest.mark.row(56)
def test_a_deleted_server_takes_its_paths_along(lab: Lab) -> None:
    """Gone from the list, or still in it for an hour as "terminated"."""
    lab.scan(SAVED, think=RULES)
    lab.time.seconds += 300
    lab.scan(copied(lambda a: a.server.update(State={"Code": 48, "Name": "terminated"})), think=RULES)
    assert [len(w.steps) for w in look(lab).ways] == [1]
    lab.scan(copied(lambda a: a.get("ec2", "DescribeInstances").update(Reservations=[])), think=RULES)
    found = look(lab)
    assert [len(w.steps) for w in found.ways] == [1]
    assert found.outside.open_ends == []


def test_a_scan_that_was_cut_off_gives_the_same_paths_when_it_is_finished(lab: Lab) -> None:
    class Ends(ReplayReader):
        def read(self, ask: Ask, stop: Event) -> Reply:
            if len(self.asked) > 25:
                raise UserProblem("signed_out", "Your AWS sign-in has ended.", "Sign in again.", "aws login")
            return super().read(ask, stop)

    first = lab.scan(Ends(SAVED, clock=lab.time.now), think=RULES)
    assert first.row["status"] == "partial"
    second = lab.scan(SAVED, think=RULES)
    assert len(second.asked) < len(SAVED)
    assert count(look(lab)) == (3, 0)


def test_the_same_paths_after_a_restart(lab: Lab, data_folder: Path, now: datetime) -> None:
    lab.scan(SAVED, think=RULES)
    before = [(key(w), w.status) for w in look(lab).ways]
    lab.store.close()
    lab.store = open_store(data_folder, now)
    assert [(key(w), w.status) for w in look(lab).ways] == before


def copied(change: Callable[[Copy], object]) -> list[Reply]:
    account = Copy(SAVED)
    change(account)
    return list(account.replies.values())
