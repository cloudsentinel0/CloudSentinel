"""A whole scan from saved replies: what is asked, how often, and what is saved."""

import gzip
import json
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from threading import Event
from typing import Any

import pytest
from planted import left, secrets_everywhere
from saved import load
from scans import (
    ACCOUNT,
    BUCKETS,
    GROUPS,
    IAM,
    SERVERS,
    WHO,
    Changing,
    Lab,
    about_buckets,
    changed,
    code_of,
    policy,
    refused,
)

from cloudsentinel.account.picture import Picture
from cloudsentinel.collect.asks import Ask, Reply, Status
from cloudsentinel.collect.catalogue import call
from cloudsentinel.collect.follow import FIRST, OWN, first_list, in_order, where_listed
from cloudsentinel.collect.redact import Redactor
from cloudsentinel.collect.replay import NotSaved, ReplayReader
from cloudsentinel.errors import UserProblem
from cloudsentinel.scan import LET_IT_SETTLE, Look
from cloudsentinel.settings import Settings
from cloudsentinel.store.replies import Known

HERE = "us-east-1"
FIRST_LIST = first_list("ec2", HERE)
LAB = load("lab1")
LOGS, BACKUPS = (
    "acme-edge-logs-prod-111122223333-us-east-1",
    "acme-payments-backups-prod-111122223333-us-east-1",
)
GONE = Status.FAILED


# ---- round 1


@pytest.mark.parametrize("name", ["lab1", "empty"])
def test_the_first_round_reads_the_service_page_and_saves_every_reply(lab: Lab, name: str) -> None:
    done = lab.scan(load(name))
    assert done.asked[0] == WHO  # before anything else: whose account is this?
    assert sorted(map(str, done.asked)) == sorted(
        map(str, [WHO, *FIRST_LIST, IAM])
    )  # IAM once more at the end
    assert lab.tried(done.id) == {WHO, *FIRST_LIST}
    assert (done.row["status"], done.row["rounds"], done.row["hit_limit"]) == ("done", 1, 0)
    saved = {r.ask: r.content for r in load(name)}
    assert {a: k.reply.content for a, k in lab.known().items()} == {a: saved[a] for a in lab.known()}


def test_every_service_with_a_first_list_knows_what_is_its_own() -> None:
    assert FIRST.keys() == OWN.keys()
    for service in FIRST:
        assert {a.service for a in first_list(service, HERE)} & OWN[service]


def test_the_most_useful_half_comes_first() -> None:
    mixed = [policy(LOGS), SERVERS, IAM, call("organizations", "DescribeOrganization").ask(HERE), BUCKETS]
    names = [a.operation for a in in_order(mixed)]
    assert names == [
        "DescribeOrganization",
        "GetAccountAuthorizationDetails",
        "DescribeInstances",
        "ListBuckets",
        "GetBucketPolicy",
    ]


# ---- as far as somebody asks


def test_it_follows_what_the_rules_ask_for(lab: Lab) -> None:
    done = lab.scan(LAB, think=about_buckets)
    assert (
        done.row["rounds"] == 3
    )  # the lists, the policy of each bucket, the switch of the one that has a policy
    rounds = [e.calls for e in done.told if e.kind == "round"]
    assert rounds == [len(FIRST_LIST), 3, 1]
    assert set(done.asked) == {
        WHO,
        *FIRST_LIST,
        *[policy(b["Name"]) for b in lab.known()[BUCKETS].reply.content["Buckets"]],  # type: ignore[index]
        call("s3", "GetPublicAccessBlock").ask(HERE, Bucket=BACKUPS),
    }
    assert [a for a in done.asked if done.asked.count(a) > 1] == [IAM, IAM]


def test_a_refused_call_is_not_tried_again_and_stops_nothing(lab: Lab) -> None:
    replies = [r for r in LAB if r.ask != policy(LOGS)] + [refused(policy(LOGS))]
    done = lab.scan(replies, think=about_buckets)
    assert done.asked.count(policy(LOGS)) == 1
    assert done.row["status"] == "done"
    assert lab.known()[policy(LOGS)].reply.status is Status.DENIED


def test_an_account_that_refuses_everything(lab: Lab) -> None:
    who = [r for r in LAB if r.ask == WHO]
    done = lab.scan(ReplayReader(who, unknown="denied", clock=lab.time.now), think=about_buckets)
    assert done.row["status"] == "done"  # we did all we could. The result will say what is unknown
    assert sorted(map(str, done.asked)) == sorted(map(str, [WHO, *FIRST_LIST]))  # nothing twice
    assert {k.reply.status for a, k in lab.known().items() if a != WHO} == {Status.DENIED}
    assert lab.time.stop.waits == []


def test_whoever_wants_the_same_again_does_not_get_it(lab: Lab) -> None:
    """Even if a rule insists. Otherwise one refused call could keep us going until the limit."""
    done = lab.scan(LAB, think=lambda _: Look(frozenset({policy(LOGS), GROUPS})))
    assert (done.asked.count(policy(LOGS)), done.asked.count(GROUPS)) == (1, 1)
    assert (done.row["rounds"], done.row["hit_limit"]) == (2, 0)


def test_what_was_refused_today_is_not_wanted_again_today(lab: Lab) -> None:
    """Yesterday's servers are still known. Asking a second time today wouldn't change the answer."""
    lab.scan(LAB)
    lab.time.seconds += 86_400
    wanted: list[frozenset[Ask]] = []

    def think(picture: Picture[Known]) -> Look:
        assert len(picture.rows("ec2", "DescribeInstances")) == 1
        wanted.append(picture.wanted)
        return Look()

    lab.scan([r for r in LAB if r.ask != SERVERS] + [refused(SERVERS)], think=think)
    assert set(wanted) == {frozenset()}


def test_a_rule_that_always_wants_more_hits_the_limit(lab: Lab) -> None:
    def never_enough(_: Picture[Known]) -> Look:
        assert len(reader.asked) < 100, "it would go on for ever"
        return Look(frozenset({policy(f"acme-{len(reader.asked)}")}))

    reader = ReplayReader([r for r in LAB if r.ask == WHO], unknown="denied", clock=lab.time.now)
    done = lab.scan(reader, settings=Settings(max_rounds=4), think=never_enough)
    assert (done.row["status"], done.row["rounds"], done.row["hit_limit"]) == ("done", 4, 1)


# ---- the sign-in


class EndsAfter(ReplayReader):
    """The sign-in ends after some calls."""

    calls = 0

    def read(self, ask: Ask, stop: Event) -> Reply:
        if len(self.asked) >= self.calls:
            raise UserProblem("signed_out", "Your AWS sign-in has ended.", "Sign in again.", "aws login")
        return super().read(ask, stop)


@pytest.mark.row(3)
@pytest.mark.parametrize("calls", [2, 5, 12])
def test_the_sign_in_ends_halfway(lab: Lab, calls: int) -> None:
    reader = EndsAfter(LAB, clock=lab.time.now)
    reader.calls = calls
    one = Settings(workers=1)
    first = lab.scan(reader, settings=one)
    assert (first.row["status"], first.problem) == ("partial", "signed_out")
    assert first.kinds[-1] == "stopped"
    assert first.told[-1].problem.command == "aws login"  # type: ignore[union-attr]
    assert len(lab.tried(first.id)) == calls
    assert not {k.reply.status for k in lab.known().values()} & {Status.DENIED, Status.FAILED}

    second = lab.scan(LAB, settings=one)  # goes on from there
    assert second.row["status"] == "done"
    twice = lab.tried(first.id) & lab.tried(second.id) - {WHO, IAM}
    assert twice == set()
    assert lab.known().keys() == {WHO, *FIRST_LIST}
    # What the first scan read of IAM is checked at the end, like everything that counts as read now
    assert second.asked.count(IAM) == 1 if IAM in lab.tried(first.id) else 2


def test_after_an_hour_everything_is_read_again(lab: Lab) -> None:
    reader = EndsAfter(LAB, clock=lab.time.now)
    reader.calls = 5
    lab.scan(reader)
    lab.time.seconds += 3600
    assert lab.tried(lab.scan(LAB).id) == {WHO, *FIRST_LIST}


def test_a_scan_that_was_cut_off_in_a_later_round_goes_on_there(lab: Lab) -> None:
    reader = EndsAfter(LAB, clock=lab.time.now)
    reader.calls = 1 + len(FIRST_LIST) + 1  # one of three bucket policies
    one = Settings(workers=1)
    lab.scan(reader, settings=one, think=about_buckets)
    second = lab.scan(LAB, settings=one, think=about_buckets)
    assert lab.tried(second.id) & set(FIRST_LIST) == {IAM}
    assert [e.calls for e in second.told if e.kind == "round"] == [2, 1]


def test_the_sign_in_now_leads_to_another_account(lab: Lab) -> None:
    done = lab.scan(LAB, account="aws:444455556666")
    assert (done.row["status"], done.problem) == ("failed", "other_account")
    assert done.kinds == ["started", "failed"]
    assert lab.known(account="aws:444455556666") == {}  # not one reply under the wrong name


def test_nobody_says_whose_account_it_is(lab: Lab) -> None:
    done = lab.scan([refused(WHO, Status.TIMEOUT, "ConnectTimeoutError")])
    assert (done.row["status"], done.problem) == ("partial", "offline")
    assert lab.known() == {}


LISTS_FUNCTIONS = "lambda ListFunctions us-east-1"
NO_SERVER = "InvalidInstanceID.NotFound"


# ---- AWS changes while we read


@pytest.mark.row(28)
def test_something_that_was_made_while_we_read_is_found(lab: Lab) -> None:
    """The server is in the list. Its new security group was made after we had read the groups."""

    def new_group(content: dict[str, Any]) -> None:
        content["Reservations"][0]["Instances"][0]["SecurityGroups"].append(
            {"GroupId": "sg-0new", "GroupName": "new"}
        )

    def with_group(content: dict[str, Any]) -> None:
        content["SecurityGroups"].append({**content["SecurityGroups"][0], "GroupId": "sg-0new"})

    replies = [r for r in LAB if r.ask != SERVERS] + [changed(LAB, SERVERS, new_group)]
    looked: list[int] = []

    def think(picture: Picture[Known]) -> Look:
        looked.append(len(picture.rows("ec2", "DescribeSecurityGroups")))
        return Look()

    reader = Changing(replies, lab.time.now, {GROUPS: [changed(LAB, GROUPS, with_group)]})
    done = lab.scan(reader, think=think)
    assert done.asked.count(GROUPS) == 2
    assert lab.time.stop.waits == [LET_IT_SETTLE]
    assert len(lab.known()[GROUPS].reply.content["SecurityGroups"]) == 3  # type: ignore[index]
    assert looked[:2] == [2, 3]  # and the rules look again


def test_a_name_that_stays_a_riddle_ends_the_scan_all_the_same(lab: Lab) -> None:
    replies = [r for r in LAB if r.ask != GROUPS] + [
        changed(LAB, GROUPS, lambda c: c["SecurityGroups"].clear())
    ]
    done = lab.scan(replies)
    assert done.asked.count(GROUPS) == 2
    assert done.row["status"] == "done"


@pytest.mark.row(27)
def test_a_bucket_that_was_deleted_while_we_read(lab: Lab) -> None:
    """Yesterday it had a public policy. Today it is still in the list, and gone when we ask for its policy."""
    lab.scan(LAB, think=about_buckets)
    assert lab.known()[policy(BACKUPS)].reply.content
    lab.time.seconds += 86_400

    def without(content: dict[str, Any]) -> None:
        content["Buckets"] = [b for b in content["Buckets"] if b["Name"] != BACKUPS]

    replies = [r for r in LAB if r.ask != policy(BACKUPS)] + [refused(policy(BACKUPS), GONE, "NoSuchBucket")]
    done = lab.scan(
        Changing(replies, lab.time.now, {BUCKETS: [changed(LAB, BUCKETS, without)]}), think=about_buckets
    )
    assert done.row["status"] == "done"
    assert done.asked.count(BUCKETS) == 2
    assert policy(BACKUPS) not in lab.known()  # and with it yesterday's public policy
    assert policy(LOGS) in lab.known()


@pytest.mark.parametrize(
    ("ask", "code", "look_in"),
    [
        (policy(LOGS), "NoSuchBucket", "s3 ListBuckets global"),
        (policy(LOGS), "InternalError", None),
        (Ask.make("iam", "GetRole", "global", RoleName="a"), "NoSuchEntity", str(IAM)),
        (Ask.make("lambda", "GetPolicy", HERE, FunctionName="a"), "ResourceNotFoundException", LISTS_FUNCTIONS),
        (Ask.make("ec2", "DescribeInstanceAttribute", HERE, InstanceId="i-0a"), NO_SERVER, str(SERVERS)),
        (Ask.make("kms", "DescribeKey", HERE, KeyId="a"), "NotFoundException", None),
    ],
)  # fmt: skip
def test_which_list_shows_whether_it_is_gone(ask: Ask, code: str, look_in: str | None) -> None:
    found = where_listed(refused(ask, GONE, code), HERE)
    assert (str(found) if found else None) == look_in
    assert where_listed(refused(ask, Status.DENIED, code), HERE) is None


def test_iam_changed_while_we_read(lab: Lab) -> None:
    """The second reading counts, and the rules look again."""

    def rename(content: dict[str, Any]) -> None:
        content["RoleDetailList"][0]["RoleName"] = "acme-new"

    seen = []

    def think(picture: Picture[Known]) -> Look:
        seen.append(picture.get("iam", "GetAccountAuthorizationDetails")["RoleDetailList"][0]["RoleName"])
        if seen[-1] == "acme-new":
            picture.get("s3", "GetBucketPolicy", Bucket=LOGS)
        return Look(picture.wanted)

    done = lab.scan(Changing(LAB, lab.time.now, {IAM: [changed(LAB, IAM, rename)]}), think=think)
    assert seen[0] != "acme-new"
    assert seen[-1] == "acme-new"
    assert policy(LOGS) in done.asked
    assert done.row["rounds"] == 2


# ---- what is behind a path is read once more before we show it


def slow(lab: Lab, minutes: float) -> Callable[[Picture[Known]], Look]:
    """Rules that find a path through the server, in a scan that takes long."""
    looks = []

    def think(_: Picture[Known]) -> Look:
        if not looks:
            lab.time.seconds += minutes * 60
        looks.append(1)
        return Look(behind_paths=frozenset({SERVERS}))

    return think


@pytest.mark.parametrize(("minutes", "times"), [(9, 1), (11, 2)])
def test_old_facts_behind_a_path_are_read_again(lab: Lab, minutes: float, times: int) -> None:
    done = lab.scan(LAB, think=slow(lab, minutes))
    assert done.asked.count(SERVERS) == times
    assert done.asked.count(GROUPS) == 1


def test_facts_that_change_each_time_do_not_keep_us_here_for_ever(lab: Lab) -> None:
    def think(_: Picture[Known]) -> Look:
        lab.time.seconds += 11 * 60
        return Look(behind_paths=frozenset({SERVERS}))

    versions = [changed(LAB, SERVERS, lambda c, n=n: c.update(n=n)) for n in range(9)]  # type: ignore[misc]
    done = lab.scan(Changing(LAB, lab.time.now, {SERVERS: versions}), think=think)
    assert done.asked.count(SERVERS) == 3
    assert done.row["status"] == "done"


# ---- when something breaks


def test_a_mistake_of_ours_is_noted_and_not_hidden(lab: Lab) -> None:
    with pytest.raises(NotSaved):
        lab.scan([r for r in LAB if r.ask != SERVERS], note=lambda _: "ab12cd34")
    assert (lab.last()["status"], code_of(lab.last())) == ("failed", "bug")
    said = lab.told[-1]
    assert said.kind == "failed"
    assert said.problem.ref == "ab12cd34"
    assert (
        "DescribeInstances" not in said.model_dump_json() + lab.last()["error"]
    )  # never the text of the error


def test_the_disk_is_full(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    def full(*_: Any) -> int:
        raise UserProblem("disk_full", "The disk is full.", "Free some space and scan again.")

    monkeypatch.setattr("cloudsentinel.scan.save_reply", full)
    done = lab.scan(LAB)
    assert (done.row["status"], done.kinds[-1]) == ("failed", "failed")


def test_trouble_while_tidying_up_does_not_spoil_the_scan(lab: Lab, monkeypatch: pytest.MonkeyPatch) -> None:
    def full(*_: Any) -> None:
        raise UserProblem("disk_full", "The disk is full.", "Free some space and scan again.")

    monkeypatch.setattr("cloudsentinel.scan.clean_up", full)
    done = lab.scan(LAB)
    assert (done.row["status"], done.kinds[-1]) == ("done", "done")


def test_old_scans_are_cleaned_up(lab: Lab) -> None:
    for _ in range(3):
        lab.scan(load("empty"), settings=Settings(keep_scans=1))
        lab.time.seconds += 60
    with lab.store.read() as db:
        assert db.execute("SELECT count(*) FROM scan").fetchone()[0] == 1


# ---- settings, and other accounts


def test_two_accounts_with_the_same_names(lab: Lab) -> None:
    other = "aws:444455556666"
    text = json.dumps([[str(r.ask), r.content] for r in LAB]).replace("111122223333", "444455556666")
    contents = {ask: content for ask, content in json.loads(text)}
    theirs = [replace(r, content=contents[str(r.ask)]) for r in LAB if r.ask in {WHO, *FIRST_LIST}]
    lab.scan(LAB)
    before = lab.known()
    lab.scan(theirs, account=other)
    assert lab.known() == before
    assert "111122223333" not in json.dumps([k.reply.content for k in lab.known(account=other).values()])


def test_no_planted_login_leaves_the_scan(lab: Lab, now: datetime, data_folder: Path) -> None:
    """Not in the saved files, not in the database, not in the events."""
    dirty, planted = secrets_everywhere(now)
    clean = [Redactor(b"test").reply(r) for r in dirty]
    asks = frozenset(r.ask for r in clean)
    lab_now = [r for r in LAB if r.ask not in asks]
    done = lab.scan([*lab_now, *clean], think=lambda _: Look(asks))
    assert asks <= lab.tried(done.id)
    files = [gzip.decompress(f.read_bytes()).decode() for f in data_folder.rglob("*.gz")]
    rows = "".join(f.read_bytes().decode("utf-8", "replace") for f in data_folder.glob("*.sqlite*"))
    told = "".join(e.model_dump_json() for e in done.told)
    assert len(files) > 20
    assert rows
    assert [p for p in planted if left(p, "\n".join([*files, rows, told]))] == []


def test_the_name_of_the_sign_in_is_noted(lab: Lab) -> None:
    lab.scan(LAB, name="lab")
    with lab.store.read() as db:
        row = db.execute("SELECT id, name FROM account").fetchone()
    assert tuple(row) == (ACCOUNT, "lab")


def test_minutes_are_minutes(lab: Lab) -> None:
    """`max_age_minutes` lets other services keep their facts, never the service that was chosen."""
    lab.scan(LAB)
    lab.time.seconds += timedelta(minutes=30).total_seconds()
    again = lab.scan(LAB, settings=Settings(max_age_minutes=60))
    assert {a.service for a in again.asked} == {"sts", "ec2", "elbv2"}
    lab.time.seconds += timedelta(minutes=45).total_seconds()
    assert IAM in lab.scan(LAB, settings=Settings(max_age_minutes=60)).asked
    lab.time.seconds += 1
    assert IAM in lab.scan(LAB).asked  # the normal setting: always
