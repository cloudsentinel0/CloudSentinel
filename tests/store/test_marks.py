"""What the person says about a path or a thing, and what stays of it after the next scan."""

import pytest
from ended import called, now_shown, say, scanned
from scans import ACCOUNT, Lab, code_of, moved
from variants import (
    BACKUPS,
    EVERYBODY,
    NUMBER,
    Copy,
    block_public,
    boundary,
    lab,
    open_ports,
    port,
    replaced,
    tagged,
)

from cloudsentinel.errors import UserProblem
from cloudsentinel.outcome import unmark
from cloudsentinel.settings import Settings
from cloudsentinel.store.marks import marks
from cloudsentinel.store.results import paths_per_scan

BUCKET = f"arn:aws:s3:::{BACKUPS}"
STRAIGHT = "Straight to payments backups"
TO_CUSTOMERS = "Through the server to customer records"


@pytest.fixture(autouse=True)
def at_once(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("cloudsentinel.scan.LET_IT_SETTLE", 0)


@pytest.fixture
def on(lab: Lab) -> Lab:
    """By another name, because `lab()` makes an account here."""
    return lab


def take_back(on: Lab, subject: str, kind: str) -> bool:
    return unmark(on.store, Settings(), ACCOUNT, subject, kind, on.time.now())  # type: ignore[arg-type]


@pytest.mark.row(111)
def test_a_website_is_public_on_purpose(on: Lab) -> None:
    scan = scanned(on, lab())
    before = now_shown(on)
    assert say(on, BUCKET, "website", "our downloads")
    found = now_shown(on)
    assert BUCKET not in {p.target.id for p in found.paths}
    assert [(m.kind, m.note) for m in found.marks] == [("website", "our downloads")]
    assert (found.scan_id, found.as_of) == (scan.id, before.as_of)  # the same scan, only judged again
    assert paths_per_scan(on.store) == {scan.id: 1}
    assert take_back(on, BUCKET, "website")
    assert now_shown(on) == before


@pytest.mark.row(147)
def test_i_fixed_it_changes_no_answer(on: Lab) -> None:
    """Only the next scan can say so."""
    scanned(on, lab())
    path = called(now_shown(on), TO_CUSTOMERS)
    assert say(on, path.path_key, "i_fixed_it")
    found = now_shown(on)
    assert called(found, TO_CUSTOMERS) == path
    assert [m.kind for m in found.marks] == ["i_fixed_it"]
    scanned(on, lab(open_ports()))
    assert not any(p.through_server for p in now_shown(on).paths)


@pytest.mark.row(148)
def test_a_yes_is_for_what_was_seen_then(on: Lab) -> None:
    first = scanned(on, lab(open_ports(port(8080))))
    path = called(now_shown(on), TO_CUSTOMERS)
    say(on, path.path_key, "accepted", "only until March")
    accepted = called(now_shown(on), TO_CUSTOMERS).accepted
    assert accepted
    assert (accepted.holds, accepted.note, accepted.say) == (True, "only until March", "")
    assert paths_per_scan(on.store) == {first.id: 2}

    # Nothing is new: it stays quiet, also with another server in the same place
    scanned(on, lab(open_ports(port(8080))))
    assert (again := called(now_shown(on), TO_CUSTOMERS).accepted)
    assert again.holds

    last = scanned(on, lab(open_ports(port(8080), port(22, EVERYBODY))))
    back = called(now_shown(on), TO_CUSTOMERS).accepted
    assert back
    assert not back.holds
    day = f"{on.time.now():%-d %B}"
    assert back.say.startswith(f"You accepted this on {day}")
    assert "Since then new: 22 from " in back.say
    assert paths_per_scan(on.store)[last.id] == 3


def cut_boundary(a: Copy) -> None:
    """The role has a limit, and nobody lets us read it."""
    boundary()(a)
    limit = {"PolicyArn": f"arn:aws:iam::{NUMBER}:policy/limit"}
    a.put("iam", "GetPolicy", None, **limit)
    a.refuse(a.ask("iam", "GetPolicy", **limit))


def test_a_yes_does_not_cover_other_proof(on: Lab) -> None:
    """The same way, but now we are less sure of it. That is another thing to say yes to."""
    scanned(on, lab())
    key = called(now_shown(on), TO_CUSTOMERS).path_key
    say(on, key, "accepted")
    scanned(on, lab(cut_boundary))
    one = called(now_shown(on), TO_CUSTOMERS)
    assert (one.path_key, one.status) == (key, "possible")
    assert one.accepted
    assert not one.accepted.holds
    assert "it is possible" in one.accepted.say


def test_a_finding_can_be_accepted(on: Lab) -> None:
    scanned(on, lab())
    old = next(f for f in now_shown(on).findings if f.kind == "metadata-v1")
    say(on, old.key, "accepted", "old software")
    new = next(f for f in now_shown(on).findings if f.key == old.key)
    assert new.accepted
    assert new.accepted.holds


def test_important_and_not_important_exclude_each_other(on: Lab) -> None:
    scanned(on, lab())
    say(on, BUCKET, "not_important")
    assert called(now_shown(on), STRAIGHT).severity.impact == "low"
    say(on, BUCKET, "important")
    severity = called(now_shown(on), STRAIGHT).severity
    assert (severity.impact, severity.reasons[1]) == ("high", "You marked it as important")
    assert [m.kind for m in marks(on.store, ACCOUNT)] == ["important"]


def test_marks_stay_when_a_thing_goes_and_comes_back(on: Lab) -> None:
    scanned(on, lab())
    say(on, BUCKET, "website")
    scanned(on, lab(block_public(BACKUPS)))
    scanned(on, lab())
    assert BUCKET not in {p.target.id for p in now_shown(on).paths}


@pytest.mark.parametrize(
    ("subject", "kind", "code"),
    [
        (BUCKET, "accepted", "bad_input"),
        ("a path", "website", "bad_input"),
        ("a path", "important", "bad_input"),
        ("arn:aws:s3:::somebody-else", "website", "not_found"),
        ("nothing", "accepted", "not_found"),
    ],
)
def test_a_mark_must_fit(on: Lab, subject: str, kind: str, code: str) -> None:
    scanned(on, lab())
    if subject == "a path":
        subject = now_shown(on).paths[0].path_key
    with pytest.raises(UserProblem) as told:
        say(on, subject, kind)  # type: ignore[arg-type]
    assert told.value.code == code
    assert marks(on.store, ACCOUNT) == []


def test_taking_back_what_was_never_said(on: Lab) -> None:
    scanned(on, lab())
    with pytest.raises(UserProblem):
        take_back(on, BUCKET, "website")


def test_a_mark_counts_in_every_region(on: Lab) -> None:
    here = lab()
    scanned(on, here)
    there = lab()
    there.replies = {r.ask: r for r in moved(there.replies.values(), "eu-west-1")}
    scan = scanned(on, there, region="eu-west-1")
    assert code_of(scan.row) is None
    say(on, BUCKET, "website")
    for region in ("us-east-1", "eu-west-1"):
        assert BUCKET not in {p.target.id for p in now_shown(on, region).paths}


def test_a_scan_that_was_cut_short_still_says_so_after_a_mark(on: Lab) -> None:
    scanned(on, lab(), max_rounds=1)
    before = [n.kind for n in now_shown(on).notices]
    assert "limit" in before
    subject = now_shown(on).servers[0].thing.id
    say(on, subject, "not_important")
    assert [n.kind for n in now_shown(on).notices] == before


def test_a_replaced_server_of_a_group_keeps_the_yes(on: Lab) -> None:
    group = tagged(**{"aws:autoscaling:groupName": "acme-web"})
    scanned(on, lab(group))
    say(on, called(now_shown(on), TO_CUSTOMERS).path_key, "accepted")
    scanned(on, lab(lambda a: (group(a), replaced(a))))
    kept = called(now_shown(on), TO_CUSTOMERS).accepted
    assert kept
    assert kept.holds
