"""A broken file stops the app at the start, with a sentence that names file, step and field."""

from pathlib import Path
from typing import Any

import pytest
import yaml

from cloudsentinel.analyse import steps
from cloudsentinel.knowledge.loader import StepFileError, Steps, load_steps

GOOD: dict[str, Any] = {
    "id": "S3-READ",
    "batch": 1,
    "who": "X",
    "needs": ["holds(X)", "can(X, s3:GetObject, B)"],
    "gives": "reads(B)",
    "say": "{X} reads files in {B}",
    "stop": ["remove-permission"],
    "covers": ["OUT-2"],
    "learn_more": ["https://docs.aws.amazon.com/s3"],
}


def load(folder: Path, *about: Any) -> Steps:
    (folder / "some.yaml").write_text(yaml.safe_dump(list(about)))
    return load_steps(folder)


def test_a_good_file(tmp_path: Path) -> None:
    found = load(tmp_path, GOOD)
    assert [r.id for r in found.rules] == ["S3-READ"]
    assert found.later == ()


def test_our_own_files() -> None:
    found = steps()
    assert sorted(r.id for r in found.rules) == [
        "EC2-ROLE-CREDENTIALS",
        "NET-FOOTHOLD",
        "S3-PUBLIC-READ",
        "S3-READ",
    ]
    assert found is steps()  # read once, at the start


BROKEN: list[tuple[str, dict[str, Any], str, str]] = [
    ("a field with a typing mistake", {"neds": []}, "neds", "nobody knows this field"),
    ("a field is missing", {"say": None}, "say", "is missing"),
    ("not a list", {"needs": "holds(X)"}, "needs", "must be a list of texts"),
    ("a need that can't be read", {"needs": ["holds(X", "can(X, s3:GetObject, B)"]}, "needs", ""),
    ("nothing that the attacker has", {"needs": ["can(X, s3:GetObject, B)"]}, "needs", "already has"),
    ("no such question", {"needs": ["holds(X)", "may(X, B)"]}, "needs", "there is no question may"),
    ("too few things", {"needs": ["holds(X)", "can(X, B)"]}, "needs", "can takes 3 things, not 2"),
    ("a fact with too many places", {"needs": ["holds(X, Y)", "can(X, s3:GetObject, B)"]}, "needs", "places"),
    ("a gain that nobody can have", {"gives": "owns(B)"}, "gives", "nothing that an attacker can have"),
    ("a gain from nowhere", {"gives": "reads(C)"}, "needs", "C"),
    ("a sentence with a loose end", {"say": "{X} reads {C}"}, "say", "no need names C"),
    ("nobody does it", {"who": None}, "who", "needs somebody who does it"),
    (
        "somebody else is asked about",
        {"needs": ["holds(X)", "holds(Y)", "can(Y, s3:GetObject, B)"]},
        "who",
        "somebody else",
    ),
    (
        "a server isn't a bucket",
        {"needs": ["runs_code(B)", "holds(X)", "can(X, s3:GetObject, B)"]},
        "needs",
        "B is a",
    ),
    (
        "we don't know the service",
        {"needs": ["holds(X)", "can(X, ses:Send, B)"]},
        "needs",
        "ses:Send works on",
    ),
    ("no way to stop it", {"stop": []}, "stop", "no way to stop it"),
    ("a link that isn't one", {"learn_more": ["docs"]}, "learn_more", "https"),
    ("a switch that isn't one", {"setting": "workers"}, "setting", "no switch workers"),
    ("breaks something, changes nothing", {"destructive": True}, "destructive", "also changes"),
    ("yes in quotes", {"changes": "yes"}, "changes", "true or false"),
    ("a batch in words", {"batch": "one"}, "batch", "must be a number"),
]


@pytest.mark.parametrize(("change", "field", "says"), [b[1:] for b in BROKEN], ids=[b[0] for b in BROKEN])
def test_a_broken_file(tmp_path: Path, change: dict[str, Any], field: str, says: str) -> None:
    about = {k: v for k, v in (GOOD | change).items() if v is not None}
    with pytest.raises(StepFileError) as caught:
        load(tmp_path, about)
    assert (caught.value.file, caught.value.step, caught.value.field) == ("some.yaml", "S3-READ", field)
    assert says in str(caught.value)


def test_two_steps_with_one_name(tmp_path: Path) -> None:
    with pytest.raises(StepFileError, match="two steps with this id"):
        load(tmp_path, GOOD, GOOD)


def test_not_even_a_step(tmp_path: Path) -> None:
    with pytest.raises(StepFileError, match=r"some.yaml, step 1, -"):
        load(tmp_path, "S3-READ")


@pytest.mark.row(116)
def test_a_step_whose_questions_come_later(tmp_path: Path) -> None:
    """It isn't used yet, and it isn't forgotten either: it stands in `later`, so that a result can name it."""
    later = GOOD | {"id": "SSM-SEND-COMMAND", "batch": 3, "needs": ["holds(X)", "ssm_online(I)"]}
    later |= {"gives": "runs_code(I)", "say": "{X} runs commands on {I}"}
    found = load(tmp_path, GOOD, later)
    assert [r.id for r in found.rules] == ["S3-READ"]
    assert [r.id for r in found.later] == ["SSM-SEND-COMMAND"]


def test_a_later_step_must_be_well_written_too(tmp_path: Path) -> None:
    with pytest.raises(StepFileError, match="is missing"):
        load(tmp_path, {k: v for k, v in GOOD.items() if k != "stop"} | {"batch": 3})
