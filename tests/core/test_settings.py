"""The settings are exactly those of the plan, with the same defaults."""

import re
from pathlib import Path

import pytest
from pydantic import ValidationError

from cloudsentinel.settings import Settings

PLAN = Path(__file__).parents[2] / "docs" / "redesign" / "plan" / "00-shapes.md"


def planned() -> dict[str, str]:
    section = PLAN.read_text().split("\n## 5. ")[1].split("\n## ")[0]
    found: dict[str, str] = {}
    for line in section.splitlines():
        if line.startswith("| `"):
            names, default = (cell.strip() for cell in line.split("|")[1:3])
            each = re.findall(r"`([^`]+)`", names)
            defaults = default.split(", ") if len(each) == len(default.split(", ")) else [default] * len(each)
            found |= dict(zip(each, defaults, strict=True))
    return found


def as_the_plan_writes_it(value: object) -> str:
    match value:
        case bool():
            return "on" if value else "off"
        case int():
            return f"{value:,}"
        case str():
            return f"`{value}`"
        case tuple():
            return ", ".join(value) or "empty"
    raise TypeError(value)


def test_names_and_defaults_are_those_of_the_plan() -> None:
    ours = {name: as_the_plan_writes_it(value) for name, value in Settings().model_dump().items()}
    assert ours == planned()


def test_every_setting_says_what_it_means() -> None:
    assert [n for n, field in Settings.model_fields.items() if not field.description] == []


@pytest.mark.parametrize(
    "bad",
    [
        {"max_rounds": 0},
        {"workers": 100},
        {"own_accounts": ["123"]},
        {"own_addresses": ["office"]},
        {"other_regions": "some"},
        {"max_rouns": 3},
    ],
)
def test_nonsense_is_refused(bad: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        Settings.model_validate(bad)


def test_addresses_are_written_one_way() -> None:
    assert Settings.model_validate({"own_addresses": ["198.51.100.7/24", "2001:DB8::1"]}).own_addresses == (
        "198.51.100.0/24",
        "2001:db8::1/128",
    )


def test_the_fingerprint_changes_with_the_settings() -> None:
    assert Settings().fingerprint() == Settings().fingerprint()
    assert Settings().fingerprint() != Settings(max_rounds=5).fingerprint()
