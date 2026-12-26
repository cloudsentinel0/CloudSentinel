"""Reads the attack steps from their files, and checks them. A broken file stops the app at the start."""

from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from string import Formatter
from typing import Any

import yaml

from cloudsentinel.engine.rules import FACTS, Pattern, Rule, is_variable
from cloudsentinel.settings import Settings

from .questions import QUESTIONS, Question
from .questions.permissions import THING_OF

FOLDER = Path(__file__).with_name("steps")
READY = frozenset({1})  # groups of steps that are built
ALWAYS = {"id", "batch", "needs", "gives", "say", "stop", "covers", "learn_more"}
SOMETIMES = {"who", "assumes", "changes", "destructive", "setting"}
FOLLOWS = {"USE-BOOSTED"}  # goes away with the step before it, so it has no fix of its own

# What stands in the places of a fact
OF_FACT: Mapping[str, tuple[str, ...]] = {
    "outside": ("outsider",),
    "holds": ("identity",),
    "runs_code": ("server",),
    "boosted": ("identity",),
    "reads": ("thing",),
    "writes": ("thing",),
    "found": ("login",),
    "admin": ("account",),
}
PART_OF = {"role": "identity", "user": "identity"}  # and everything is a thing


class StepFileError(Exception):
    def __init__(self, file: str, step: str, field: str, wrong: str) -> None:
        super().__init__(f"{file}, {step}, {field}: {wrong}")
        self.file, self.step, self.field = file, step, field


@dataclass(frozen=True, slots=True)
class Steps:
    rules: tuple[Rule, ...]
    later: tuple[Rule, ...] = ()  # their questions aren't built yet. Never silently left out


def load_steps(
    folder: Path = FOLDER,
    questions: Mapping[str, Question] = QUESTIONS,
    batches: Collection[int] = READY,
) -> Steps:
    now: list[Rule] = []
    later: list[Rule] = []
    seen: set[str] = set()
    for file in sorted(folder.glob("*.yaml")):
        for number, about in enumerate(yaml.safe_load(file.read_text()) or [], 1):
            check = _Check(file.name, f"step {number}", about, questions)
            rule = check.step(built=isinstance(about, dict) and about.get("batch") in batches)
            if rule.id in seen:
                raise StepFileError(file.name, rule.id, "id", "there are two steps with this id")
            seen.add(rule.id)
            (now if about["batch"] in batches else later).append(rule)
    return Steps(tuple(now), tuple(later))


class _Check:
    def __init__(self, file: str, step: str, about: Any, questions: Mapping[str, Question]) -> None:
        self.file, self.name, self.about, self.questions = file, step, about, questions

    def wrong(self, field: str, text: str) -> StepFileError:
        return StepFileError(self.file, self.name, field, text)

    def step(self, *, built: bool) -> Rule:
        about = self.about
        if not isinstance(about, dict):
            raise self.wrong("-", "isn't a list of fields")
        self.name = str(about.get("id", self.name))
        if odd := sorted(set(about) - ALWAYS - SOMETIMES):
            raise self.wrong(odd[0], "nobody knows this field")
        if missing := sorted(ALWAYS - set(about)):
            raise self.wrong(missing[0], "is missing")
        self.fields()
        try:
            rule = Rule.read(about)
        except ValueError as error:
            raise self.wrong("needs", str(error)) from error
        self.needs(rule, built)
        self.who(rule)
        self.kinds(rule, built)
        return rule

    def fields(self) -> None:
        about = self.about
        for field in ("needs", "stop", "covers", "learn_more"):
            if not isinstance(about[field], list) or not all(isinstance(x, str) for x in about[field]):
                raise self.wrong(field, "must be a list of texts")
        if not isinstance(about["batch"], int):
            raise self.wrong("batch", "must be a number")
        for field in ("changes", "destructive"):
            if not isinstance(about.get(field, False), bool):
                raise self.wrong(field, "must be true or false")
        if about.get("destructive") and not about.get("changes"):
            raise self.wrong("destructive", "what breaks something also changes something")
        if not about["stop"] and about["id"] not in FOLLOWS:
            raise self.wrong("stop", "no way to stop it")
        if not about["learn_more"] or not all(x.startswith("https://") for x in about["learn_more"]):
            raise self.wrong("learn_more", "needs at least one https link")
        if (setting := about.get("setting")) and not _is_switch(setting):
            raise self.wrong("setting", f"there is no switch {setting} in the settings")

    def needs(self, rule: Rule, built: bool) -> None:
        if not rule.needs or rule.needs[0].name not in FACTS:
            raise self.wrong("needs", "the first one must be something the attacker already has")
        for need in rule.needs:
            if need.name in FACTS:
                continue
            if need.name not in self.questions:
                if built:
                    raise self.wrong("needs", f"there is no question {need.name}")
            elif len(need.args) != (count := len(self.questions[need.name].takes)):
                raise self.wrong("needs", f"{need.name} takes {count} things, not {len(need.args)}")
        if rule.gives.name not in FACTS:
            raise self.wrong("gives", f"{rule.gives.name} is nothing that an attacker can have")
        for pattern in (*rule.needs, rule.gives):
            if pattern.name in FACTS and len(pattern.args) != len(OF_FACT[pattern.name]):
                raise self.wrong("needs", f"{pattern} has too many or too few places")
        known = frozenset[str]().union(*(n.variables for n in rule.needs))
        for field, text in (("say", rule.say), ("assumes", rule.assumes)):
            if loose := sorted({name for _, name, _, _ in Formatter().parse(text) if name} - known):
                raise self.wrong(field, f"no need names {loose[0]}")

    def who(self, rule: Rule) -> None:
        """Else the permission of one identity could be used by another."""
        asks = [n for n in rule.needs if n.name.startswith("can") and n.name not in FACTS]
        if asks and not rule.who:
            raise self.wrong("who", f"{asks[0]} needs somebody who does it")
        if other := next((n for n in asks if n.args[0] != rule.who), None):
            raise self.wrong("who", f"{other} asks about somebody else")

    def kinds(self, rule: Rule, built: bool) -> None:
        kinds: dict[str, str] = {}
        for pattern, kind_of_place in self.places(rule, built):
            for word, kind in kind_of_place:
                if not is_variable(word):
                    continue
                before = kinds.setdefault(word, kind)
                if not (both := _both(before, kind)):
                    raise self.wrong("needs", f"{word} is a {before}, and in {pattern} a {kind}")
                kinds[word] = both

    def places(self, rule: Rule, built: bool) -> Iterator[tuple[Pattern, list[tuple[str, str]]]]:
        for p in (*rule.needs, rule.gives):
            if p.name in FACTS:
                yield p, list(zip(p.args, OF_FACT[p.name], strict=True))
            elif p.name in self.questions:
                takes = [self.thing(p, built) if k == "thing" else k for k in self.questions[p.name].takes]
                yield p, list(zip(p.args, takes, strict=True))

    def thing(self, need: Pattern, built: bool) -> str:
        """What the action works on: s3:GetObject on a bucket."""
        action = next((a for a in need.args if ":" in a), "")
        kind = THING_OF.get(action.partition(":")[0])
        if kind is None and built:
            raise self.wrong("needs", f"we don't know what {action or need} works on")
        return kind or "thing"


def _is_switch(name: Any) -> bool:
    field = Settings.model_fields.get(name) if isinstance(name, str) else None
    return field is not None and field.annotation is bool


def _both(a: str, b: str) -> str:
    """The narrower of two kinds, "" if nothing can be both."""
    for wide, narrow in ((a, b), (b, a)):
        if wide in (narrow, "thing") or PART_OF.get(narrow) == wide:
            return narrow
    return ""
