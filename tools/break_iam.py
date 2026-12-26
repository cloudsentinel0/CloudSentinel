"""Breaks the rules for permissions, one at a time: `uv run python tools/break_iam.py`."""

import sys

from breaking import Break, run

D, M, R, C, J = (f"iam/{name}.py" for name in ("document", "match", "request", "conditions", "decide"))
NEAR = {
    **{D: "tests/iam/test_odd_input.py", M: "tests/iam/test_values.py", R: "tests/iam/test_values.py"},
    **{C: "tests/iam/test_values.py", J: "tests/iam/test_cases.py"},
}

BREAKS = [
    # Reading a policy
    Break(
        "broken JSON is an empty policy",
        D,
        "return Policy(name, ask, False, _anything(at, 1, str(odd)))",
        "return Policy(name, ask, False, ())",
    ),
    Break("the second of two equal names wins", D, "if len(dict(pairs)) != len(pairs):", "if False:"),
    Break(
        "a statement we can't read only allows",
        D,
        'for effect in ("Allow", "Deny")',
        'for effect in ("Allow",)',
    ),
    Break(
        "an unknown part is skipped", D, "if unheard := sorted(set(raw) - _ELEMENTS):", "if unheard := []:"
    ),
    Break(
        "an unknown comparison is skipped",
        D,
        'strange = f"we don\'t know the comparison {written!r}"',
        "pass",
    ),
    Break("Action and NotAction together are fine", D, "if bool(actions) == bool(not_actions):", "if False:"),
    Break(
        "a statement without a resource is fine",
        D,
        "if not resources and not not_resources and",
        "if False and",
    ),
    Break("a short ARN isn't filled up", D, '":*" * (5 - a.count(":"))', '""'),
    Break(
        "a short ARN is filled up everywhere", D, "whole = _whole if identity else tuple", "whole = _whole"
    ),
    Break("variables also in the old version", D, 'document.get("Version") == "2012-10-17"', "True"),
    Break("true is written True", D, '"true" if one else "false"', "str(one)"),
    Break("the proof points one statement too far", D, 'f"{at}/Statement/{i}"', 'f"{at}/Statement/{i + 1}"'),
    # Matching
    Break("actions mind capitals", M, "ignore_case=True)", "ignore_case=False)"),
    Break(
        "ARNs ignore capitals",
        M,
        "_regex(filled, False).fullmatch(arn)",
        "_regex(filled, True).fullmatch(arn)",
    ),
    Break("a star stops at a slash", M, '".*" if wild and c == "*"', '"[^/]*" if wild and c == "*"'),
    Break("a question mark is a plain one", M, '"." if wild and c == "?"', '"[?]" if wild and c == "?"'),
    Break(
        "a star from a value is a wildcard",
        M,
        "pieces.append((value.values[0], False))",
        "pieces.append((value.values[0], True))",
    ),
    Break(
        "a variable without a value matches",
        M,
        "            if not default:\n                return None\n",
        "",
    ),
    Break("${*} is a wildcard", M, "pieces.append((variable, False))", "pieces.append((variable, True))"),
    Break("a line break ends the text", M, "re.DOTALL |", "0 |"),
    # What a call carries
    Break(
        "an unknown key counts as absent",
        R,
        'return Unclear("nothing we read gives its value")',
        "return ABSENT",
    ),
    Break("key names mind capitals", R, "name = key.lower()", "name = key"),
    Break(
        "the caller's own calls carry a source",
        R,
        "        if name in _ONLY_FROM_SERVICES:\n            return ABSENT\n",
        "",
    ),
    Break(
        "nothing is picked by the caller",
        R,
        "        if name in _PICKED or name.startswith(_PICKED_FAMILIES):\n            return CHOSEN\n",
        "",
    ),
    Break("tag names mind capitals", R, "if tag.lower() == name]", "if tag == name]"),
    Break("the first of two equal tags wins", R, "if len(found) > 1:", "if False:"),
    Break(
        "unknown tags are no tags",
        R,
        "    if tags is None:\n        return Unclear(why)",
        "    if tags is None:\n        return ABSENT",
    ),
    Break("a file has its bucket's tags", R, "if self.service in _NO_TAGS_FROM_THERE:", "if False:"),
    Break("role tags work with PassRole", R, 'if self.action.lower() == "iam:passrole" and', "if False and"),
    Break(
        "an address also through the endpoint",
        R,
        "            case Place.ENDPOINT if address:\n                return ABSENT\n",
        "",
    ),
    Break(
        "a copied login keeps the server's endpoint",
        R,
        "return Known((STRANGERS_ADDRESS,)) if address else ABSENT",
        'return Known((STRANGERS_ADDRESS,)) if address else Unclear("?")',
    ),
    Break(
        "the attacker can't pick a private address",
        R,
        "return CHOSEN  # the attacker's own network can use any private address",
        "return ABSENT",
    ),
    Break(
        "a key of a user carries MFA",
        R,
        "return ABSENT  # access keys never carry it",
        'return Known(("true",))',
    ),
    Break(
        "a role's MFA is surely absent",
        R,
        'case "aws:multifactorauthpresent" if who.kind == "user":',
        'case "aws:multifactorauthpresent":',
    ),
    Break("iam calls have no region", R, "if self.service in _ONE_REGION:", "if False:"),
    # Conditions
    Break("an unknown value makes it true", C, "return unknown(c.key, value.why)", "return yes()"),
    Break(
        "only one condition must be true",
        C,
        "return ALL(*(_one(c, request, variables) for c in conditions))",
        "return ANY(*(_one(c, request, variables) for c in conditions)) if conditions else yes()",
    ),
    Break(
        "two possible values: the first is taken",
        C,
        "if len({r.value for r in results}) == 1:",
        "if results:",
    ),
    Break(
        "without the key, 'is not' is false",
        C,
        'return "Not" in c.operator and c.of_set != "ForAnyValue"',
        "return False",
    ),
    Break(
        "without the key, ForAllValues is false",
        C,
        'if c.if_exists or c.of_set == "ForAllValues":',
        "if c.if_exists:",
    ),
    Break(
        "IfExists is ignored",
        C,
        'if c.if_exists or c.of_set == "ForAllValues":',
        'if c.of_set == "ForAllValues":',
    ),
    Break("'is not' any of them", C, "hits = [NOT(h) for h in hits]", "hits = hits"),
    Break(
        "Null is turned round",
        C,
        '(value is ABSENT) == (wanted == "true")',
        '(value is ABSENT) != (wanted == "true")',
    ),
    Break(
        "ForAnyValue wants all",
        C,
        'if c.of_set == "ForAnyValue" else ALL(*hits)',
        'if c.of_set == "x" else ALL(*hits)',
    ),
    Break(
        "a star stands for several parts of an ARN",
        C,
        "len(a) == len(b) == 6 and all(",
        "matches(((written, True),), carried) or all(",
    ),
    Break(
        "a large range is surely not the attacker's",
        C,
        "if carried == STRANGERS_ADDRESS and wide:",
        "if False:",
    ),
    Break(
        "a value that isn't a number is a no",
        C,
        'results.append(unknown(c.key, f"{written!r} can\'t be compared with {c.operator}"))',
        "results.append(no())",
    ),
    Break(
        "less than is turned round",
        C,
        '"NumericLessThan": _numbers(lambda a, b: a < b)',
        '"NumericLessThan": _numbers(lambda a, b: a > b)',
    ),
    Break(
        "a date without a zone is local",
        C,
        "found if found.tzinfo else found.replace(tzinfo=UTC)",
        "found.astimezone()",
    ),
    # The decision
    Break(
        "a deny is ignored",
        J,
        "return _blind_if(only_gaps(allow), ALL(deny, ",
        "return _blind_if(only_gaps(allow), ALL(",
    ),
    Break(
        "NotAction is read as Action",
        J,
        "return not any(action_matches(a, action) for a in statement.not_actions)",
        "return any(action_matches(a, action) for a in statement.not_actions)",
    ),
    Break(
        "NotResource is read as Resource", J, "else NOT(ANY(*where)) if where", "else ANY(*where) if where"
    ),
    Break("what is odd is ignored", J, "if s.odd else yes()", "if False else yes()"),
    Break(
        "what the caller picks isn't told",
        J,
        "return yes(*answer.because, *sent)",
        "return yes(*answer.because)",
    ),
    Break(
        "too many picks end in a sure no",
        J,
        "        if i == MOST_PICKS:\n            yield None\n            return\n",
        "        if i == MOST_PICKS:\n            return\n",
    ),
    Break("tags and tag names needn't agree", J, "if _fit_together(picks):", "if True:"),
    Break(
        "what we couldn't read isn't blind",
        J,
        "return _blind_if(type(some) is Unread, answer)",
        "return answer",
    ),
]

if __name__ == "__main__":
    sys.exit(run(BREAKS, "tests/iam", NEAR))
