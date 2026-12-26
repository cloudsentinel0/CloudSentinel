"""Takes one need out of one attack step at a time: `uv run python tools/break_steps.py`. A near miss must fail each time."""

import json
import sys
from pathlib import Path

import yaml
from breaking import ROOT, Break, run

STEPS = ROOT / "src" / "cloudsentinel" / "knowledge" / "steps"
Q = "knowledge/questions"

B, P, S, N, A, L = (
    f"{Q}/base.py",
    f"{Q}/permissions.py",
    f"{Q}/servers.py",
    f"{Q}/network.py",
    "analyse.py",
    "knowledge/loader.py",
)
K, W, M, G = (f"account/{name}.py" for name in ("keys", "identities", "limits", "buckets"))

D, U, E, H = "iam/decide.py", "iam/public.py", "account/picture.py", "store/replies.py"


def without_a_need(file: Path) -> list[Break]:
    """From "- id" to the line with its needs, so that the text stands there once."""
    text, found = file.read_text(), []
    for step in yaml.safe_load(text):
        begin = text.index(f"- id: {step['id']}\n")
        end = text.index("\n", text.index("\n  needs: ", begin) + 1)
        head = text[begin : text.index("\n  needs: ", begin)]
        for need in step["needs"]:
            left = json.dumps([n for n in step["needs"] if n != need])
            what = f"{step['id']} without {need}"
            found.append(
                Break(what, f"knowledge/steps/{file.name}", text[begin:end], f"{head}\n  needs: {left}")
            )
    return found


NEEDS = [b for file in sorted(STEPS.glob("*.yaml")) for b in without_a_need(file)]

BREAKS = [
    # What the attack steps lead to
    Break("what is behind a shut server is not looked at", A, 'for row in look.all("server").rows]', 'for row in look.all("server").rows[:0]]'),
    Break("the limit for assumptions is ignored", A, "keep=at_most(settings.assumed_steps)", "keep=at_most(9)"),
    Break("a switched-off start counts", A, "for name, on in who if on]", "for name, on in who]"),
    # Questions
    Break("old facts count as new", B, "if not old or (", "if True or ("),
    Break("an old no stays a no", B, "blind=answer.value is Value.DENIED) for one in old)", "blind=False) for one in old)"),
    Break("buckets that only a policy names are forgotten", B, "names |= _named_buckets(look)", "pass"),
    Break("half a list is a whole one", B, "return () if whole else", "return () if True else"),
    Break("a stopped server is open", N, "if one.state in SWITCHED_OFF:", "if False:"),
    Break("own offices are strangers", N, "ways_in(net_of(look), server_id, own_addresses(look))", "ways_in(net_of(look), server_id)"),
    Break("the metadata switch is ignored", S, 'if options["HttpEndpoint"] == "disabled":', "if False:"),
    Break("one unreadable profile hides the others", S, "gaps.append(not_read(gap))", "pass"),
    Break("only a plain file is asked about", P, "    for policy in policies:\n        for text in", "    for policy in ():\n        for text in"),
    Break("part of a bucket looks like all of it", P, "if answer.value is Value.ALLOWED and plain.value is not Value.ALLOWED:", "if False:"),
    Break("buckets of others are ours", P, "    if ours is False:", "    if False:"),
    Break("the key is forgotten", P, "return ALL(file, _still_a_maybe(guarded(self.with_key, q)))", "return file"),
    Break("a key that is shut closes the bucket", P, "        if answer.value is not Value.DENIED:\n            return answer\n", "        return answer\n"),
    Break("the boundary is forgotten", P, "boundary=self.who.boundary if self.who else None", "boundary=None"),
    Break("the organization is forgotten", P, "scps=self.limits.scps", "scps=None"),
    Break("the switches are forgotten", P, "            if outside\n", "            if False\n"),
    # What the replies mean
    Break("the account's switch is ignored", G, 'for service, of in (("s3", {"Bucket": name}), ("s3control", {"AccountId": split_account_id(account)[1]})):', 'for service, of in (("s3", {"Bucket": name}),):'),
    Break("an unread switch is off", G, "return False if gap is None else gap", "return False"),
    Break("any version of a policy", W, 'if version["IsDefaultVersion"] and "Document" in version', 'if "Document" in version'),
    Break("groups give nothing", W, "yield from self.of_group(group)", "yield from ()"),
    Break("a tag that was taken out is known", W, "if v != TAKEN_OUT}", "if v}"),
    Break("the first account is bound too", M, 'if org["MasterAccountId"] == number:', "if False:"),
    Break("only the account's own limits", M, '        place = parents[0]["Id"]\n', "        return\n"),
    Break("an alias is any key", K, 'if one["AliasName"] == arn.resource and one.get("TargetKeyId"):', 'if one.get("TargetKeyId"):'),
    Break("a key shared in another way isn't mentioned", K, 'set(names["PolicyNames"]) - {"default"}', "False"),
    Break("half a list of grants is whole", K, 'if type(found) is Unread or not picture.complete("kms", "ListGrants", region=arn.region, **of):', "if type(found) is Unread:"),
    # What an answer rests on, and the switch to the real rules
    Break("a policy nobody can read is no policy", D, "answers.append(_blind_if(True, guarded(_says, policy)))", "pass"),
    Break("an unread policy isn't public", U, "guarded(_is_public, p) for p in policies", "guarded(_is_public, p) for p in policies if type(p) is not Unread"),
    Break("a yes rests on the whole network", N, "if str(ask) in proven}", "if True}"),
    Break("what is worked out once rests on nothing", E, "        self._traces[-1] |= rests_on\n", ""),
    Break("the key of a bucket elsewhere is forgotten", H, " OR reply.service = 'kms'", ""),
    Break("one gap counts twice", B, 'if not any(m.cause.startswith(f"{one.ask} ") for one in old)', "if True"),
    # The loader
    Break("a step nobody can load yet is forgotten", L, '(now if about["batch"] in batches else later).append(rule)', 'now.append(rule) if about["batch"] in batches else None'),
]  # fmt: skip

NEAR = {f"knowledge/steps/{file.name}": "tests/knowledge/test_batch1.py" for file in STEPS.glob("*.yaml")}

if __name__ == "__main__":
    sys.exit(
        run(
            [*NEEDS, *BREAKS],
            "tests/knowledge tests/lab tests/engine tests/account tests/store tests/iam tests/collect/test_rounds.py",
            NEAR,
        )
    )
